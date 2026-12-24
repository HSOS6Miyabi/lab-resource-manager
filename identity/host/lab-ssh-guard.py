"""Bounded, host-local SSH retry and failure windows."""
from array import array
import collections
import http.client
import math
import secrets
import ssl
import threading
from urllib.parse import urlsplit
import ipaddress
import json
import os
import re
import selectors
import socket
import struct
import subprocess
import time

SOCKET = "/run/lab-ssh-guard/auth.sock"
FAILED = re.compile(r"^Failed password for .+ from ([0-9a-fA-F:.]+) port \d+ ssh2(?:$|:)")
LIMIT = 8192
CACHE = "/var/lib/lab-ssh-guard/policy.json"


def canonical(address):
    ip = ipaddress.ip_address(address)
    return getattr(ip, "ipv4_mapped", None) or ip


def fetch(report):
    with open("/etc/lab-resource-manager/host.json") as f:
        cfg = json.load(f)
    with open(cfg.get("pam_token_file") or cfg["token_file"]) as f:
        token = f.read().strip()
    if not re.fullmatch(r"[0-9a-fA-F]{64}", token):
        raise ValueError("Invalid host configuration")
    context = ssl.create_default_context(cafile=cfg.get("ca_file"))
    for endpoint in [cfg["endpoint"], *cfg.get("fallback_endpoints", [])]:
        url = urlsplit(endpoint)
        if url.scheme != "https" or not url.hostname or not url.path.endswith("/host/grants"):
            continue
        conn = http.client.HTTPSConnection(url.hostname, url.port, timeout=5, context=context)
        try:
            conn.request("POST", url.path[:-6] + "pam/login-protection",
                         json.dumps(report, separators=(",", ":")),
                         {"Content-Type": "application/json", "Authorization": "Bearer " + token})
            response = conn.getresponse()
            if response.status == 200:
                return json.loads(response.read(16384))
        except (OSError, http.client.HTTPException, ValueError):
            pass
        finally:
            conn.close()
    raise ConnectionError("Policy unavailable")


class Guard:
    def __init__(self):
        self.connections = collections.OrderedDict()
        self.failures = collections.OrderedDict()
        self.bans = collections.OrderedDict()
        self.starts = collections.OrderedDict()
        self.lock = threading.Lock()
        self.revision = 0
        self.rule = dict(enabled=True, window_minutes=5, ban_minutes=15, failures=8, starts=30)
        self.allowlist = set()

    def apply(self, reply):
        rule = reply["ssh"]
        revision = reply["revision"]
        if type(revision) is not int or revision < 1 or type(rule["enabled"]) is not bool:
            raise ValueError("Invalid policy")
        for key, limit in (("window_minutes", 60), ("ban_minutes", 1440),
                           ("failures", 1000), ("starts", 1000)):
            if type(rule[key]) is not int or not 1 <= rule[key] <= limit:
                raise ValueError("Invalid limit")
        allowed = {canonical(ip) for ip in reply["allowlist"]}
        released = set(reply.get("release", []))
        if rule != self.rule:
            self.starts.clear()
            self.failures.clear()
        self.rule, self.allowlist, self.revision = rule, allowed, revision
        for ip in allowed:
            self.starts.pop(ip, None)
            self.failures.pop(ip, None)
        for ip, (_, ban_id) in list(self.bans.items()):
            if not rule["enabled"] or ip in allowed or ban_id in released:
                self.bans.pop(ip)
                self.failures.pop(ip, None)
                self.starts.pop(ip, None)

    def report(self, now):
        rows = []
        total = 0
        for ip, (until, ban_id) in list(self.bans.items()):
            if until <= now:
                self.bans.pop(ip)
                continue
            total += 1
            if len(rows) < 64:
                rows.append((str(ip), ban_id, math.ceil(until - now)))
        return dict(bans=rows, total=total, revision=self.revision)

    def sync(self):
        offline = False
        saved = None
        while True:
            try:
                with self.lock:
                    report = self.report(time.monotonic())
                reply = fetch(report)
                with self.lock:
                    self.apply(reply)
                policy = {k: reply[k] for k in ("revision", "ssh", "allowlist")}
                if saved != policy:
                    with open(CACHE + ".new", "w") as f:
                        json.dump(policy, f)
                    os.replace(CACHE + ".new", CACHE)
                    saved = policy
                    print("SSH policy applied", self.revision, flush=True)
                offline = False
            except (OSError, ValueError, TypeError, KeyError, AttributeError):
                if not offline:
                    print("SSH policy sync unavailable, keeping current policy", flush=True)
                offline = True
            time.sleep(20)

    @staticmethod
    def put(table, key, value):
        table[key] = value
        table.move_to_end(key)
        if len(table) > LIMIT:
            table.popitem(last=False)

    def hit(self, table, ip, now, threshold):
        times = table.get(ip, [])
        cutoff = now - self.rule["window_minutes"] * 60
        times = array("d", (t for t in times if t > cutoff))
        times.append(now)
        if len(times) >= threshold:
            duration = self.rule["ban_minutes"] * 60
            self.put(self.bans, ip, (now + duration, secrets.token_hex(8)))
            self.failures.pop(ip, None)
            self.starts.pop(ip, None)
            print("SSH temporary block", ip, duration, flush=True)
        else:
            self.put(table, ip, times)

    def record(self, entry, now):
        if entry.get("_UID") != "0" or entry.get("_COMM") not in ("sshd", "sshd-session", "sshd-auth"):
            return
        match = FAILED.match(entry.get("MESSAGE", ""))
        if match:
            ip = canonical(match[1])
            if (self.rule["enabled"] and not ip.is_loopback and ip not in self.allowlist
                    and self.bans.get(ip, (0,))[0] <= now):
                self.hit(self.failures, ip, now, self.rule["failures"])

    def check(self, mode, parent, address, now):
        ip = canonical(address)
        if self.bans.get(ip, (0,))[0] > now:
            return b"B"
        if mode == "k":
            key = (ip, parent)
            if self.connections.get(key, 0) > now:
                return b"R"
            self.put(self.connections, key, now + 150)
            if self.rule["enabled"] and not ip.is_loopback and ip not in self.allowlist:
                self.hit(self.starts, ip, now, self.rule["starts"])
                if self.bans.get(ip, (0,))[0] > now:
                    return b"B"
        return b"A"


def main():
    guard = Guard()
    try:
        with open(CACHE) as f:
            guard.apply(json.load(f))
    except (OSError, ValueError, TypeError, KeyError):
        pass
    log = subprocess.Popen(["journalctl", "-u", "ssh", "-u", "moenetssh",
                            "-u", "moenetssh-direct", "-f", "--since", "5 minutes ago",
                            "-n", "2000", "-o", "json", "--no-pager"], stdout=subprocess.PIPE, bufsize=0)
    server = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    server.bind(SOCKET)
    server.listen(64)
    sel = selectors.DefaultSelector()
    sel.register(server, selectors.EVENT_READ)
    sel.register(log.stdout, selectors.EVENT_READ)
    threading.Thread(target=guard.sync, daemon=True).start()
    buf = b""
    while True:
        for key, _ in sel.select():
            if key.fileobj is log.stdout:
                chunk = os.read(log.stdout.fileno(), 65536)
                if not chunk:
                    raise RuntimeError("SSH journal unavailable")
                lines = (buf + chunk).split(b"\n")
                buf = lines.pop()
                if len(buf) > 262144:
                    buf = b""
                for line in lines:
                    try:
                        entry = json.loads(line)
                        age = time.time() - int(entry["__REALTIME_TIMESTAMP"]) / 1000000
                        if 0 <= age < 300:
                            with guard.lock:
                                guard.record(entry, time.monotonic() - age)
                    except (KeyError, ValueError, TypeError):
                        continue
            else:
                client, _ = server.accept()
                with client:
                    try:
                        client.settimeout(0.1)
                        _, uid, _ = struct.unpack("3i", client.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
                        if uid == 0:
                            mode, pid, address = client.recv(256).decode("ascii").split()
                            with guard.lock:
                                result = guard.check(mode, pid, address, time.monotonic())
                            client.send(result)
                    except (ValueError, OSError):
                        continue


if __name__ == "__main__":
    main()
