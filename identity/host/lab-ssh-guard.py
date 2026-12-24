"""Bounded, host-local SSH retry and failure windows."""
import collections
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


class Guard:
    def __init__(self):
        self.connections = collections.OrderedDict()
        self.failures = collections.OrderedDict()
        self.bans = collections.OrderedDict()
        self.starts = collections.OrderedDict()

    @staticmethod
    def put(table, key, value):
        table[key] = value
        table.move_to_end(key)
        if len(table) > LIMIT:
            table.popitem(last=False)

    def hit(self, table, ip, now, threshold):
        times = table.get(ip, [])
        times = [t for t in times if t > now - 300]
        times.append(now)
        if len(times) >= threshold:
            self.put(self.bans, ip, now + 900)
            table.pop(ip, None)
            print("SSH temporary block", ip, "900s", flush=True)
        else:
            self.put(table, ip, times)

    def record(self, entry, now):
        if entry.get("_UID") != "0" or entry.get("_COMM") not in ("sshd", "sshd-session", "sshd-auth"):
            return
        match = FAILED.match(entry.get("MESSAGE", ""))
        if match:
            ip = ipaddress.ip_address(match[1])
            if not ip.is_loopback and self.bans.get(ip, 0) <= now:
                self.hit(self.failures, ip, now, 8)

    def check(self, mode, parent, address, now):
        ip = ipaddress.ip_address(address)
        if self.bans.get(ip, 0) > now:
            return b"B"
        if mode == "k":
            key = (ip, parent)
            if self.connections.get(key, 0) > now:
                return b"R"
            self.put(self.connections, key, now + 150)
            if not ip.is_loopback:
                self.hit(self.starts, ip, now, 30)
                if self.bans.get(ip, 0) > now:
                    return b"B"
        return b"A"


def main():
    guard = Guard()
    log = subprocess.Popen(["journalctl", "-u", "ssh", "-u", "moenetssh",
                            "-u", "moenetssh-direct", "-f", "--since", "5 minutes ago",
                            "-n", "2000", "-o", "json", "--no-pager"], stdout=subprocess.PIPE, bufsize=0)
    server = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    server.bind(SOCKET)
    server.listen(64)
    sel = selectors.DefaultSelector()
    sel.register(server, selectors.EVENT_READ)
    sel.register(log.stdout, selectors.EVENT_READ)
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
                            client.send(guard.check(mode, pid, address, time.monotonic()))
                    except (ValueError, OSError):
                        continue


if __name__ == "__main__":
    main()
