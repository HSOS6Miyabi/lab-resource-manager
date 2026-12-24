"""SSH terminal client. Called only by the sshd PAM conversation module."""
import base64
from email.utils import parsedate_to_datetime
import http.client
import ipaddress
import json
import os
import pwd
import re
import socket
import subprocess
import sys
import time

ISSUER = "sso.moenet.top"
PATH = "/realms/lab/ssh/"
KEY = "/etc/lab-resource-manager/ssh-oidc.pem"


def post(action, body):
    conn = http.client.HTTPSConnection(ISSUER, timeout=16 if action == "poll" else 5)
    try:
        conn.request("POST", PATH + action, json.dumps(body),
                     {"Content-Type": "application/json"})
        res = conn.getresponse()
        if action == "start" and res.status == 403 and res.getheader("Date"):
            return 403, int(parsedate_to_datetime(res.getheader("Date")).timestamp())
        if res.status in (502, 503, 504):
            raise ConnectionError("Identity service temporarily unavailable")
        if res.status not in (200, 202):
            raise ValueError("SSH request unavailable")
        return res.status, json.loads(res.read(2048).decode("utf8"))
    finally:
        conn.close()


def login_panel(qr, username, host, url):
    rows = qr.decode("ascii").splitlines()
    # Each terminal cell covers two vertical QR modules.
    rows.append(rows[-1])
    steps = {
        1: "实验室资源中心  /  SSH 登录",
        3: username + "@" + host,
        5: "1   手机扫码",
        6: "    手机离屏幕远一些，",
        7: "    让二维码完整出现在取景框内。",
        10: "2   用上方账号登录资源中心",
        13: "3   回到终端，按回车键继续",
        16: "链接过期后，请重新连接 SSH",
    }
    lines = []
    for i in range(0, len(rows) - 1, 2):
        blocks = "".join(" ▀▄█"[(a == "#") + 2 * (b == "#")]
                         for a, b in zip(rows[i][::2], rows[i + 1][::2]))
        lines.append("  " + blocks + "   " + steps.get(i // 2, ""))
    lines.extend(["", "  或者将下面的链接粘贴到浏览器登录", url])
    return ("\n".join(lines) + "\n").encode("utf-8")


def login(username, source):
    user = pwd.getpwnam(username)
    if user.pw_name != username or user.pw_uid < 1000 or user.pw_gid < 1:
        return False
    with open("/etc/passwd") as local:
        if any(line.split(":")[0] == username or
               line.split(":")[2] == str(user.pw_uid) for line in local):
            return False
    host = socket.gethostname().split(".")[0]
    def start(timestamp):
        message = "|".join([host, username, str(user.pw_uid), str(user.pw_gid),
                            str(ipaddress.ip_address(source)), str(timestamp),
                            os.urandom(32).hex()])
        proof = subprocess.check_output(
            ["/usr/bin/openssl", "dgst", "-sha256", "-sign", KEY],
            input=message.encode("ascii"), timeout=3)
        return post("start", {"message": message,
                              "signature": base64.b64encode(proof).decode()})

    now = int(time.time())
    status, ticket = start(now)
    if status == 403 and abs(ticket - now) > 25:
        status, ticket = start(ticket)
    if (status != 200 or set(ticket) != {"state", "ticket"} or
            not re.fullmatch("[A-Za-z0-9_-]{32}|[A-Za-z0-9_-]{43}", ticket["state"]) or
            not re.fullmatch("[A-Za-z0-9_-]{43}", ticket["ticket"])):
        return False
    url = "https://" + ISSUER + PATH + ticket["state"]
    # Alphanumeric QR encoding keeps the symbol within an 80-column SSH terminal.
    qr_url = "HTTPS://" + ISSUER.upper() + PATH + ticket["state"]
    qr = subprocess.check_output(["/usr/bin/qrencode", "-t", "ASCIIi", "-m", "3"],
                                 input=qr_url.encode(), timeout=3)
    sys.stdout.buffer.write(login_panel(qr, username, host, url))
    sys.stdout.buffer.flush()
    deadline = time.monotonic() + 90
    if sys.stdin.buffer.readline(2) != b"\n":
        return False
    failures = 0
    while time.monotonic() < deadline:
        try:
            status, data = post("poll", dict(ticket, wait=True))
            failures = 0
        except (ConnectionError, socket.timeout, http.client.IncompleteRead):
            failures += 1
            if failures > 2:
                return False
            time.sleep(failures)
            continue
        if status == 200:
            return data == {"ok": True, "username": username, "host": host,
                            "uid": str(user.pw_uid), "gid": str(user.pw_gid)}
        time.sleep(1.5)
    return False


if __name__ == "__main__":
    try:
        authorized = login(*sys.argv[1:])
    except Exception:
        authorized = False
    sys.exit(0 if authorized else 1)
