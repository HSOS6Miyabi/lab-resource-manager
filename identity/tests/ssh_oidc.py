import io
import runpy
import sys
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

client = runpy.run_path(str(Path(__file__).parents[1] / "host/lab-ssh-oidc.py"))
user = SimpleNamespace(pw_name="alice", pw_uid=1001, pw_gid=1002)

panel = client["login_panel"]((b"##    ##\n" + b"  ######\n") * 19 + b"########\n",
                               "alice", "IN13", "https://example.org/login").decode()
assert panel.startswith("  ▀▄▄█")
assert "手机离屏幕远一些" in panel and "alice@IN13" in panel
assert "按回车键继续" in panel and panel.endswith("\nhttps://example.org/login\n")
assert "或者将下面的链接粘贴到浏览器登录\nhttps://" in panel
assert "#" not in panel


def attempt(reply, result, local="", skew=False):
    posts = []
    output = io.BytesIO()

    def post(action, data):
        posts.append(action)
        if action == "start":
            if skew and len(posts) == 1:
                return 403, 1000000000
            if skew:
                assert data["message"].split("|")[5] == "1000000000"
            assert data["message"].startswith("IN13|alice|1001|1002|127.0.0.1|")
            return 200, {"state": "a"*43, "ticket": "b"*43}
        return 200, result

    with patch.dict(client["login"].__globals__, {"post": post}), \
            patch("pwd.getpwnam", return_value=user), \
            patch("socket.gethostname", return_value="IN13"), \
            patch("builtins.open", return_value=io.StringIO(local)), \
            patch("subprocess.check_output", side_effect=[b"proof"] * (2 if skew else 1) + [b"QR\n"]), \
            patch.object(sys, "stdin", SimpleNamespace(buffer=io.BytesIO(reply))), \
            patch.object(sys, "stdout", SimpleNamespace(buffer=output)):
        ok = client["login"]("alice", "127.0.0.1")
    assert b"b"*43 not in output.getvalue()
    return ok, posts


result = {"ok": True, "username": "alice", "uid": "1001", "gid": "1002", "host": "IN13"}
assert attempt(b"\n", result) == (True, ["start", "poll"])
assert attempt(b"skip\n", result) == (False, ["start"])
assert attempt(b"\n", result, "alice:x:1001:1002::/:/bin/sh\n") == (False, [])
assert attempt(b"\n", result, skew=True) == (True, ["start", "start", "poll"])
for field in result:
    assert not attempt(b"\n", {**result, field: "wrong"})[0]
print("Terminal checks passed")
