"""Activate the installed SSH OIDC PAM module after the issuer is configured."""
import os
import re
import subprocess
from pathlib import Path

pam = Path("/etc/pam.d/sshd")
moe = Path("/opt/moenetssh/sbin/sshd").is_file()
services = {
    "moenetssh": Path("/etc/moenetssh/sshd_config"),
    "moenetssh-direct": Path("/etc/moenetssh/direct.conf"),
} if moe else {"ssh": Path("/etc/ssh/sshd_config")}
module = "/usr/local/libexec/pam_lab_oidc.so"
line = "auth [success=done ignore=ignore default=die] " + module
sshd = "/opt/moenetssh/sbin/sshd" if moe else "/usr/sbin/sshd"


def run(*args):
    return subprocess.check_output(args, universal_newlines=True)


def effective(config, name):
    return dict(row.split(" ", 1) for row in run(
        sshd, "-f", str(config), "-T", "-C", "user=" + name + ",host=localhost,addr=127.0.0.1"
     ).lower().splitlines() if " " in row)


def replace(path, content):
    stat = path.stat()
    temp = path.with_name("." + path.name + ".lab-oidc-new")
    with temp.open("x") as out:
        os.fchmod(out.fileno(), stat.st_mode & 0o777)
        os.fchown(out.fileno(), stat.st_uid, stat.st_gid)
        out.write(content)
        out.flush()
        os.fsync(out.fileno())
    os.replace(str(temp), str(path))


def activate():
    os.umask(0o077)
    for name in (module, "/usr/local/libexec/lab-ssh-oidc.py", "/usr/bin/qrencode",
                 "/etc/lab-resource-manager/ssh-oidc.pem", pam, *services.values()):
        p = Path(name)
        if not p.is_file() or p.is_symlink() or p.stat().st_uid or p.stat().st_mode & 0o022:
            raise RuntimeError("Unsafe installation: " + name)
    if Path("/etc/lab-resource-manager/ssh-oidc.pem").stat().st_mode & 0o077:
        raise RuntimeError("Private host key permissions")
    old_pam = pam.read_text()
    configs = {p: p.read_text() for p in services.values()}
    if "pam_lab_https.so" not in old_pam or "pam-account" not in old_pam:
        raise RuntimeError("Missing lab account policy")
    if module in old_pam and not old_pam.startswith(line + "\n"):
        raise RuntimeError("Unexpected PAM module placement")
    before = {}
    updated = {}
    for unit, path in services.items():
        run("systemctl", "is-active", unit)
        for name in ("root", "labmember"):
            before[path, name] = effective(path, name)
        directive = re.compile(r"(?im)^([ \t]*(?:KbdInteractiveAuthentication|ChallengeResponseAuthentication))[ \t]+no[ \t]*$")
        updated[path] = directive.sub(r"\1 yes", configs[path])
    try:
        if module not in old_pam:
            replace(pam, line + "\n" + old_pam)
        for path, contents in updated.items():
            if contents != configs[path]:
                replace(path, contents)
            run(sshd, "-t", "-f", str(path))
        for (path, name), original in before.items():
            current = effective(path, name)
            if (current["usepam"] != "yes" or current.get("pamservicename","sshd") != "sshd"
                    or current["kbdinteractiveauthentication"] != "yes"):
                raise RuntimeError("Interactive authentication inactive")
            for setting in ("passwordauthentication", "pubkeyauthentication",
                            "authenticationmethods", "forcecommand", "permitrootlogin"):
                if current.get(setting) != original.get(setting):
                    raise RuntimeError("Unexpected change to " + setting)
        for unit in services:
            run("systemctl", "reload", unit)
            run("systemctl", "is-active", unit)
    except BaseException:
        for path, contents in configs.items():
            if path.read_text() != contents:
                replace(path, contents)
        for unit in services:
            run("systemctl", "reload", unit)
        if pam.read_text() != old_pam:
            replace(pam, old_pam)
        raise
    print("SSH OIDC enabled")


if __name__ == "__main__":
    activate()
