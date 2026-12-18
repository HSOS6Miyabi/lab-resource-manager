"""Offline checks of the committed deployment contract. Never labels this as a container boot."""
from pathlib import Path
import secrets, shutil, stat, subprocess, tempfile
import yaml
HERE=Path(__file__).resolve().parent.parent
D=HERE/"deploy"
doc=yaml.safe_load((D/"compose.yaml").read_text())
qa=yaml.safe_load((D/"qa.compose.yaml").read_text())
s=doc["services"]
pam=yaml.safe_load((D/"pam-https.compose.yaml").read_text())
assert pam["services"]["api"]["ports"][0].startswith("${LAB_PAM_HOST_INTERFACE:-127.0.0.1}:")
assert set(pam["services"]["api"]["secrets"])=={"pam_tls_certificate","pam_tls_key"}
assert "LAB_PAM_HTTPS_BIND" not in s["api"]["environment"]
assert "location ^~ /api/v1/host/pam/ { return 404; }" in (D/"nginx.conf").read_text()

assert set(s)=={"postgres","api","web"}
assert s["postgres"]["image"].startswith("postgres:17-")
assert not s["postgres"].get("ports") and not s["api"].get("ports")
assert doc["networks"]["data"]["internal"] is True and s["postgres"]["networks"]==["data"]
assert s["web"]["ports"][0].startswith("127.0.0.1:") and s["api"]["read_only"] and s["web"]["read_only"]
assert "pgdata:/var/lib/postgresql/data" in s["postgres"]["volumes"]
assert s["api"]["environment"]["LAB_BOOTSTRAP_TOKEN_FILE"]=="/run/secrets/bootstrap_token"
assert set(s["api"]["secrets"])=={"db_password","bootstrap_token","master_key"}
assert not set(s["web"].get("secrets",[]))
assert "condition" in s["api"]["depends_on"]["postgres"]
assert "condition" in s["web"]["depends_on"]["api"]
assert {"s3","ldap","mailpit"}.issubset(qa["services"])
assert "pg_root_password" not in s["api"]["secrets"]
assert set(doc["secrets"])=={"db_password","bootstrap_token","pg_root_password","master_key"}
for script in ["init.sh","pg-init.sh","api-entrypoint.sh"]:
    subprocess.run(["sh","-n",str(D/script)],check=True)
for f in ["web","api"]:
    dockerfile=(D/f"{f}.Dockerfile").read_text()
    assert "FROM " in dockerfile and "COPY" in dockerfile
    ignore=(D/f"{f}.Dockerfile.dockerignore").read_text()
    assert "**/.secrets" in ignore, "build context cannot contain server secrets"
with tempfile.TemporaryDirectory() as tmp:
    work=Path(tmp); shutil.copy2(D/"init.sh",work/"init.sh")
    first=subprocess.run(["sh",work/"init.sh"],capture_output=True,text=True,check=True)
    saved={p.name:p.read_text().strip() for p in (work/".secrets").iterdir()}
    assert len(saved)==4 and len(set(saved.values()))==4
    assert all(len(bytes.fromhex(v))==32 for v in saved.values())
    assert stat.S_IMODE((work/".secrets").stat().st_mode)==0o700
    assert not any(v in first.stdout+first.stderr for v in saved.values())
    subprocess.run(["sh",work/"init.sh"],capture_output=True,check=True)
    assert saved=={p.name:p.read_text().strip() for p in (work/".secrets").iterdir()}
print("PASS: static Compose isolation, DB role/secret separation, synthetic fixtures, shell syntax and secret init/idempotence/redaction. Not a Docker boot.")
