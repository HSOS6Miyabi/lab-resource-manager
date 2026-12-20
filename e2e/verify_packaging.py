"""Offline checks of the committed deployment contract. Never labels this as a container boot."""
from pathlib import Path
import re, secrets, shutil, stat, subprocess, tempfile
import yaml
HERE=Path(__file__).resolve().parent.parent
D=HERE/"deploy"
doc=yaml.safe_load((D/"compose.yaml").read_text())
qa=yaml.safe_load((D/"qa.compose.yaml").read_text())
s=doc["services"]
assert not s["api"].get("ports")
assert "LAB_PAM_HTTPS_BIND" not in s["api"]["environment"]
assert ".merge(pam::routes())" in (HERE/"backend/src/main.rs").read_text()
for conf in ("render-ingress.sh", "nginx.conf"):
    content=(D/conf).read_text()
    assert "/api/v1/host/pam/" in content and "/api/v1/host/pam/ { return 404;" not in content

assert set(s)=={"postgres","api","web"}
# Production consumes exactly the published application image for both process roles.
image="kenvix/lab-resource-manager:latest"
for role in ("web","api"):
    assert s[role]["image"]==image and s[role]["pull_policy"]=="always"
    assert "build" not in s[role], "production must not silently rebuild or deploy a different build"
    assert s[role]["entrypoint"], "shared image needs an explicit service role"
assert s["web"]["entrypoint"]!=s["api"]["entrypoint"]
assert s["web"]["user"]!=s["api"]["user"], "web and api stay separate unprivileged identities"
for role in ("web","api"):
    assert str(s[role]["user"]).split(":")[0] not in ("0","root")
for path,role in [(D/"identity.compose.yaml","identity"),(HERE/"ldap-ha"/"compose.yaml","ldap-ha")]:
    existing=yaml.safe_load(path.read_text())["services"]
    if role not in existing and len(existing)==1:
        role=next(iter(existing))
    svc=existing[role]
    assert svc["image"]==image and svc["pull_policy"]=="always" and "build" not in svc
    assert svc["entrypoint"], "shared image needs an explicit directory service role"
packed=(D/"lab.Dockerfile").read_text()
assert "FROM " in packed and "COPY" in packed
# The app requires TimescaleDB. Match the pinned default while keeping Compose's
# explicit LAB_TIMESCALE_IMAGE override contract for an administrator.
assert re.fullmatch(r"\$\{LAB_TIMESCALE_IMAGE:-timescale/timescaledb:2\.29\.1-pg17@sha256:[0-9a-f]{64}\}", s["postgres"]["image"])
assert "CREATE EXTENSION IF NOT EXISTS timescaledb;" in (D/"pg-init.sh").read_text()
assert not s["postgres"].get("ports") and not s["api"].get("ports")
assert doc["networks"]["data"]["internal"] is True and s["postgres"]["networks"]==["data"]
assert s["web"]["ports"][0].startswith("127.0.0.1:") and s["api"]["read_only"] and s["web"]["read_only"]
assert "pgdata:/var/lib/postgresql/data" in s["postgres"]["volumes"]
assert s["api"]["environment"]["LAB_BOOTSTRAP_TOKEN_FILE"]=="/run/secrets/bootstrap_token"
assert set(s["api"]["secrets"])=={"db_password","bootstrap_token","master_key"}
assert not set(s["web"].get("secrets",[]))
assert all(v in s["web"]["environment"] and v in s["api"]["environment"]
           for v in ["PUBLIC_ORIGIN","PUBLIC_BASE_PATH","PUBLIC_SITES"])
assert "8081/healthz" in repr(s["web"]["healthcheck"])

assert "condition" in s["api"]["depends_on"]["postgres"]
assert "condition" in s["web"]["depends_on"]["api"]
assert {"s3","ldap","mailpit"}.issubset(qa["services"])
assert "pg_root_password" not in s["api"]["secrets"]
assert set(doc["secrets"])=={"db_password","bootstrap_token","pg_root_password","master_key"}
for script in ["init.sh","pg-init.sh","api-entrypoint.sh","render-ingress.sh","web-entrypoint.sh"]:
    subprocess.run(["sh","-n",str(D/script)],check=True)
for f in ["web","api"]:
    dockerfile=(D/f"{f}.Dockerfile").read_text()
    assert "FROM " in dockerfile and "COPY" in dockerfile
    ignore=(D/f"{f}.Dockerfile.dockerignore").read_text()
    assert "**/.secrets" in ignore, "build context cannot contain server secrets"
def render(origin,base,sites):
    return subprocess.run(["sh",D/"render-ingress.sh"],
        env={**__import__("os").environ,"PUBLIC_ORIGIN":origin,"PUBLIC_BASE_PATH":base,"PUBLIC_SITES":sites},
        stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
x=render("https://a.fixture.invalid","/team/lab",'[{"origin":"https://b.fixture.invalid","base_path":""}]')
assert x.returncode==0 and "location = /team/lab/ {" in x.stdout and "location = / {" in x.stdout
assert "location = // {" not in x.stdout
assert 'X-Lab-Public-Base-Path "/team/lab"' in x.stdout and 'X-Lab-Public-Base-Path "/"' in x.stdout
assert render("https://a.fixture.invalid","/bad/../path","[]").returncode!=0
assert render("https://a.fixture.invalid","/lab",'[{"origin":"https://b.fixture.invalid/wrong","base_path":""}]').returncode!=0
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
