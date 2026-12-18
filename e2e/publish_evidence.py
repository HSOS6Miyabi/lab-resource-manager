"""Verify local synthetic PNG manifests, group them, and build a static offline gallery."""
import argparse, hashlib, html, json, re, shutil
from pathlib import Path

p=argparse.ArgumentParser()
p.add_argument('--destination',type=Path,required=True)
p.add_argument('--cohorts',type=Path,nargs='+',required=True)
p.add_argument('--expected',type=int,required=True)
p.add_argument('--functional-only',action='store_true')
args=p.parse_args()
destination=args.destination;destination.mkdir(parents=True,exist_ok=True)
verified=[];sections=[];total=0; seen_width=set(); seen_build=set()
for source in sorted(args.cohorts):
    assert re.fullmatch(r'[A-Za-z0-9_.-]+',source.name)
    manifest=json.loads((source/'manifest.json').read_text())
    build=json.loads((source/'build.json').read_text())
    assert not manifest['failures'] and len(manifest['steps'])==args.expected
    assert 'in-control blank' in manifest['redaction'] and 'invitation link' in manifest['redaction']
    assert 'nginx/' in build['fixture']
    width=manifest['viewport_width'];assert width in (360,390,1440) and width not in seen_width
    seen_width.add(width);seen_build.add((build['binary_sha256'],build['static_index_sha256']))
    target=destination/source.name;target.mkdir(exist_ok=True)
    for name in ['manifest.json','build.json']+([] if args.functional_only else ['member-benchmark.json']):shutil.copy2(source/name,target/name)
    cards=[]
    for st in manifest['steps']:
        name=st['file'];assert re.fullmatch(r'\d{3}-[a-zA-Z0-9_\-]+\.png',name) and st['viewport']==width and width<=st['document']<=width+1
        shutil.copy2(source/name,target/name)
        stream=target/name
        with stream.open('rb') as f:assert st['sha256']==hashlib.file_digest(f,'sha256').hexdigest()
        title=html.escape(st['step']);href=source.name+'/'+name
        cards.append(f'<figure><a href="{href}"><img src="{href}" alt="{title}" loading="lazy"></a><figcaption>{title}</figcaption></figure>')
    total+=len(manifest['steps'])
    bm=None
    if not args.functional_only:
        bm=json.loads((target/'member-benchmark.json').read_text())
        assert bm['statuses']=={'ok':300} and bm['concurrency']==8 and bm['route']=='/api/v1/me/resources'
    note='' if args.functional_only else ' · /me/resources 300/300 成功'
    sections.append(f'<details {"open" if width==390 else ""}><summary>{width}px · {len(cards)} 步{note}</summary><div class="gallery">{"".join(cards)}</div></details>')
    verified.append({'dir':source.name,'viewport':width,'screenshots':len(cards),'application_bundle':build,'member_latency':bm})
assert seen_width=={360,390,1440} and len(seen_build)==1
msg={'screenshots':total,'cohorts':verified,'notes':('真实 Nginx、编译前后端和临时 PostgreSQL 17。' if args.functional_only else '真实 Nginx、编译前后端、临时 PostgreSQL 17、合成 SMTP / S3。')+'邀请能力与密码均在截图前剔除。每张 PNG SHA-256 重算，逐步断言页面基准宽度与无水平溢出。本地端到端结果，不代表 Docker 守护进程、生产 LDAP 或 Windows 登录验证。'}
(destination/'release-index.json').write_text(json.dumps(msg,ensure_ascii=False,indent=2)+'\n')
(destination/'index.html').write_text('''<!doctype html><html lang="zh-CN"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>研域 · 联调截图证据</title>
<style>body{font-family:system-ui,sans-serif;background:#f4f6f0;color:#203b34;max-width:1100px;margin:auto;padding:1rem}summary{font-weight:700;cursor:pointer;padding:1rem;background:white;margin:.6rem 0;border-radius:.5rem}.gallery{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(210px,100%),1fr));gap:1rem}figure{margin:0;padding:.5rem;border:1px solid #c1cec5;background:#fff;border-radius:.5rem}img{display:block;width:100%;height:250px;object-fit:contain}figcaption{word-break:break-word;padding:.4rem;font-size:.8rem}</style>
<h1>研域 · 本地验收截图</h1><p>使用合成资料。点击缩略图打开整张 PNG；凭据和邀请链接已经遮蔽。</p>'''+''.join(sections)+'</html>\n')
print(json.dumps(msg,ensure_ascii=False))
