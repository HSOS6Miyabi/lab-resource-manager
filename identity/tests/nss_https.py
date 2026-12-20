#!/usr/bin/env python3
"""Use the actual glibc getent/NSS loader without changing system nsswitch."""
import argparse,json,os,pathlib,pwd,subprocess,tempfile,time
def main():
 p=argparse.ArgumentParser();p.add_argument('module',type=pathlib.Path);a=p.parse_args()
 with tempfile.TemporaryDirectory(prefix='lab-nss-',dir='/tmp') as d:
  d=pathlib.Path(d);out=d/'lease.json'
  (d/'libnss_lab.so.2').symlink_to(a.module.resolve(strict=True))
  ev={**os.environ,'LD_LIBRARY_PATH':str(d),'LAB_NSS_FIXTURE_CACHE':str(out),'LC_ALL':'C'}
  local=pwd.getpwuid(os.getuid());u='lab_nss_fixture';gid=1623241;uid=1623217;more=1623251
  expected=f'{u}:x:{uid}:{gid}::/srv/site-homes/{u}:/bin/bash'
  member={'name':u,'uid':uid,'gid':gid,'home':f'/srv/site-homes/{u}','shell':'/bin/bash','groups':[{'name':'lab_fixture_primary','gid_number':gid},{'name':'lab_fixture_secondary','gid_number':more},{'name':'root','gid_number':0}]}
  def write(xs,ttl=120):
   temp=d/'temp';temp.write_text(json.dumps({'expires_at':int(time.time())+ttl,'members':xs}));temp.chmod(0o644);temp.replace(out)
  def get(db,k=None,expects=0):
   r=subprocess.run(['/usr/bin/getent','-s','lab',db,*([str(k)] if k is not None else [])],env=ev,check=False,text=True,capture_output=True,timeout=6)
   assert r.returncode==expects,(db,k,r.returncode)
   return r.stdout.rstrip('\n')
  write([member,dict(member,name=local.pw_name,uid=local.pw_uid,home=local.pw_dir)])
  assert get('passwd')==expected
  assert get('group').splitlines()==[f'lab_fixture_primary:x:{gid}:{u}',f'lab_fixture_secondary:x:{more}:{u}']
  assert get('passwd',u)==expected and get('passwd',uid)==expected
  assert get('group','lab_fixture_primary')==f'lab_fixture_primary:x:{gid}:{u}'
  assert get('group',more)==f'lab_fixture_secondary:x:{more}:{u}'
  got=get('initgroups',u); assert set(got.split()[1:])=={str(gid),str(more)},got
  # A managed supplementary group keeps its name after a GID edit; it does
  # not become the user's primary GID. Ignore nobody/root and old cached GIDs.
  high=3400000001
  changed=dict(member,groups=[member['groups'][0],{'name':'lab_fixture_secondary','gid_number':high},{'name':'other','gid_number':65534}])
  write([changed])
  assert get('passwd',u)==expected
  assert get('group','lab_fixture_secondary')==f'lab_fixture_secondary:x:{high}:{u}'
  assert get('group',high)==f'lab_fixture_secondary:x:{high}:{u}'
  assert not get('group',more,2) and not get('group',65534,2)
  got=get('initgroups',u); assert set(got.split()[1:])=={str(gid),str(high)},got
  write([dict(member,groups=[member['groups'][0]])])
  assert not get('group',high,2)
  assert set(get('initgroups',u).split()[1:])=={str(gid)}
  write([member,dict(member,name=local.pw_name,uid=local.pw_uid,home=local.pw_dir)])
  assert not get('passwd',local.pw_name,2) and not get('group','root',2)
  write([member],ttl=-2);assert not get('passwd',u,2)
  write([]);assert not get('passwd',u,2) and not get('passwd') and not get('group')
  write([member]);out.chmod(0o666);assert not get('passwd',u,2)
  write([member]);out.unlink();(d/'other').write_text(json.dumps({'expires_at':int(time.time())+120,'members':[member]}));out.symlink_to(d/'other')
  assert not get('passwd',u,2)
  print(json.dumps({'ok':True,'entrypoint':'glibc getent -s lab','verified':['passwd and group enumeration','passwd exact uid/gid/home/shell','lookup by uid/name','group lookup by name/gid','true supplementary groups','unsigned GID renumbering and removal without changing primary gid','local identity collision refused','privileged groups excluded','atomic revoke/lease expiry','writable/symlink cache refused'],'no_system_changes':True}))
if __name__=='__main__':main()
