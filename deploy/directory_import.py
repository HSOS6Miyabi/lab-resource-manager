"""Compare a directory restore and import its POSIX identities into the portal."""
from base64 import b64decode
from collections import Counter, defaultdict
from pathlib import Path
import argparse
import json
import re
import subprocess
import sys


def read(path):
    entries = {}
    for block in Path(path).read_bytes().replace(b'\r\n', b'\n').replace(b'\n ', b'').split(b'\n\n'):
        row = defaultdict(list)
        for line in block.splitlines():
            if not line or line.startswith(b'#'):
                continue
            key, sep, val = line.partition(b':')
            if not sep:
                raise ValueError("Invalid LDIF line")
            row[key.lower().decode()].append(b64decode(val[1:].strip(), validate=True) if val.startswith(b':') else val.lstrip())
        if not row:
            continue
        dn, = row.pop('dn')
        if dn in entries:
            raise ValueError("Duplicate DN")
        entries[dn] = {k: sorted(v) for k, v in row.items()}
    if not entries:
        raise ValueError("Empty directory")
    return entries


def compare(a,b):
    if a.keys() != b.keys():
        sys.exit(f"DN differences: {len(a.keys() ^ b.keys())}")
    diff = Counter(k for dn,x in a.items() for k in set(x) | set(b[dn]) if x.get(k)!=b[dn].get(k))
    print('Entries:',len(a),'attribute differences:',dict(diff))
    if diff:
        sys.exit(1)


def academic_profiles(entries, policy):
    external = {uid for r in entries.values() if r.get('cn') == [b'externs']
                for uid in r.get('memberuid', [])}
    result = []
    for row in entries.values():
        if b'posixAccount' not in row['objectclass']:
            continue
        def field(key):
            return row.get(key, [b''])[0].decode().strip()
        login = field('uid')
        if login in policy['exclude']:
            continue
        note = field('gecos')
        details = ' '.join([note, field('departmentnumber'), field('employeetype'), field('title')])
        name = re.split(r'[-/（(]', note, 1)[0].strip()
        name = re.sub(r'^数科\d{4}', '', name)
        name = re.sub(r'(?<=[\u4e00-\u9fff])\d+$', '', name)
        if not re.fullmatch(r'[\u4e00-\u9fff·]{2,12}|[A-Za-z]+(?: [A-Za-z]+)+', name):
            raise ValueError('Unrecognized name for UID '+field('uidnumber'))
        labs = [k for k in policy['labs'] if k in details]
        if len(labs)>1:
            raise ValueError('Multiple lab names for UID '+field('uidnumber'))
        lab = labs[0] if labs else policy['default_lab']
        numbers = set(re.findall(r'(?<!\d)20\d{2}(?:[A-Z]\d{5}|\d{6})(?!\d)',
                                 field('employeenumber')+' '+note))
        if not numbers:
            for mail in row.get('mail', []):
                match = re.fullmatch(r'(20\d{8})@nwafu\.edu\.cn', mail.decode(), re.I)
                if match:
                    numbers.add(match[1])
        years = set(re.findall(r'(?<!\d)20\d{2}(?!\d)', details))
        if len(years)>1 or len(numbers)>1:
            raise ValueError('Conflicting academic data for UID '+field('uidnumber'))
        number = next(iter(numbers), None)
        year = next(iter(years), number[:4] if number else None)
        if '本科' in details:
            level = 'undergraduate'
        elif re.search('博士|硕士|研究生', details):
            level = 'graduate'
        elif login.encode() in external or re.search('外部人员|科研助理|EXTERNAL', details):
            level = None
        else:
            level = policy['default_level']
        result.append(dict(username=login,uid_number=int(field('uidnumber')),real_name=name,
                           student_number=number,enrollment_year=int(year) if year else None,
                           student_level=level,lab=lab+'课题组'))
    return result


def source_profiles(entries):
    fields = set("""uid uidnumber gidnumber cn sn displayname gecos title employeenumber
        departmentnumber employeetype description mail telephonenumber homephone mobile
        postaladdress apple-birthday apple-generateduid loginshell homedirectory memberof
        objectclass entryuuid createtimestamp modifytimestamp creatorsname modifiersname
        sambasid sambaprimarygroupsid sambahomepath sambaacctflags shadowexpire""".split())
    return [dict(username=r['uid'][0].decode(),uid_number=int(r['uidnumber'][0]),
                 dn=dn.decode(),attributes={k:[v.decode() for v in values]
                                           for k,values in r.items() if k in fields})
            for dn,r in entries.items() if b'posixAccount' in r['objectclass']]


def project(entries):
    people = [r for r in entries.values() if b'posixAccount' in r['objectclass']]
    users,groups=[],[]
    for r in entries.values():
        def get(k, default=None):
            return r[k][0].decode() if k in r else default
        if b'posixAccount' in r['objectclass']:
            mail = get('mail')
            if mail and len(r['mail']) != 1:
                mail = None
            users.append(dict(username=get('uid'), uid_number=int(get('uidnumber')),
                              gid_number=int(get('gidnumber')), real_name=get('displayname',get('cn')),
                              email=mail, shell=get('loginshell'),home_directory=get('homedirectory'),
                              state='disabled' if 'userpassword' not in r or 'D' in get('sambaacctflags','') else 'active',
                              expiry=int(get('shadowexpire','-1'))))
        if b'posixGroup' in r['objectclass']:
            groups.append(dict(gid_number=int(get('gidnumber')),name=get('cn'),
                               description=get('description',''),
                               member_uids=[v.decode() for v in r.get('memberuid',[])]))
    if not users or not groups:
        raise ValueError("Missing POSIX identities")
    print('Users:',len(users),'groups:',len(groups),'memberships:',sum(len(g['member_uids']) for g in groups))
    return users,groups


def apply(users,groups,container,profiles=None,policy=None,preview=False,*,originals):
    def literal(data):
        return "'" + json.dumps(data,ensure_ascii=False).replace("'","''") + "'::jsonb"
    academic = ''
    if policy:
        labs = [{'name': name+'课题组', 'department':policy['department']} for name in policy['labs']]
        academic = f"""
CREATE TEMP TABLE wanted_labs ON COMMIT DROP AS
SELECT * FROM jsonb_to_recordset({literal(labs)}) AS t(name text,department text);
INSERT INTO departments(name) SELECT DISTINCT department FROM wanted_labs ON CONFLICT(name) DO NOTHING;
INSERT INTO labs(name,department_id)
SELECT w.name,d.id FROM wanted_labs w JOIN departments d ON d.name=w.department ON CONFLICT(name) DO NOTHING;
CREATE TEMP TABLE academic ON COMMIT DROP AS
SELECT p.*,l.id lab_id,l.department_id
FROM jsonb_to_recordset({literal(profiles)}) AS p(username text,uid_number bigint,real_name text,
student_number text,enrollment_year int,student_level text,lab text)
JOIN labs l ON l.name=p.lab AND l.active
JOIN departments d ON d.id=l.department_id
JOIN wanted_labs w ON w.name=l.name AND w.department=d.name;
UPDATE users u SET real_name=a.real_name,lab_id=a.lab_id,department_id=a.department_id,
student_number=a.student_number,enrollment_year=a.enrollment_year,student_level=a.student_level
FROM academic a WHERE u.migrated AND u.directory_managed AND u.role='member'
AND u.uid_number=a.uid_number AND u.username=a.username AND u.real_name=u.username
AND u.lab_id IS NULL AND u.department_id IS NULL AND u.student_number IS NULL
AND u.enrollment_year IS NULL AND u.student_level IS NULL;
DO $$ BEGIN
IF (SELECT count(*) FROM academic)<>{len(profiles)} OR EXISTS (
 SELECT username,uid_number,real_name,student_number,enrollment_year,student_level,lab_id,department_id FROM academic
 EXCEPT SELECT username,uid_number,real_name,student_number,enrollment_year,student_level,lab_id,department_id
 FROM users WHERE migrated AND directory_managed)
 OR EXISTS(SELECT user_id,resource_id FROM effective_grants EXCEPT TABLE grants_before)
 OR EXISTS(TABLE grants_before EXCEPT SELECT user_id,resource_id FROM effective_grants)
THEN RAISE EXCEPTION 'Academic profile or resource access conflict'; END IF;
END $$;
"""
    sql = f"""
BEGIN;
SET LOCAL standard_conforming_strings=on;
SET LOCAL ROLE lab_app;
SELECT pg_advisory_xact_lock(6810379);
LOCK TABLE users, directory_groups IN SHARE ROW EXCLUSIVE MODE;
{Path(__file__).with_name('directory_profiles.sql').read_text(encoding='utf8')}
CREATE TEMP TABLE grants_before ON COMMIT DROP AS SELECT user_id,resource_id FROM effective_grants;
DO $$ BEGIN
IF NOT EXISTS (SELECT FROM users WHERE role='admin' AND state='active' AND NOT migrated)
THEN RAISE EXCEPTION 'Initialize the local administrator first'; END IF;
END $$;
CREATE TEMP TABLE people ON COMMIT DROP AS
SELECT username,uid_number,gid_number,real_name,email,shell,home_directory,state,
       CASE WHEN expiry>0 THEN DATE '1970-01-01'+expiry-1 END AS expires_on
FROM jsonb_to_recordset({literal(users)}) AS u(username text,uid_number bigint,gid_number bigint,
real_name text,email text,shell text,home_directory text,state text,expiry int);
CREATE TEMP TABLE memberships ON COMMIT DROP AS
SELECT * FROM jsonb_to_recordset({literal(groups)}) AS g(gid_number bigint,name text,member_uids jsonb,description text);
CREATE TEMP TABLE originals ON COMMIT DROP AS
SELECT * FROM jsonb_to_recordset({literal(originals)}) AS t(username text,uid_number bigint,dn text,attributes jsonb);
CREATE TEMP TABLE shared ON COMMIT DROP AS
SELECT lower(email) address FROM people WHERE email IS NOT NULL GROUP BY lower(email) HAVING count(*)>1;
INSERT INTO directory_groups(gid_number,name,member_uids) SELECT gid_number,name,member_uids FROM memberships ON CONFLICT DO NOTHING;
INSERT INTO users(username,uid_number,gid_number,real_name,email,shell,home_directory,state,expires_on,
migrated,directory_managed,directory_state,password_changed)
SELECT username,uid_number,gid_number,real_name,CASE WHEN NOT EXISTS
(SELECT FROM shared WHERE address=lower(email)) THEN email END,shell,home_directory,state,expires_on,
true,true,'imported',true FROM people ON CONFLICT DO NOTHING;
INSERT INTO directory_source_profiles(user_id,dn,attributes)
SELECT u.id,o.dn,o.attributes FROM originals o JOIN users u USING(username,uid_number)
WHERE u.migrated AND u.directory_managed ON CONFLICT DO NOTHING;
INSERT INTO directory_shared_contacts(user_id,address)
SELECT u.id,p.email FROM people p JOIN users u USING(username,uid_number)
JOIN shared s ON s.address=lower(p.email) WHERE u.migrated AND u.directory_managed ON CONFLICT DO NOTHING;
UPDATE users u SET email=c.address FROM directory_shared_contacts c WHERE u.id=c.user_id
AND u.email IS NULL AND NOT u.email_verified AND u.migrated AND u.directory_managed;
DO $$ BEGIN
IF EXISTS(TABLE originals EXCEPT SELECT u.username,u.uid_number,p.dn,p.attributes
 FROM users u JOIN directory_source_profiles p ON u.id=p.user_id)
OR EXISTS(SELECT FROM users u JOIN shared s ON s.address=lower(u.email)
 WHERE u.state<>'deleted' AND (u.email_verified OR NOT u.directory_contact_only))
OR EXISTS(SELECT username,uid_number,gid_number,email,shell,home_directory,state,expires_on FROM people
 EXCEPT SELECT username,uid_number,gid_number,email,shell,home_directory,state,expires_on
 FROM users WHERE migrated AND directory_managed AND password_hash IS NULL)
OR EXISTS(SELECT gid_number,name,member_uids FROM memberships EXCEPT SELECT gid_number,name,member_uids FROM directory_groups WHERE provenance <> 'resource_group')
THEN RAISE EXCEPTION 'Directory conflicts with portal records'; END IF;
END $$;
{academic}
{Path(__file__).with_name('directory_groups.sql').read_text(encoding='utf8')}
{'ROLLBACK' if preview else 'COMMIT'};
"""
    proc = subprocess.run(['docker','exec','-i','-u','postgres',container,'psql','-X','-v','ON_ERROR_STOP=1','-d','lab'],
                          input=sql.encode(),stderr=subprocess.PIPE)
    if proc.returncode:
        sys.exit(proc.stderr.splitlines()[0][:160].decode(errors='replace'))


if __name__ == '__main__':
    parser=argparse.ArgumentParser()
    parser.add_argument('source')
    parser.add_argument('restored')
    parser.add_argument('--apply-to-container')
    parser.add_argument('--academic-policy')
    parser.add_argument('--preview',action='store_true')
    args=parser.parse_args()
    source=read(args.source)
    compare(source,read(args.restored))
    users,groups=project(source)
    policy=json.loads(Path(args.academic_policy).read_text(encoding='utf8')) if args.academic_policy else None
    profiles=academic_profiles(source,policy) if policy else []
    if profiles:
        print('Labs:',Counter(p['lab'] for p in profiles),'levels:',Counter(p['student_level'] for p in profiles))
    if args.apply_to_container:
        apply(users,groups,args.apply_to_container,profiles,policy,args.preview,originals=source_profiles(source))
