import {readFileSync} from "node:fs";
import {parseArgs} from "node:util";
import {spawnSync} from "node:child_process";
import {decode, records} from "./ldif.mjs";

function read(path) {
  const entries = new Map();
  for (const items of records(path)) {
    const row = Object.create(null);
    for (const [key, value] of items) (row[key.toLowerCase()] ??= []).push(value);
    if (row.dn?.length !== 1) throw Error("Expected one DN per record");
    const dn = decode(row.dn[0]);
    if (entries.has(dn)) throw Error("Duplicate DN");
    delete row.dn;
    for (const values of Object.values(row)) values.sort(Buffer.compare);
    entries.set(dn, row);
  }
  if (!entries.size) throw Error("Empty directory");
  return entries;
}

function compare(a, b) {
  const missing = [...a.keys()].filter(k => !b.has(k)).length + [...b.keys()].filter(k => !a.has(k)).length;
  if (missing) throw Error("DN differences: " + missing);
  const diff = Object.create(null);
  for (const [dn, x] of a) {
    const y = b.get(dn);
    for (const key of new Set([...Object.keys(x), ...Object.keys(y)])) {
      if (x[key]?.length !== y[key]?.length || x[key].some((v, i) => !v.equals(y[key][i]))) {
        diff[key] = (diff[key] ?? 0) + 1;
      }
    }
  }
  console.log("Entries:", a.size, "attribute differences:", diff);
  if (Object.keys(diff).length) process.exit(1);
}

function integer(value) {
  if (!/^-?\d+$/.test(value) || !Number.isSafeInteger(Number(value))) throw Error("Invalid directory integer");
  return Number(value);
}

function academic(get, row, policy, external) {
  const field = k => get(k, "").trim();
  const login = field("uid");
  const note = field("gecos");
  const details = [note, field("departmentnumber"), field("employeetype"), field("title")].join(" ");
  const name = note.split(/[-/（(]/, 1)[0].trim().replace(/^数科\d{4}/, "").replace(/(?<=[\u4e00-\u9fff])\d+$/, "");
  if (!/^(?:[\u4e00-\u9fff·]{2,12}|[A-Za-z]+(?: [A-Za-z]+)+)$/.test(name)) {
    throw Error("Unrecognized name for UID " + field("uidnumber"));
  }
  const labs = policy.labs.filter(k => details.includes(k));
  const numbers = new Set((field("employeenumber") + " " + note).match(/(?<!\d)20\d{2}(?:[A-Z]\d{5}|\d{6})(?!\d)/g));
  if (!numbers.size) {
    for (const mail of row.mail ?? []) {
      const match = /^(20\d{8})@nwafu\.edu\.cn$/i.exec(decode(mail));
      if (match) numbers.add(match[1]);
    }
  }
  const years = new Set(details.match(/(?<!\d)20\d{2}(?!\d)/g));
  if (labs.length > 1 || years.size > 1 || numbers.size > 1) throw Error("Conflicting academic data for UID " + field("uidnumber"));
  const [number = null] = numbers;
  const [year = number?.slice(0, 4)] = years;
  let level = policy.default_level;
  if (details.includes("本科")) level = "undergraduate";
  else if (/博士|硕士|研究生/.test(details)) level = "graduate";
  else if (external.has(login) || /外部人员|科研助理|EXTERNAL/.test(details)) level = null;
  return {username: login, uid_number: integer(field("uidnumber")), real_name: name, student_number: number,
    enrollment_year: year ? integer(year) : null, student_level: level, lab: (labs[0] ?? policy.default_lab) + "课题组"};
}

const fields = new Set("uid uidnumber gidnumber cn sn displayname gecos title employeenumber departmentnumber employeetype description mail telephonenumber homephone mobile postaladdress apple-birthday apple-generateduid loginshell homedirectory memberof objectclass entryuuid createtimestamp modifytimestamp creatorsname modifiersname sambasid sambaprimarygroupsid sambahomepath sambaacctflags shadowexpire".split(/\s+/));
function project(entries, policy) {
  const users = [], groups = [], originals = [], profiles = [];
  const external = new Set();
  for (const row of entries.values()) {
    if (row.cn?.length === 1 && decode(row.cn[0]) === "externs") {
      for (const uid of row.memberuid ?? []) external.add(decode(uid));
    }
  }
  for (const [dn, row] of entries) {
    const get = (key, fallback = null) => row[key] ? decode(row[key][0]) : fallback;
    const classes = (row.objectclass ?? []).map(decode);
    if (classes.includes("posixAccount")) {
      const username = get("uid"), uid_number = integer(get("uidnumber"));
      if (!username) throw Error("Missing POSIX login");
      users.push({username, uid_number, gid_number: integer(get("gidnumber")), real_name: get("displayname", get("cn")),
        email: row.mail?.length === 1 ? get("mail") : null, shell: get("loginshell"), home_directory: get("homedirectory"),
        state: !row.userpassword || get("sambaacctflags", "").includes("D") ? "disabled" : "active",
        expiry: integer(get("shadowexpire", "-1"))});
      const attributes = Object.fromEntries(Object.entries(row).filter(([k]) => fields.has(k)).map(([k,v]) => [k, v.map(decode)]));
      originals.push({username, uid_number, dn, attributes});
      if (policy && !policy.exclude.includes(username.trim())) profiles.push(academic(get, row, policy, external));
    }
    if (classes.includes("posixGroup")) {
      groups.push({gid_number: integer(get("gidnumber")), name: get("cn"), description: get("description", ""),
        member_uids: (row.memberuid ?? []).map(decode)});
    }
  }
  if (!users.length || !groups.length) throw Error("Missing POSIX identities");
  console.log("Users:", users.length, "groups:", groups.length, "memberships:", groups.reduce((n,g) => n + g.member_uids.length, 0));
  return {users, groups, originals, profiles};
}

function apply({users, groups, originals, profiles}, container, policy, preview) {
  if (!/^[a-zA-Z0-9][a-zA-Z0-9_.-]*$/.test(container)) throw Error("Invalid database container");
  const literal = data => "'" + JSON.stringify(data).replaceAll("'", "''") + "'::jsonb";
  const script = name => readFileSync(new URL(name, import.meta.url), "utf8");
  let academic = "";
  if (policy) {
    const labs = policy.labs.map(name => ({name: name + "课题组", department: policy.department}));
    academic = `
CREATE TEMP TABLE wanted_labs ON COMMIT DROP AS
SELECT * FROM jsonb_to_recordset(${literal(labs)}) AS t(name text,department text);
INSERT INTO departments(name) SELECT DISTINCT department FROM wanted_labs ON CONFLICT(name) DO NOTHING;
INSERT INTO labs(name,department_id)
SELECT w.name,d.id FROM wanted_labs w JOIN departments d ON d.name=w.department ON CONFLICT(name) DO NOTHING;
CREATE TEMP TABLE academic ON COMMIT DROP AS
SELECT p.*,l.id lab_id,l.department_id
FROM jsonb_to_recordset(${literal(profiles)}) AS p(username text,uid_number bigint,real_name text,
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
IF (SELECT count(*) FROM academic)<>${profiles.length} OR EXISTS (
 SELECT username,uid_number,real_name,student_number,enrollment_year,student_level,lab_id,department_id FROM academic
 EXCEPT SELECT username,uid_number,real_name,student_number,enrollment_year,student_level,lab_id,department_id
 FROM users WHERE migrated AND directory_managed)
 OR EXISTS(SELECT user_id,resource_id FROM effective_grants EXCEPT TABLE grants_before)
 OR EXISTS(TABLE grants_before EXCEPT SELECT user_id,resource_id FROM effective_grants)
THEN RAISE EXCEPTION 'Academic profile or resource access conflict'; END IF;
END $$;
`;
  }
  const sql = `
BEGIN;
SET LOCAL standard_conforming_strings=on;
SET LOCAL ROLE lab_app;
SELECT pg_advisory_xact_lock(6810379);
LOCK TABLE users, directory_groups IN SHARE ROW EXCLUSIVE MODE;
${script('directory_profiles.sql')}
CREATE TEMP TABLE grants_before ON COMMIT DROP AS SELECT user_id,resource_id FROM effective_grants;
DO $$ BEGIN
IF NOT EXISTS (SELECT FROM users WHERE role='admin' AND state='active' AND NOT migrated)
THEN RAISE EXCEPTION 'Initialize the local administrator first'; END IF;
END $$;
CREATE TEMP TABLE people ON COMMIT DROP AS
SELECT username,uid_number,gid_number,real_name,email,shell,home_directory,state,
       CASE WHEN expiry>0 THEN DATE '1970-01-01'+expiry-1 END AS expires_on
FROM jsonb_to_recordset(${literal(users)}) AS u(username text,uid_number bigint,gid_number bigint,
real_name text,email text,shell text,home_directory text,state text,expiry int);
CREATE TEMP TABLE memberships ON COMMIT DROP AS
SELECT * FROM jsonb_to_recordset(${literal(groups)}) AS g(gid_number bigint,name text,member_uids jsonb,description text);
CREATE TEMP TABLE originals ON COMMIT DROP AS
SELECT * FROM jsonb_to_recordset(${literal(originals)}) AS t(username text,uid_number bigint,dn text,attributes jsonb);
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
${academic}
${script('directory_groups.sql')}
${preview ? 'ROLLBACK' : 'COMMIT'};
`;
  const result = spawnSync("docker", ["exec", "-i", "-u", "postgres", container, "psql", "-X", "-v", "ON_ERROR_STOP=1", "-d", "lab"],
    {input: sql, stdio: ["pipe", "inherit", "pipe"]});
  if (result.error) throw result.error;
  if (result.status !== 0) throw Error("Directory import failed: " + result.stderr.toString().split("\n")[0].slice(0,160));
}

const {values, positionals} = parseArgs({allowPositionals: true, options: {
  "apply-to-container": {type: "string"}, "academic-policy": {type: "string"}, preview: {type: "boolean"}
}});
if (positionals.length !== 2) throw Error("Expected source and restored LDIF paths");
const source = read(positionals[0]);
compare(source, read(positionals[1]));
const policy = values["academic-policy"] ? JSON.parse(readFileSync(values["academic-policy"], "utf8")) : null;
const data = project(source, policy);
if (data.profiles.length) {
  for (const key of ["lab", "student_level"]) {
    const counts = Object.create(null);
    for (const p of data.profiles) counts[p[key]] = (counts[p[key]] ?? 0) + 1;
    console.log(key, counts);
  }
}
if (values["apply-to-container"]) apply(data, values["apply-to-container"], policy, values.preview);
