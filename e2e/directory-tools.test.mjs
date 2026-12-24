import assert from "node:assert/strict";
import {readFileSync as hostReadFileSync} from "node:fs";
import test from "node:test";
import vm from "node:vm";

const deployUrl = new URL("../deploy/", import.meta.url);
const source = name => hostReadFileSync(new URL(name, deployUrl), "utf8");
const stripImports = text => text.replace(/^import .*?;\r?\n/gm, "").replace(/^export /gm, "");

function inVm(text, bindings, tail = "") {
  const context = vm.createContext({...bindings});
  vm.runInContext(stripImports(text) + "\n" + tail, context, {timeout: 2000});
  return context;
}

function memoryFiles(initial = {}) {
  const files = new Map(Object.entries(initial).map(([name, value]) => [name, Buffer.from(value)]));
  return {
    files,
    readFileSync(name, encoding) {
      const key = String(name);
      if (!files.has(key)) throw new Error("Missing fixture: " + key);
      const data = files.get(key);
      return encoding ? data.toString(encoding) : data;
    },
  };
}

function ldifTools(fileMap) {
  const context = inVm(source("ldif.mjs"), {
    readFileSync: fileMap.readFileSync,
    openSync: () => 1,
    closeSync: () => {},
    fchownSync: () => {},
    fchmodSync: () => {},
    writeFileSync: () => {},
    constants: {O_WRONLY: 1, O_CREAT: 2, O_NOFOLLOW: 4, O_EXCL: 8, O_TRUNC: 16},
    TextDecoder,
    Buffer,
  }, "globalThis.ldif = {decode, records, directive, save};");
  return context.ldif;
}

function importer(fileMap, opts = {}) {
  let spawned;
  const tools = ldifTools(fileMap);
  const scriptText = stripImports(source("directory_import.mjs"))
    .replace("new URL(name, import.meta.url)", "name");
  const context = vm.createContext({
    ...tools,
    readFileSync: fileMap.readFileSync,
    parseArgs: () => ({
      values: opts.values ?? {},
      positionals: opts.positionals ?? ["source.ldif", "restored.ldif"],
    }),
    spawnSync: (...args) => {
      spawned = args;
      return {error: null, status: 0, stderr: Buffer.alloc(0)};
    },
    console: {log() {}},
    process: {exit(code) { throw new Error("process.exit(" + code + ")"); }},
    Buffer,
  });
  vm.runInContext(scriptText + "\nglobalThis.importer = {read, compare, project, apply};", context, {timeout: 2000});
  return {api: context.importer, get spawned() { return spawned; }};
}

const userLdif = `dn: uid=alice,cn=users,dc=example,dc=test
objectClass: top
objectClass: posixAccount
uid: alice
uidNumber: 1001
gidNumber: 100
cn: Alice Example
displayName: Alice Example
userPassword: {SSHA}synthetic-fixture
homeDirectory: /home/alice
loginShell: /bin/bash
mail: alice@example.test

`;
const groupLdif = `dn: cn=developers,cn=groups,dc=example,dc=test
objectClass: top
objectClass: posixGroup
cn: developers
gidNumber: 100
memberUid: alice
description: Development group
`;
const directoryFixture = userLdif + groupLdif;

test("LDIF parser unfolds lines and decodes base64 values", () => {
  const files = memoryFiles({"source.ldif": "dn: cn=entry,dc=example\ndescription: long\n value\ncn:: 5p2O5piO\n"});
  const ldif = ldifTools(files);
  const rows = [...ldif.records("source.ldif")];
  assert.equal(rows.length, 1);
  assert.equal(ldif.decode(rows[0].find(([key]) => key === "description")[1]), "longvalue");
  assert.equal(ldif.decode(rows[0].find(([key]) => key === "cn")[1]), "李明");
});

test("LDIF parser rejects malformed lines, invalid base64, and unsafe directives", () => {
  const badLine = ldifTools(memoryFiles({"bad.ldif": "dn: x\nnot a field\n"}));
  assert.throws(() => [...badLine.records("bad.ldif")], /Invalid LDIF line/);
  const badBase64 = ldifTools(memoryFiles({"bad.ldif": "dn:: ???\n"}));
  assert.throws(() => [...badBase64.records("bad.ldif")], /Invalid LDIF base64/);
  assert.throws(() => badLine.directive("value\naccess to *"), /Invalid LDAP configuration value/);
});

test("directory editor config generator writes a protected editor database config offline", () => {
  const saved = new Map();
  const input = `suffix "dc=example,dc=test"\nmoduleload back_mdb\ndatabase mdb\naccess to attrs=sambaPasswordHistory by * read\noverlay syncprov\n`;
  const context = inVm(source("directory_editor_config.mjs"), {
    existsSync: () => false,
    readFileSync: () => input,
    randomBytes: size => Buffer.alloc(size, 0x61),
    resolve: name => name,
    execFileSync: (program, args, options) => {
      assert.equal(program, "docker");
      assert.ok(args.includes("--network"));
      assert.equal(options.encoding, "utf8");
      return "{ARGON2}synthetic-verifier";
    },
    directive: value => {
      if (!value || /[\r\n\0]/.test(value)) throw new Error("Invalid LDAP configuration value");
      return value;
    },
    save: (path, content, exclusive) => saved.set(path, {content, exclusive}),
    Buffer,
  });
  const generated = saved.get("ldap/editor.conf");
  assert.ok(generated);
  assert.equal(generated.exclusive, undefined);
  assert.match(generated.content, /^localSSF 128\n/);
  assert.match(generated.content, /moduleload smbk5pwd\nmoduleload argon2\npassword-hash \{ARGON2\}/);
  assert.match(generated.content, /access to dn\.exact="uid=root,cn=users,dc=example,dc=test" by dn\.exact="cn=editor,dc=directory-editor" none/);
  assert.match(generated.content, /rootpw \{ARGON2\}synthetic-verifier/);
});

test("Synology config generator filters ppolicy schema and optionally creates reader database", () => {
  const files = memoryFiles({
    "backup/cn=schema/{0}core.ldif": "dn: cn=schema\nolcAttributeTypes: ( 1.2 NAME 'fixtureAttr' )\nolcObjectClasses: ( 1.3 NAME 'fixtureClass' SUP top )\n",
    "backup/cn=schema/{2}ppolicy.ldif": "dn: cn=ppolicy\nolcAttributeTypes: ( 9.9 NAME 'ppolicyOnly' )\n",
    "backup/access.ldif": "dn: cn=config\nolcSuffix: dc=example,dc=test\nolcRootDN: cn=admin,dc=example,dc=test\nolcRootPW: {SSHA}fixture\n",
    ".secrets/sso-reader-verifier": "{ARGON2}reader-fixture\n",
  });
  const saved = new Map();
  const ldif = ldifTools(files);
  const build = readerPresent => inVm(source("synology_config.mjs"), {
    ...ldif,
    existsSync: name => readerPresent && name === ".secrets/sso-reader-verifier",
    readFileSync: files.readFileSync,
    readdirSync: () => ["{2}ppolicy.ldif", "{0}core.ldif", "readme.txt"],
    save: (path, content) => saved.set(path, content),
    console: {log() {}},
  });
  build(false);
  const base = saved.get("ldap/slapd.conf");
  assert.match(base, /attributetype \( 1\.2 NAME 'fixtureAttr' \)/);
  assert.doesNotMatch(base, /ppolicyOnly/);
  assert.match(base, /suffix "dc=example,dc=test"/);
  assert.doesNotMatch(base, /suffix "dc=portal-services"/);
  build(true);
  const withReader = saved.get("ldap/slapd.conf");
  assert.match(withReader, /suffix "dc=portal-services"/);
  assert.match(withReader, /rootpw \{ARGON2\}reader-fixture/);
});

test("LDIF comparison and preview import use fixture data and request rollback", () => {
  const files = memoryFiles({
    "source.ldif": directoryFixture,
    "restored.ldif": groupLdif + "\n" + userLdif,
    "directory_profiles.sql": "-- synthetic profile SQL fixture\n",
    "directory_groups.sql": "-- synthetic group SQL fixture\n",
  });
  const run = importer(files, {values: {"apply-to-container": "lab-db", preview: true}});
  const source = run.api.read("source.ldif");
  const restored = run.api.read("restored.ldif");
  assert.equal(source.size, 2);
  assert.doesNotThrow(() => run.api.compare(source, restored));
  const projected = run.api.project(source, null);
  assert.equal(projected.users.length, 1);
  assert.equal(projected.groups.length, 1);
  assert.equal(projected.users[0].username, "alice");
  assert.equal(projected.users[0].state, "active");
  assert.equal(run.spawned[0], "docker");
  assert.deepEqual(Array.from(run.spawned[1]), ["exec", "-i", "-u", "postgres", "lab-db", "psql", "-X", "-v", "ON_ERROR_STOP=1", "-d", "lab"]);
  assert.match(run.spawned[2].input, /ROLLBACK;/);
  assert.doesNotMatch(run.spawned[2].input, /COMMIT;/);
});

test("LDIF comparison reports changed attribute values", () => {
  const files = memoryFiles({
    "source.ldif": directoryFixture,
    "restored.ldif": directoryFixture,
  });
  const run = importer(files);
  files.files.set("different.ldif", Buffer.from(directoryFixture.replace("Alice Example", "Different Example")));
  assert.throws(() => run.api.compare(run.api.read("source.ldif"), run.api.read("different.ldif")), /process\.exit\(1\)/);
});

test("LDIF comparison reports an attribute that exists on only one side", () => {
  const files = memoryFiles({
    "source.ldif": directoryFixture,
    "restored.ldif": directoryFixture,
  });
  const run = importer(files);
  files.files.set("missing-attribute.ldif", Buffer.from(directoryFixture.replace("mail: alice@example.test\n", "")));
  assert.throws(
    () => run.api.compare(run.api.read("missing-attribute.ldif"), run.api.read("source.ldif")),
    /process\.exit\(1\)/,
  );
});
