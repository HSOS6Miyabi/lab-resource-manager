//! Native, local-only LDAP migration planner. Parsing never writes to LDAP.
//! Keep inputs and optional manifests on a protected boundary; never log them.
#[path = "ldif_casefold.rs"]
mod ldif_casefold;
use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{File, OpenOptions},
    io::{self, Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

const MAX_INPUT: usize = 64 * 1024 * 1024;
pub const MAX_REPORT: usize = 16 * 1024 * 1024;
const MAX_RECORDS: usize = 100_000;
const MAX_LINE: usize = 1024 * 1024;
const MAX_RECORD_BYTES: usize = 4 * 1024 * 1024;
const MAX_VALUES: usize = 1_048_576;
const MAX_RECORD_VALUES: usize = 2048;
const MAX_DN: usize = 4096;
const MAX_ATTR: usize = 128;

const SAFE_CONTAINERS: &str =
    "top dcobject domain organizationalunit organizationalrole organization";
const CLASSES: &str = "top person organizationalperson inetorgperson posixaccount posixgroup groupofnames groupofuniquenames organizationalunit organizationalrole domain organization dcobject sambadomain sambasamaccount sambagroupmapping shadowaccount ldappublickey simplesecurityobject";
const ALLOWED: &str = "objectclass cn sn givenname displayname uid uidnumber gidnumber ou o dc mail description homedirectory loginshell gecos memberuid member uniquemember userpassword sshpublickey sambasid sambaprimarygroupsid sambadomainname sambadomainsid sambanextrid sambanextuserrid sambanextgrouprid sambagrouptype sambantpassword sambaacctflags sambapwdlastset sambapwdcanchange sambapwdmustchange sambakickofftime sambahomedrive sambahomepath sambaprofilepath sambalogonscript shadowlastchange shadowmax shadowmin shadowwarning shadowexpire shadowinactive manager telephonenumber initials title businesscategory";
const OPERATIONAL: &str = "entryuuid entrycsn creatorsname createtimestamp modifiersname modifytimestamp structuralobjectclass entrydn contextcsn subschemasubentry hassubordinates entryttl governingstructurerule";
const ATTR_CASEFOLD: &str = "dc ou o cn uid sambadomainname";
const VERIFIERS: &str =
    "SSHA SSHA256 SSHA512 SHA SHA256 SHA512 CRYPT ARGON2 PBKDF2 PBKDF2-SHA256 PBKDF2-SHA512";

fn word(set: &str, item: &str) -> bool {
    set.split_ascii_whitespace().any(|s| s == item)
}
fn casefold(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match ldif_casefold::CASEFOLD.binary_search_by_key(&c, |p| p.0) {
            Ok(i) => out.push_str(ldif_casefold::CASEFOLD[i].1),
            Err(_) => out.push(c),
        }
    }
    out
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Fault {
    pub code: &'static str,
    pub record: usize,
}
impl Fault {
    pub fn json(self) -> serde_json::Value {
        serde_json::json!({"ok":false,"error":self.code,"record":self.record})
    }
}
fn fault(code: &'static str, record: usize) -> Fault {
    Fault { code, record }
}
type Dn = Vec<(String, String)>;
type Attrs = BTreeMap<String, Vec<Zeroizing<Vec<u8>>>>;
type Counters = BTreeMap<&'static str, usize>;

/// Input paths are selected by the operator, never by a remote requester.
pub struct Options<'a> {
    pub source: &'a Path,
    pub target_snapshot: Option<&'a Path>,
    pub base_dn: &'a str,
    pub users_dn: Option<&'a str>,
    pub allowed_home_roots: &'a str,
    pub expected_seal: Option<&'a str>,
    pub require_verifiers: bool,
}
struct Entry {
    no: usize,
    dn: String,
    key: Dn,
    attrs: Attrs,
    classes: BTreeSet<String>,
}
struct Identity {
    uid: String,
    uid_number: u32,
}
impl Entry {
    fn vals(&self, key: &str) -> &[Zeroizing<Vec<u8>>] {
        self.attrs.get(key).map_or(&[], Vec::as_slice)
    }
    fn has(&self, cls: &str) -> bool {
        self.classes.contains(cls)
    }
    fn fail(&self, code: &'static str) -> Fault {
        fault(code, self.no)
    }
    fn one(&self, name: Field, required: bool) -> Result<Option<&[u8]>, Fault> {
        let vals = self.vals(name.tag);
        if vals.len() > 1 || (required && vals.is_empty()) {
            return Err(self.fail(name.cardinality));
        }
        Ok(vals.first().map(|b| b.as_slice()))
    }
    fn text(&self, name: Field, required: bool) -> Result<Option<&str>, Fault> {
        self.one(name, required)?
            .map(|b| std::str::from_utf8(b).map_err(|_| self.fail(name.utf8)))
            .transpose()
    }
    fn req(&self, name: Field) -> Result<&str, Fault> {
        self.text(name, true)?
            .ok_or_else(|| self.fail(name.cardinality))
    }
    fn number(&self, name: Field) -> Result<u32, Fault> {
        let text = self.req(name)?;
        if text.is_empty() || text.len() > 10 || !text.bytes().all(|b| b.is_ascii_digit()) {
            return Err(self.fail(name.invalid));
        }
        text.parse::<u32>()
            .ok()
            .filter(|n| *n > 0 && *n < u32::MAX)
            .ok_or_else(|| self.fail(name.invalid))
    }
    fn identity(&self) -> Result<Identity, Fault> {
        let name = self.req(UID)?.as_bytes();
        if name.is_empty()
            || name.len() > 128
            || name.eq_ignore_ascii_case(b"root")
            || !(name[0].is_ascii_alphanumeric() || name[0] == b'_')
            || !name
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || b"._$-".contains(b))
        {
            return Err(self.fail("unsupported_username"));
        }
        self.number(GIDNUMBER)?;
        Ok(Identity {
            uid: self.req(UID)?.to_ascii_lowercase(),
            uid_number: self.number(UIDNUMBER)?,
        })
    }
}

#[derive(Clone, Copy)]
struct Field {
    tag: &'static str,
    cardinality: &'static str,
    utf8: &'static str,
    invalid: &'static str,
}
macro_rules! fields {
    ($($name:ident:$tag:literal),* $(,)?) => { $(
        const $name: Field = Field{ tag:$tag, cardinality:concat!("missing_or_duplicate_",$tag),
        utf8:concat!("non_utf8_",$tag), invalid:concat!("invalid_",$tag) };
    )* };
}
fields!(UID:"uid", UIDNUMBER:"uidnumber", GIDNUMBER:"gidnumber", SID:"sambasid",
        HOME:"homedirectory", PASSWORD:"userpassword", NT:"sambantpassword",
        DISPLAY:"displayname", CN:"cn", MAIL:"mail", SHELL:"loginshell");

fn hex_digit(c: u8) -> Option<u8> {
    (c as char).to_digit(16).map(|i| i as u8)
}

/// A deliberately narrow single-AVA DN matcher. Never rewrites wire DNs.
fn dn_key(s: &str) -> Option<Dn> {
    if s.len() > MAX_DN || s.is_empty() {
        return None;
    }
    let b = s.as_bytes();
    let mut rdn = Vec::new();
    let mut pos = 0;
    while pos < b.len() {
        let start = pos;
        while pos < b.len() && b[pos].is_ascii_alphabetic() {
            pos += 1
        }
        let attr = s.get(start..pos)?.to_ascii_lowercase();
        if !word(ATTR_CASEFOLD, &attr) || b.get(pos) != Some(&b'=') {
            return None;
        }
        pos += 1;
        if matches!(b.get(pos), None | Some(b'#' | b' ' | b',')) {
            return None;
        }
        let mut bytes = Vec::new();
        while pos < b.len() && b[pos] != b',' {
            let c = b[pos];
            pos += 1;
            if c == b'\\' {
                let n = *b.get(pos)?;
                if let (Some(h), Some(l)) =
                    (hex_digit(n), b.get(pos + 1).and_then(|c| hex_digit(*c)))
                {
                    bytes.push(h * 16 + l);
                    pos += 2;
                } else if b",+\"\\<>;=# ".contains(&n) {
                    bytes.push(n);
                    pos += 1;
                } else {
                    return None;
                }
            } else {
                if b"\";+<>".contains(&c)
                    || c < 32
                    || (c == b' ' && (pos == b.len() || b[pos] == b','))
                {
                    return None;
                }
                bytes.push(c);
            }
        }
        let val = std::str::from_utf8(&bytes).ok()?;
        if val.is_empty() || val.chars().any(|c| c < ' ') || rdn.len() == 64 {
            return None;
        }
        rdn.push((attr, casefold(val)));
        if pos < b.len() {
            pos += 1;
            if pos == b.len() {
                return None;
            }
        }
    }
    Some(rdn)
}
fn read_ldif(path: &Path) -> Result<Zeroizing<Vec<u8>>, Fault> {
    use std::io::ErrorKind;
    let f: File = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
        .map_err(|e| {
            if e.raw_os_error() == Some(libc::ELOOP) || e.kind() == ErrorKind::PermissionDenied {
                fault("input_must_be_private_regular_file", 0)
            } else {
                fault("io_or_configuration_error", 0)
            }
        })?;
    let m = f
        .metadata()
        .map_err(|_| fault("io_or_configuration_error", 0))?;
    if !m.is_file()
        || m.mode() & 0o077 != 0
        || m.nlink() != 1
        || m.uid() != unsafe { libc::geteuid() }
    {
        return Err(fault("input_must_be_private_regular_file", 0));
    }
    if m.len() > MAX_INPUT as u64 {
        return Err(fault("input_too_large", 0));
    }
    let mut raw = Zeroizing::new(Vec::with_capacity(m.len() as usize + 1));
    f.take(m.len() + 1)
        .read_to_end(&mut raw)
        .map_err(|_| fault("io_or_configuration_error", 0))?;
    if raw.len() > MAX_INPUT {
        return Err(fault("input_too_large", 0));
    }
    if raw.len() != m.len() as usize {
        return Err(fault("input_changed_during_read", 0));
    }
    Ok(raw)
}

fn entries(raw: &[u8], base: &Dn) -> Result<Vec<Entry>, Fault> {
    let mut p = Parser {
        base,
        out: Vec::new(),
        attrs: BTreeMap::new(),
        total_vals: 0,
        record_values: 0,
        record_bytes: 0,
        saw_version: false,
    };
    let mut prior: Option<Zeroizing<Vec<u8>>> = None;
    for physical in raw.split(|&b| b == b'\n') {
        let physical = physical.strip_suffix(b"\r").unwrap_or(physical);
        if physical.len() > MAX_LINE {
            return Err(fault("line_too_large", 0));
        }
        if let Some(extra) = physical.strip_prefix(b" ") {
            let s = prior
                .as_mut()
                .filter(|s| !s.is_empty())
                .ok_or(fault("invalid_continuation", 0))?;
            if s.len() + extra.len() > MAX_LINE {
                return Err(fault("line_too_large", 0));
            }
            s.extend_from_slice(extra);
        } else {
            if let Some(prior) = prior.take() {
                p.line(&prior)?;
            }
            prior = Some(Zeroizing::new(physical.to_vec()));
        }
    }
    if let Some(prior) = prior {
        p.line(&prior)?;
    }
    p.flush()?;
    Ok(p.out)
}

struct Parser<'a> {
    base: &'a Dn,
    out: Vec<Entry>,
    attrs: Attrs,
    total_vals: usize,
    record_values: usize,
    record_bytes: usize,
    saw_version: bool,
}
impl Parser<'_> {
    fn flush(&mut self) -> Result<(), Fault> {
        if self.attrs.is_empty() {
            return Ok(());
        }
        let no = self.out.len() + 1;
        let mut attrs = std::mem::take(&mut self.attrs);
        let dns = attrs
            .remove("dn")
            .filter(|v| v.len() == 1)
            .ok_or(fault("invalid_dn", no))?;
        let dn = std::str::from_utf8(&dns[0])
            .map_err(|_| fault("invalid_dn", no))?
            .to_owned();
        let key = dn_key(&dn).ok_or(fault("unsupported_or_invalid_dn", no))?;
        if !key.ends_with(self.base) {
            return Err(fault("outside_base", no));
        }
        let classes = attrs
            .get("objectclass")
            .iter()
            .flat_map(|x| x.iter())
            .map(|b| std::str::from_utf8(b).unwrap_or("").to_ascii_lowercase())
            .collect();
        self.out.push(Entry {
            no,
            dn,
            key,
            attrs,
            classes,
        });
        self.record_bytes = 0;
        self.record_values = 0;
        Ok(())
    }
    fn line(&mut self, line: &[u8]) -> Result<(), Fault> {
        if line.starts_with(b"#") {
            return Ok(());
        }
        if line.is_empty() {
            return self.flush();
        }
        if !self.saw_version
            && self.attrs.is_empty()
            && self.out.is_empty()
            && line.eq_ignore_ascii_case(b"version: 1")
        {
            self.saw_version = true;
            return Ok(());
        }
        let no = self.out.len() + 1;
        if no > MAX_RECORDS {
            return Err(fault("too_many_entries", 0));
        }
        self.record_bytes += line.len();
        self.record_values += 1;
        self.total_vals += 1;
        if self.total_vals > MAX_VALUES
            || self.record_values > MAX_RECORD_VALUES
            || self.record_bytes > MAX_RECORD_BYTES
        {
            return Err(fault("too_many_attribute_values", no));
        }
        let pos = line
            .iter()
            .position(|&b| b == b':')
            .ok_or(fault("bad_attribute_or_option", no))?;
        let (name, rest) = (&line[..pos], &line[pos + 1..]);
        if name.is_empty()
            || name.len() > MAX_ATTR
            || !name[0].is_ascii_alphabetic()
            || !name.iter().all(|b| b.is_ascii_alphanumeric() || *b == b'-')
        {
            return Err(fault("bad_attribute_or_option", no));
        }
        let name = std::str::from_utf8(name)
            .map_err(|_| fault("bad_attribute_or_option", no))?
            .to_ascii_lowercase();
        if matches!(
            name.as_str(),
            "changetype" | "control" | "include" | "version"
        ) {
            return Err(fault("unsupported_change_or_control", no));
        }
        if rest.starts_with(b"<") {
            return Err(fault("external_value_forbidden", no));
        }
        let value = if let Some(enc) = rest.strip_prefix(b":") {
            // Decode into a guarded allocation; invalid trailing bytes cannot leak via diagnostics.
            let mut dec = Zeroizing::new(vec![0; enc.len()]);
            let size = BASE64
                .decode_slice(skip_spaces(enc), &mut dec)
                .map_err(|_| fault("invalid_base64", no))?;
            dec.truncate(size);
            dec
        } else {
            Zeroizing::new(skip_spaces(rest).to_vec())
        };
        self.attrs.entry(name).or_default().push(value);
        Ok(())
    }
}

fn skip_spaces(s: &[u8]) -> &[u8] {
    &s[s.iter().take_while(|&&b| b == b' ').count()..]
}

fn sane_sid(s: &str) -> bool {
    let Some(s) = s.strip_prefix("S-1-") else {
        return false;
    };
    let mut count = 0;
    for p in s.split('-') {
        count += 1;
        if p.is_empty() || p.len() > 20 || !p.bytes().all(|x| x.is_ascii_digit()) {
            return false;
        }
    }
    (2..=15).contains(&count)
}

#[derive(Default)]
struct Index<'a> {
    dn: BTreeMap<Dn, &'a Entry>,
    uid: BTreeSet<String>,
    uidnumber: BTreeSet<u32>,
    group_gid: BTreeSet<u32>,
    sambasid: BTreeSet<&'a str>,
}
impl<'a> Index<'a> {
    fn add(&mut self, e: &'a Entry) -> Result<(), Fault> {
        if self.dn.insert(e.key.clone(), e).is_some() {
            return Err(e.fail("duplicate_dn"));
        }
        if e.has("posixaccount") {
            let id = e.identity()?;
            if !self.uid.insert(id.uid) {
                return Err(e.fail("duplicate_uid"));
            }
            if !self.uidnumber.insert(id.uid_number) {
                return Err(e.fail("duplicate_uidnumber"));
            }
        }
        if e.has("posixgroup") && !self.group_gid.insert(e.number(GIDNUMBER)?) {
            return Err(e.fail("duplicate_group_gid"));
        }
        if let Some(s) = e.text(SID, false)?.filter(|s| !s.is_empty()) {
            if !sane_sid(s) {
                return Err(e.fail("invalid_sid"));
            }
            if !self.sambasid.insert(s) {
                return Err(e.fail("duplicate_sambasid"));
            }
        }
        Ok(())
    }
}

impl Entry {
    fn check(
        &self,
        both: &Index<'_>,
        base: &Dn,
        c: &mut Counters,
        w: &mut Counters,
    ) -> Result<(), Fault> {
        if self.key.len() > base.len() && !both.dn.contains_key(&self.key[1..]) {
            return Err(self.fail("parent_missing"));
        }
        if ["person", "organizationalperson", "inetorgperson"]
            .iter()
            .any(|z| self.has(z))
            && (self.vals("cn").is_empty() || self.vals("sn").is_empty())
        {
            return Err(self.fail("missing_person_naming_fields"));
        }
        if !self.has("posixaccount")
            && (!self.vals("userpassword").is_empty() || !self.vals("sambantpassword").is_empty())
        {
            return Err(self.fail("nonposix_verifier_mapping_required"));
        }
        if self.has("posixaccount") {
            *c.entry("users").or_default() += 1;
            if !both.group_gid.contains(&self.number(GIDNUMBER)?) {
                return Err(self.fail("primary_group_missing"));
            }
            let home = self.req(HOME)?;
            if !home.starts_with('/') || home.chars().any(|v| v < ' ') {
                return Err(self.fail("invalid_homedirectory"));
            }
            let keys = self.vals("sshpublickey");
            if keys.len() > 64 {
                return Err(self.fail("ssh_key_review_required"));
            }
            for key in keys {
                match std::str::from_utf8(key) {
                    Ok(s)
                        if !s.trim().is_empty()
                            && key.len() <= 8192
                            && !s.chars().any(|x| x < ' ' || x == '\u{7f}') =>
                    {
                        ()
                    }
                    _ => return Err(self.fail("ssh_key_review_required")),
                }
            }
            if let Some(b) = self.one(PASSWORD, false)?.filter(|v| !v.is_empty()) {
                let (scheme, value) = if b.first() == Some(&b'{') {
                    b.iter()
                        .position(|v| *v == b'}')
                        .map(|i| (&b[1..i], &b[i + 1..]))
                } else {
                    None
                }
                .ok_or_else(|| self.fail("unsupported_or_cleartext_password"))?;
                if scheme.is_empty()
                    || scheme.len() > 32
                    || !scheme
                        .iter()
                        .all(|c| c.is_ascii_alphanumeric() || b"_-".contains(c))
                    || value.is_empty()
                    || !value.iter().all(|c| c.is_ascii_graphic())
                {
                    return Err(self.fail("unsupported_or_cleartext_password"));
                }
                let scheme = std::str::from_utf8(scheme)
                    .map_err(|_| self.fail("password_scheme_mapping_required"))?;
                if !word(VERIFIERS, &scheme.to_ascii_uppercase()) {
                    return Err(self.fail("password_scheme_mapping_required"));
                }
                *c.entry("ldap_verifiers").or_default() += 1;
            } else {
                *w.entry("missing_ldap_verifier").or_default() += 1;
            }
            if let Some(s) = self.one(NT, false)?.filter(|v| !v.is_empty()) {
                if s.len() != 32
                    || !s.iter().all(|c| c.is_ascii_hexdigit())
                    || !self.has("sambasamaccount")
                {
                    return Err(self.fail("invalid_nt_verifier"));
                }
                *c.entry("smb_verifiers").or_default() += 1;
            } else {
                *w.entry("missing_smb_verifier").or_default() += 1;
            }
        }
        if self.has("sambasamaccount") && self.text(SID, false)?.is_none_or(str::is_empty) {
            return Err(self.fail("missing_samba_sid"));
        }
        if self.has("posixgroup") {
            *c.entry("groups").or_default() += 1;
        }
        for val in self.vals("memberuid") {
            let s = std::str::from_utf8(val).map_err(|_| self.fail("memberuid_unknown"))?;
            if !both.uid.contains(&casefold(s)) {
                return Err(self.fail("memberuid_unknown"));
            }
        }
        for key in ["member", "uniquemember"] {
            for val in self.vals(key) {
                let s = std::str::from_utf8(val).map_err(|_| self.fail("invalid_member_dn"))?;
                let dn = dn_key(s).ok_or(self.fail("unsupported_or_invalid_dn"))?;
                if !both.dn.contains_key(&dn) {
                    return Err(self.fail("member_dn_unknown"));
                }
            }
        }
        Ok(())
    }

    fn check_home(&self, roots: &[&str], parent: Option<&Dn>) -> Result<(), Fault> {
        if !self.has("posixaccount") {
            return Ok(());
        }
        let home = self.req(HOME)?;
        let username = self.req(UID)?;
        let path = home
            .strip_prefix('/')
            .ok_or_else(|| self.fail("invalid_homedirectory"))?;
        let mut parts = path.split('/');
        if parts.clone().any(|p| matches!(p, "" | "." | ".."))
            || parts.next_back() != Some(username)
            || !roots.iter().any(|r| {
                home.strip_prefix(r)
                    .is_some_and(|tail| tail.starts_with('/'))
            })
        {
            return Err(self.fail("home_path_mapping_required"));
        }
        if let Some(p) = parent {
            if self.key.len() != p.len() + 1
                || !self.key.ends_with(p)
                || self.key[0].0 != "uid"
                || self.key[0].1 != username.to_ascii_lowercase()
            {
                return Err(self.fail("login_dn_mapping_required"));
            }
        }
        Ok(())
    }
}

#[derive(Serialize)]
struct User<'a> {
    username: &'a str,
    uid_number: u32,
    gid_number: u32,
    real_name: Option<&'a str>,
    email: Option<&'a str>,
    shell: Option<&'a str>,
    home_directory: &'a str,
    ssh_public_keys: Vec<&'a str>,
}

#[derive(Serialize)]
struct Group<'a> {
    name: &'a str,
    gid_number: u32,
    member_uids: Vec<&'a str>,
    member_dns: Vec<&'a str>,
}

/// Optional protected metadata for local database reconciliation; deliberately excludes verifiers.
#[derive(Serialize, Default)]
pub struct Manifest<'a> {
    users: Vec<User<'a>>,
    groups: Vec<Group<'a>>,
}

/// Private implementation. Do not debug-format a plan or print its wire output.
pub struct Plan {
    staged: Vec<Entry>,
    counts: Counters,
    warnings: Counters,
    seal: String,
}

/// A borrowed LDAP add entry. DNs and attrs must remain within the protected directory boundary.
pub struct AddEntry<'p>(&'p Entry);
impl<'p> AddEntry<'p> {
    pub fn record(&self) -> usize {
        self.0.no
    }
    pub fn dn(&self) -> &'p str {
        &self.0.dn
    }
    pub fn classes(&self) -> impl Iterator<Item = &'p str> + '_ {
        self.0.classes.iter().map(String::as_str)
    }
    pub fn allowed_attributes(&self) -> impl Iterator<Item = (&'p str, Vec<&'p [u8]>)> + '_ {
        self.0
            .attrs
            .iter()
            .filter(|(k, _)| word(ALLOWED, k))
            .map(|(k, v)| (k.as_str(), v.iter().map(|v| v.as_slice()).collect()))
    }
    pub fn conflict_keys(&self) -> ConflictKeys<'p> {
        // Cardinality / syntax were already verified by planning.
        let user = self.0.has("posixaccount");
        let group = self.0.has("posixgroup");
        let attr = |f| {
            self.0
                .text(f, false)
                .ok()
                .flatten()
                .filter(|s| !s.is_empty())
        };
        ConflictKeys {
            dn: self.dn(),
            uid: if user { attr(UID) } else { None },
            uid_number: if user { attr(UIDNUMBER) } else { None },
            group_gid: if group { attr(GIDNUMBER) } else { None },
            samba_sid: attr(SID),
        }
    }
}
pub struct ConflictKeys<'p> {
    pub dn: &'p str,
    pub uid: Option<&'p str>,
    pub uid_number: Option<&'p str>,
    pub group_gid: Option<&'p str>,
    pub samba_sid: Option<&'p str>,
}

impl Plan {
    pub fn entries(&self) -> impl ExactSizeIterator<Item = AddEntry<'_>> {
        self.staged.iter().map(AddEntry)
    }
    pub fn seal(&self) -> &str {
        &self.seal
    }
    pub fn manifest(&self) -> Result<Manifest<'_>, Fault> {
        let mut m = Manifest::default();
        for e in &self.staged {
            if e.has("posixaccount") {
                let display = e.text(DISPLAY, false)?.filter(|v| !v.is_empty());
                let real_name = e.text(CN, false)?;
                m.users.push(User {
                    username: e.req(UID)?,
                    uid_number: e.number(UIDNUMBER)?,
                    gid_number: e.number(GIDNUMBER)?,
                    real_name: display.or(real_name),
                    email: e.text(MAIL, false)?,
                    shell: e.text(SHELL, false)?,
                    home_directory: e.req(HOME)?,
                    ssh_public_keys: e
                        .vals("sshpublickey")
                        .iter()
                        .map(|v| {
                            std::str::from_utf8(v).map_err(|_| e.fail("ssh_key_review_required"))
                        })
                        .collect::<Result<_, _>>()?,
                });
            }
            if e.has("posixgroup") {
                m.groups.push(Group {
                    name: e.req(CN)?,
                    gid_number: e.number(GIDNUMBER)?,
                    member_uids: e
                        .vals("memberuid")
                        .iter()
                        .map(|v| std::str::from_utf8(v).map_err(|_| e.fail("invalid_member_dn")))
                        .collect::<Result<_, _>>()?,
                    member_dns: e
                        .vals("member")
                        .iter()
                        .chain(e.vals("uniquemember"))
                        .map(|v| std::str::from_utf8(v).map_err(|_| e.fail("invalid_member_dn")))
                        .collect::<Result<_, _>>()?,
                });
            }
        }
        Ok(m)
    }
    /// Bounded JSON. Do not log or expose `include_manifest` / `internal_seal` output.
    pub fn dry_run_json(
        &self,
        include_manifest: bool,
        internal_seal: bool,
    ) -> Result<Vec<u8>, Fault> {
        #[derive(Serialize)]
        struct Report<'p> {
            ok: bool,
            adds: usize,
            counts: &'p Counters,
            warnings: &'p Counters,
            mode: &'static str,
            #[serde(skip_serializing_if = "Option::is_none")]
            internal_seal: Option<&'p str>,
            #[serde(skip_serializing_if = "Option::is_none")]
            manifest: Option<Manifest<'p>>,
        }
        let report = Report {
            ok: true,
            adds: self.staged.len(),
            counts: &self.counts,
            warnings: &self.warnings,
            mode: "dry_run",
            internal_seal: internal_seal.then_some(&self.seal),
            manifest: if include_manifest {
                Some(self.manifest()?)
            } else {
                None
            },
        };
        let mut out = BoundedOutput(Vec::new());
        serde_json::to_writer(&mut out, &report).map_err(|_| fault("manifest_too_large", 0))?;
        Ok(out.0)
    }
    /// RFC 2849 snapshot of add entries (no changetype, no output to stdout by caller).
    /// Includes opaque credentials; ONLY use with an authorized in-memory consumer.
    pub fn write_add_ldif(&self, mut out: impl Write) -> io::Result<()> {
        fn value(out: &mut impl Write, k: &str, v: &[u8]) -> io::Result<()> {
            let encoded = Zeroizing::new(BASE64.encode(v));
            // Fold so the on-wire format obeys RFC 2849 and round-trips at the parser's bound.
            let prefix = k.len() + 3;
            let width = 76usize.saturating_sub(prefix).max(1);
            write!(out, "{k}:: ")?;
            let (first, tail) = encoded.as_bytes().split_at(width.min(encoded.len()));
            out.write_all(first)?;
            out.write_all(b"\n")?;
            for part in tail.chunks(75) {
                out.write_all(b" ")?;
                out.write_all(part)?;
                out.write_all(b"\n")?;
            }
            Ok(())
        }
        for e in self.entries() {
            value(&mut out, "dn", e.dn().as_bytes())?;
            for (k, vals) in e.allowed_attributes() {
                for v in vals {
                    value(&mut out, k, v)?;
                }
            }
            out.write_all(b"\n")?;
        }
        Ok(())
    }
}

struct BoundedOutput(Vec<u8>);
impl Write for BoundedOutput {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        if self.0.len() + b.len() > MAX_REPORT {
            return Err(io::ErrorKind::FileTooLarge.into());
        }
        self.0.write(b)
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

pub fn preflight(o: &Options<'_>) -> Result<Plan, Fault> {
    let source = read_ldif(o.source)?;
    let target = o
        .target_snapshot
        .map(read_ldif)
        .transpose()?
        .unwrap_or_else(|| Zeroizing::new(Vec::new()));
    plan(&source, &target, o)
}

fn plan(source: &[u8], target: &[u8], o: &Options<'_>) -> Result<Plan, Fault> {
    let mut hash = Sha256::new();
    for part in [source, target, o.base_dn.as_bytes()] {
        hash.update((part.len() as u64).to_be_bytes());
        hash.update(part);
    }
    let seal = hex::encode(hash.finalize());
    if o.expected_seal
        .filter(|s| !s.is_empty())
        .is_some_and(|v| !bool::from(v.as_bytes().ct_eq(seal.as_bytes())))
    {
        return Err(fault("plan_inputs_changed", 0));
    }
    let base = dn_key(o.base_dn).ok_or(fault("unsupported_or_invalid_dn", 0))?;
    let new = entries(source, &base)?;
    let old = entries(target, &base)?;
    if new.is_empty() {
        return Err(fault("empty_source", 0));
    }
    let mut both = Index::default();
    for e in &old {
        both.add(e)?;
    }
    let mut staged = Vec::new();
    let mut seen = BTreeSet::new();
    let (mut counts, mut warnings) = (Counters::new(), Counters::new());
    for e in &new {
        if !seen.insert(&e.key) {
            return Err(e.fail("duplicate_dn"));
        }
        if e.classes.is_empty() {
            return Err(e.fail("missing_object_class"));
        }
        if let Some(dst) = both.dn.get(&e.key) {
            if e.classes == dst.classes && e.classes.iter().all(|z| word(SAFE_CONTAINERS, z)) {
                *counts.entry("unchanged_container").or_default() += 1;
                continue;
            }
            return Err(e.fail("destination_dn_exists"));
        }
        if !e.classes.iter().all(|s| word(CLASSES, s)) {
            return Err(e.fail("schema_mapping_required"));
        }
        if e.attrs
            .keys()
            .any(|k| !word(ALLOWED, k) && !word(OPERATIONAL, k))
        {
            return Err(e.fail("attribute_mapping_required"));
        }
        if e.attrs.keys().any(|k| word(OPERATIONAL, k)) {
            *warnings
                .entry("operational_attributes_omitted")
                .or_default() += 1;
        }
        staged.push(e);
    }
    for e in &staged {
        both.add(e)?;
    }
    for e in &staged {
        e.check(&both, &base, &mut counts, &mut warnings)?;
    }
    let roots: Vec<_> = o
        .allowed_home_roots
        .split(',')
        .map(|s| s.trim_end_matches('/'))
        .collect();
    if roots.iter().any(|root| {
        root.len() < 2
            || root.chars().any(char::is_control)
            || !root.starts_with('/')
            || root[1..].split('/').any(|s| matches!(s, "" | "." | ".."))
    }) {
        return Err(fault("invalid_home_roots", 0));
    }
    let parent = o
        .users_dn
        .map(|s| dn_key(s).ok_or(fault("unsupported_or_invalid_dn", 0)))
        .transpose()?;
    for e in &staged {
        e.check_home(&roots, parent.as_ref())?;
    }
    if o.require_verifiers && warnings.keys().any(|k| k.starts_with("missing_")) {
        return Err(fault("required_verifiers_missing", 0));
    }
    let mut ix: Vec<_> = staged.iter().map(|e| (e.key.len(), e.no)).collect();
    ix.sort_unstable();
    let mut src: Vec<_> = new.into_iter().map(Some).collect();
    let staged = ix
        .into_iter()
        .filter_map(|(_, no)| src[no - 1].take())
        .collect();
    Ok(Plan {
        staged,
        counts,
        warnings,
        seal,
    })
}
