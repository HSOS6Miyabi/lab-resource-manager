import {readFileSync, openSync, closeSync, fchownSync, fchmodSync, writeFileSync, constants} from "node:fs";

const utf8 = new TextDecoder("utf-8", {fatal: true, ignoreBOM: true});
export const decode = bytes => utf8.decode(bytes);

export function* records(path) {
  const data = readFileSync(path).toString("latin1").replace(/\r\n/g, "\n").replace(/\n /g, "");
  for (const block of data.split("\n\n")) {
    const row = [];
    for (const line of block.split("\n")) {
      if (!line || line.startsWith("#")) continue;
      const parts = /^([\w.;-]+)(::?)(.*)$/.exec(line);
      if (!parts) throw Error("Invalid LDIF line");
      const [, key, sep, value] = parts;
      const raw = value.replace(/^[ \t]*/, "");
      if (sep === "::" && !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(raw)) {
        throw Error("Invalid LDIF base64");
      }
      row.push([key, Buffer.from(raw, sep === "::" ? "base64" : "latin1")]);
    }
    if (row.length) yield row;
  }
}

export function directive(value) {
  if (!value || /[\r\n\0]/.test(value)) throw Error("Invalid LDAP configuration value");
  return value;
}

export function save(path, content, exclusive = false) {
  const fd = openSync(path, constants.O_WRONLY | constants.O_CREAT | constants.O_NOFOLLOW |
    (exclusive ? constants.O_EXCL : constants.O_TRUNC), 0o600);
  try {
    fchmodSync(fd, 0o400);
    writeFileSync(fd, content);
    fchownSync(fd, 10001, 10001);
  } finally {
    closeSync(fd);
  }
}
