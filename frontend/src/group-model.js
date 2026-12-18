const SAFE_GID_MAX = 4294967294;
export const positiveId = (n) => Number.isSafeInteger(n) && n > 0;
export function groupDepartments(group) {
  const raw = Array.isArray(group.department_ids)
    ? group.department_ids
    : [group.department_id];
  return [...new Set(raw.filter(positiveId))].sort((a, b) => a - b);
}

export function parsePosixGid(input) {
  if (input === "") return null;
  if (typeof input !== "string" || !/^[0-9]{1,10}$/.test(input))
    throw Error(
      "POSIX GID 请填写 1000 至 4294967294（不含 65534）的整数，或留空。",
    );
  const n = Number(input);
  if (n < 1000 || n > SAFE_GID_MAX || n === 65534)
    throw Error(
      "POSIX GID 请填写 1000 至 4294967294（不含 65534）的整数，或留空。",
    );
  return n;
}
