export function localLogTime(value, endOfMinute = false) {
  const m = /^(\d{4})-(\d\d)-(\d\d)T(\d\d):(\d\d)(?::(\d\d))?$/.exec(value);
  if (!m) throw Error("请输入有效的日期和时间。");
  const [y, mo, d, h, min, sec] = m.slice(1).map((x) => Number(x || "0"));
  const date = new Date(value.length === 16 ? value + ":00" : value);
  if (
    y < 1 ||
    !Number.isFinite(+date) ||
    date.getFullYear() !== y ||
    date.getMonth() + 1 !== mo ||
    date.getDate() !== d ||
    date.getHours() !== h ||
    date.getMinutes() !== min ||
    date.getSeconds() !== sec
  ) {
    throw Error("请输入有效的本地日期和时间。");
  }
  if (endOfMinute && value.length === 16) {
    // Audit uses an inclusive upper bound; PostgreSQL stores microseconds.
    date.setTime(date.getTime() + 59000);
    return date.toISOString().replace(/\.000Z$/, ".999999Z");
  }
  return date.toISOString();
}

export function checkLogTimeOrder(params) {
  if (params.has("filter.from") && params.has("filter.to") &&
      Date.parse(params.get("filter.from")) > Date.parse(params.get("filter.to"))) {
    throw Error("起始时间不能晚于截止时间。");
  }
}

export const logWindowHint = "未指定范围时显示最近 7 天。只填截止时间时，从该时间往前查 7 天。";

export function checkPositiveLogInt64(value, label, { allowLeadingZeros = false } = {}) {
  const valid = allowLeadingZeros ? /^[0-9]+$/ : /^[1-9][0-9]*$/;
  const digits = value.replace(/^0+/, "");
  const max = "9223372036854775807";
  if (!valid.test(value) || !digits || digits.length > max.length ||
      (digits.length === max.length && digits > max)) {
    throw Error(label + "须为 1 至 9223372036854775807 的正整数。");
  }
}
