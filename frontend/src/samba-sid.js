import { api, button, esc, field, form } from "./ui.js";

export const sambaSidEndpoint = "/admin/system/samba-sid";

export function sambaSidPrefix(input) {
  const prefix = String(input ?? "").trim();
  const parts =
    /^S-1-5-21-(0|[1-9][0-9]{0,9})-(0|[1-9][0-9]{0,9})-(0|[1-9][0-9]{0,9})$/.exec(
      prefix,
    );
  const numbers = parts?.slice(1).map(Number);
  if (
    !numbers ||
    numbers.every((part) => part === 0) ||
    numbers.some((part) => part > 4294967295)
  )
    throw Error(
      "请输入域 SID 前缀 S-1-5-21-数字-数字-数字，不要附加账户或组的编号。",
    );
  return prefix;
}

export async function sambaSidPanel() {
  const sections =
    '<section class="stack" aria-labelledby="samba-sid-heading"><div><div class="eyebrow">SMB 文件共享</div><h3 id="samba-sid-heading">Samba SID 前缀</h3></div>';
  try {
    const { prefix, locked } = await api(sambaSidEndpoint);
    if (typeof locked !== "boolean")
      throw Error("未取得 SID 锁定状态，请刷新后重试。");
    const current = sambaSidPrefix(prefix);
    const help =
      '<p class="muted">首次启动时自动生成。迁移群晖或其他 Samba 目录时，如需沿用旧域，须在分配新 SID 前填写原域前缀；导入时仍保留原有完整 SID。这里不会更改 Windows 本机账号用于远程桌面的 SID。</p>';
    if (locked)
      return (
        sections +
        '<p class="notice" role="status">已锁定。更换前缀可能导致原有 SMB 文件权限无法匹配已发放的 SID。</p>' +
        '<div><div class="field"><label for="f-prefix">域 SID 前缀</label>' +
        '<textarea id="f-prefix" readonly rows="2" dir="ltr" spellcheck="false" aria-describedby="help-prefix">' +
        esc(current) +
        '</textarea><small id="help-prefix">此值可以复制，但不能修改。</small></div></div>' +
        help +
        "</section>"
      );
    const input = field("prefix", "域 SID 前缀", {
      value: current,
      required: true,
      attrs:
        'dir="ltr" autocapitalize="off" autocomplete="off" spellcheck="false" maxlength="128"',
      help: "格式：S-1-5-21-数字-数字-数字；不含末尾的账户或组编号。",
    });
    return (
      sections +
      '<p class="notice">可在分配新 SID 前修改。发放后将锁定，避免破坏已有 SMB 文件访问权限。</p>' +
      form(
        "samba-sid",
        input,
        "保存 SID 前缀",
        "",
        button("reload", "刷新当前值", "secondary"),
      ) +
      help +
      "</section>"
    );
  } catch (e) {
    return (
      sections +
      '<p class="form-error" role="alert">未读取到 Samba SID：' +
      esc(e.message) +
      '</p><div class="form-actions">' +
      button("reload", "重新加载", "secondary") +
      "</div></section>"
    );
  }
}
