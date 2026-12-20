import { apiUrl } from "./app-location.js";
import { esc } from "./ui.js";

export function personCell(name, username, id, hasAvatar) {
  const title = name || username || "—";
  const subtitle = username && username !== title ? "<small>" + esc(username) + "</small>" : "";
  const image = hasAvatar && id
    ? '<img loading="lazy" decoding="async" alt="" src="' +
      esc(apiUrl("/admin/users/" + encodeURIComponent(id) + "/avatar")) + '">'
    : "";
  return '<span class="user-name-cell"><span class="monogram" aria-hidden="true">' +
    esc(Array.from(title)[0]) + image + "</span><span>" + esc(title) + subtitle + "</span></span>";
}
