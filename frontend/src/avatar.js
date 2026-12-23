import { button, esc, field } from "./ui.js";
export function avatarControlsFor(prefix = "") {
  return (
    '<div class="avatar-flow"><p class="muted">在本机裁剪后只上传 256 × 256 的 AVIF，不会上传原图。</p><div class="field"><label for="avatar-input">选择头像图片</label><input type="file" id="avatar-input" accept="image/*"></div><div id="avatar-crop" hidden><canvas id="avatar-preview" width="256" height="256" aria-label="头像裁剪预览，可拖动调整位置"></canvas><p class="muted">拖动预览调整位置，或使用下方滑块。</p><div class="slider-list">' +
    [
      ["z", "缩放", 1, 4, 1],
      ["x", "水平位置", 0, 1, 0.5],
      ["y", "垂直位置", 0, 1, 0.5],
    ]
      .map(([n, l, a, b, v]) =>
        field(n, l, {
          type: "range",
          fieldId: prefix + n,
          value: v,
          attrs: 'min="' + a + '" max="' + b + '" step="0.01"',
        }),
      )
      .join("") +
    "</div>" +
    button("avatar-save", "保存头像", "primary") +
    '</div><div class="form-error" role="alert" tabindex="-1" hidden></div></div>'
  )
    .replaceAll('id="avatar-', 'id="' + prefix + "avatar-")
    .replaceAll('for="avatar-', 'for="' + prefix + "avatar-");
}
export const avatarControls = avatarControlsFor();
let bmp, worker, cancelEncode;
export function cleanAvatar() {
  bmp?.close();
  bmp = null;
  cancelEncode?.();
  cancelEncode = null;
  worker?.terminate();
  worker = null;
}
function rect(root) {
  const s =
    Math.min(bmp.width, bmp.height) /
    Number(root.querySelector("[name=z]").value);
  return [
    (bmp.width - s) * Number(root.querySelector("[name=x]").value),
    (bmp.height - s) * Number(root.querySelector("[name=y]").value),
    s,
    s,
  ];
}
function resample(root) {
  const r = rect(root);
  let size = 256;
  while (size * 2 <= r[2] && size < 2048) size *= 2;
  const ctx = (c) => {
    const g = c.getContext("2d", { willReadFrequently: true });
    g.imageSmoothingEnabled = true;
    g.imageSmoothingQuality = "high";
    return g;
  };
  let c = document.createElement("canvas");
  c.width = c.height = size;
  ctx(c).drawImage(bmp, ...r, 0, 0, size, size);
  while (size > 256) {
    size /= 2;
    const d = document.createElement("canvas");
    d.width = d.height = size;
    ctx(d).drawImage(c, 0, 0, size, size);
    c = d;
  }
  return c;
}
export function wireAvatar(root, upload, done, prefix = "") {
  if (!root) return;
  const crop = root.querySelector("#" + prefix + "avatar-crop"),
    inp = root.querySelector("#" + prefix + "avatar-input"),
    btn = root.querySelector("[data-a=avatar-save]"),
    err = root.querySelector(".form-error");
  let seq = 0;
  const fail = (m) => {
    err.hidden = false;
    err.textContent = m;
    err.focus();
  };
  const draw = () => {
    if (!bmp) return;
    const c = crop.querySelector("canvas"),
      g = c.getContext("2d");
    g.clearRect(0, 0, 256, 256);
    g.drawImage(resample(root), 0, 0, 256, 256);
  };
  inp.onchange = async () => {
    const token = ++seq;
    cleanAvatar();
    crop.hidden = true;
    err.hidden = true;
    const file = inp.files[0];
    if (!file) return;
    if (file.size > 25 * 1024 * 1024) return fail("请选择小于 25 MiB 的图片。");
    try {
      const next = await createImageBitmap(file, {
        imageOrientation: "from-image",
      });
      if (token !== seq || !root.isConnected) {
        next.close();
        return;
      }
      if (next.width * next.height > 48000000) {
        next.close();
        throw Error("图片像素过大，请先在本机缩小。");
      }
      bmp = next;
      crop.hidden = false;
      draw();
    } catch (e) {
      fail(
        e.message.includes("像素")
          ? e.message
          : "浏览器不能解码此图片，未上传。请选择可在本机打开的图片。",
      );
    }
  };
  crop.oninput = draw;
  const preview = crop.querySelector("canvas");
  let drag;
  preview.style.touchAction = "none";
  preview.style.cursor = "grab";
  preview.onpointerdown = (e) => {
    if (!bmp) return;
    drag = {
      px: e.clientX,
      py: e.clientY,
      x: Number(root.querySelector("[name=x]").value),
      y: Number(root.querySelector("[name=y]").value),
    };
    preview.setPointerCapture(e.pointerId);
    preview.style.cursor = "grabbing";
  };
  preview.onpointermove = (e) => {
    if (!drag || !bmp) return;
    const d = rect(root)[2],
      scale = d / preview.getBoundingClientRect().width;
    const clamp = (v) => Math.max(0, Math.min(1, v));
    if (bmp.width > d)
      root.querySelector("[name=x]").value = clamp(
        drag.x - ((e.clientX - drag.px) * scale) / (bmp.width - d),
      );
    if (bmp.height > d)
      root.querySelector("[name=y]").value = clamp(
        drag.y - ((e.clientY - drag.py) * scale) / (bmp.height - d),
      );
    draw();
  };
  preview.onpointerup =
    preview.onpointercancel =
    preview.onlostpointercapture =
      () => {
        drag = null;
        preview.style.cursor = "grab";
      };
  btn.onclick = async () => {
    if (!bmp || btn.disabled) return;
    btn.disabled = true;
    inp.disabled = true;
    err.hidden = true;
    btn.textContent = "正在本机转码…";
    try {
      const c = resample(root),
        d = c.getContext("2d").getImageData(0, 0, 256, 256);
      worker = new Worker(new URL("./avatar-worker.js", import.meta.url), {
        type: "module",
      });
      const bytes = await new Promise((ok, no) => {
        cancelEncode = () => no(Error("裁剪已取消。"));
        worker.onmessage = ({ data }) =>
          data.error ? no(Error(data.error)) : ok(data.bytes);
        worker.onerror = () => no(Error("本机 AVIF 编码器未能启动，未上传。"));
        worker.postMessage({ size: 256, pixels: d.data.buffer }, [
          d.data.buffer,
        ]);
      });
      cancelEncode = null;
      worker.terminate();
      worker = null;
      if (!root.isConnected) return;
      btn.textContent = "正在上传头像…";
      await upload(new Blob([bytes], { type: "image/avif" }));
      done();
    } catch (e) {
      if (root.isConnected) fail(e.message);
    } finally {
      if (root.isConnected) {
        btn.disabled = false;
        inp.disabled = false;
        btn.textContent = "保存头像";
      }
    }
  };
}
