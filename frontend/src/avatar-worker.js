import avifModule from "@jsquash/avif/codec/enc/avif_enc.js";
import wasm from "@jsquash/avif/codec/enc/avif_enc.wasm?url";
import { defaultOptions } from "@jsquash/avif/meta.js";
let encoder;
self.onmessage = async ({ data }) => {
  try {
    encoder ??= avifModule({ locateFile: () => wasm });
    const m = await encoder;
    const bytes = m.encode(new Uint8Array(data.pixels), data.size, data.size, {
      ...defaultOptions,
      quality: 68,
      speed: 7,
    });
    if (!bytes?.byteLength) throw Error();
    self.postMessage({ bytes: bytes.buffer }, [bytes.buffer]);
  } catch {
    self.postMessage({ error: "本机 AVIF 转码未完成，未上传原图。" });
  }
};
