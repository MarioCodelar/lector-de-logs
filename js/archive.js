(function (global) {
  function u16(view, offset) { return view.getUint16(offset, true); }
  function u32(view, offset) { return view.getUint32(offset, true); }

  function looksLikeLog(name) {
    const base = name.split("/").pop().toLowerCase();
    if (!base || base.startsWith(".")) return false;
    if (name.indexOf("__MACOSX") !== -1) return false;
    return /\.(log|txt|json|csv|gz)(\.\d+)?$/i.test(base) || /\.log\./i.test(base) || !/\.[a-z0-9]+$/i.test(base);
  }

  async function inflateRaw(bytes) {
    if (typeof DecompressionStream === "undefined") {
      throw new Error("Este navegador no puede descomprimir archivos.");
    }
    const stream = new Blob([bytes]).stream().pipeThrough(new DecompressionStream("deflate-raw"));
    return new Uint8Array(await new Response(stream).arrayBuffer());
  }

  async function gunzip(bytes) {
    if (typeof DecompressionStream === "undefined") {
      throw new Error("Este navegador no puede descomprimir gzip.");
    }
    const stream = new Blob([bytes]).stream().pipeThrough(new DecompressionStream("gzip"));
    return new Uint8Array(await new Response(stream).arrayBuffer());
  }

  function isGzip(bytes) {
    return bytes.length >= 2 && bytes[0] === 0x1f && bytes[1] === 0x8b;
  }

  function isZip(bytes) {
    return bytes.length >= 4 && bytes[0] === 0x50 && bytes[1] === 0x4b && (bytes[2] === 0x03 || bytes[2] === 0x05 || bytes[2] === 0x07);
  }

  function findEocd(view) {
    const min = Math.max(0, view.byteLength - 65557);
    for (let i = view.byteLength - 22; i >= min; i--) {
      if (u32(view, i) === 0x06054b50) return i;
    }
    return -1;
  }

  async function unzip(buffer) {
    const view = new DataView(buffer);
    const bytes = new Uint8Array(buffer);
    const eocd = findEocd(view);
    if (eocd < 0) throw new Error("ZIP no válido.");
    const count = u16(view, eocd + 10);
    let offset = u32(view, eocd + 16);
    const files = [];
    for (let i = 0; i < count; i++) {
      if (u32(view, offset) !== 0x02014b50) throw new Error("Directorio ZIP dañado.");
      const method = u16(view, offset + 10);
      const compSize = u32(view, offset + 20);
      const nameLen = u16(view, offset + 28);
      const extraLen = u16(view, offset + 30);
      const commentLen = u16(view, offset + 32);
      const localOff = u32(view, offset + 42);
      const name = new TextDecoder().decode(bytes.subarray(offset + 46, offset + 46 + nameLen));
      offset += 46 + nameLen + extraLen + commentLen;
      if (name.endsWith("/") || !looksLikeLog(name)) continue;
      if (u32(view, localOff) !== 0x04034b50) continue;
      const localNameLen = u16(view, localOff + 26);
      const localExtra = u16(view, localOff + 28);
      const dataStart = localOff + 30 + localNameLen + localExtra;
      const compressed = bytes.subarray(dataStart, dataStart + compSize);
      let raw;
      if (method === 0) raw = compressed;
      else if (method === 8) raw = await inflateRaw(compressed);
      else continue;
      files.push({ name: name.split("/").pop(), bytes: raw });
    }
    return files;
  }

  function decodeText(bytes) {
    const utf8 = new TextDecoder("utf-8", { fatal: false }).decode(bytes);
    if (utf8.indexOf("\uFFFD") === -1) return utf8;
    return new TextDecoder("windows-1252").decode(bytes);
  }

  async function expandBuffer(name, buffer) {
    let bytes = buffer instanceof Uint8Array ? buffer : new Uint8Array(buffer);
    const out = [];
    if (isZip(bytes)) {
      const inner = await unzip(bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength));
      for (let i = 0; i < inner.length; i++) {
        const nested = await expandBuffer(inner[i].name, inner[i].bytes);
        for (let j = 0; j < nested.length; j++) out.push(nested[j]);
      }
      return out;
    }
    if (isGzip(bytes) || /\.gz$/i.test(name)) {
      bytes = await gunzip(bytes);
      name = name.replace(/\.gz$/i, "");
    }
    out.push({ name: name, text: decodeText(bytes) });
    return out;
  }

  async function expandFile(file) {
    const buffer = await file.arrayBuffer();
    return expandBuffer(file.name, buffer);
  }

  global.LogArchive = {
    expandFile: expandFile,
    expandBuffer: expandBuffer,
    looksLikeLog: looksLikeLog
  };
})(typeof self !== "undefined" ? self : this);
