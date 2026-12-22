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

  function isTar(bytes) {
    if (bytes.length < 512) return false;
    return bytes[257] === 0x75 && bytes[258] === 0x73 && bytes[259] === 0x74 && bytes[260] === 0x61 && bytes[261] === 0x72;
  }

  function tarString(bytes, start, length) {
    let end = start;
    const limit = Math.min(bytes.length, start + length);
    while (end < limit && bytes[end] !== 0) end++;
    return new TextDecoder().decode(bytes.subarray(start, end)).trim();
  }

  function tarSize(bytes, start, length) {
    const text = tarString(bytes, start, length).replace(/\0/g, "").trim();
    if (!text) return 0;
    return parseInt(text, 8) || 0;
  }

  function untar(bytes) {
    const files = [];
    let offset = 0;
    let longName = "";
    while (offset + 512 <= bytes.length) {
      const header = bytes.subarray(offset, offset + 512);
      offset += 512;
      let empty = true;
      for (let i = 0; i < 512; i++) {
        if (header[i] !== 0) { empty = false; break; }
      }
      if (empty) break;
      let name = longName || tarString(header, 0, 100);
      longName = "";
      const prefix = tarString(header, 345, 155);
      if (prefix) name = prefix + "/" + name;
      const size = tarSize(header, 124, 12);
      const type = header[156];
      const data = bytes.subarray(offset, Math.min(bytes.length, offset + size));
      offset += Math.ceil(size / 512) * 512;
      if (type === 76) {
        longName = tarString(data, 0, data.length);
        continue;
      }
      if (type !== 0 && type !== 48) continue;
      if (!name || name.endsWith("/")) continue;
      if (!looksLikeLog(name) && !/\.(?:tar|gz|zip|tgz)$/i.test(name)) continue;
      files.push({ name: name.split("/").pop(), bytes: data });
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
    if (isTar(bytes) || /\.tar$/i.test(name)) {
      const inner = untar(bytes);
      if (!inner.length) throw new Error("El archivo comprimido de Acquia no trae logs legibles.");
      for (let i = 0; i < inner.length; i++) {
        const nested = await expandBuffer(inner[i].name, inner[i].bytes);
        for (let j = 0; j < nested.length; j++) out.push(nested[j]);
      }
      return out;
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
