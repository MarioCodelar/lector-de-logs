(function (global) {
  const LEVELS = ["EMERG", "ALERT", "CRIT", "ERROR", "WARN", "NOTICE", "INFO", "DEBUG"];
  const MONTHS = {
    jan: 0, feb: 1, mar: 2, apr: 3, may: 4, jun: 5,
    jul: 6, aug: 7, sep: 8, oct: 9, nov: 10, dec: 11
  };

  function levelName(level) {
    if (level == null || level < 0 || level > 7) return "LOG";
    return LEVELS[level];
  }

  function severityFromText(text) {
    const t = text.toLowerCase();
    if (/\b(emergency|emerg)\b/.test(t)) return 0;
    if (/\balert\b/.test(t)) return 1;
    if (/\b(critical|crit)\b/.test(t)) return 2;
    if (/\b(fatal|parse error|error|exception|failed)\b/.test(t)) return 3;
    if (/\b(warn|warning)\b/.test(t)) return 4;
    if (/\b(notice|deprecated|strict)\b/.test(t)) return 5;
    if (/\b(info|information)\b/.test(t)) return 6;
    if (/\bdebug\b/.test(t)) return 7;
    return 6;
  }

  function httpLevel(status) {
    if (status >= 500) return 3;
    if (status >= 400) return 4;
    if (status >= 300) return 5;
    return 6;
  }

  function pad(n) { return String(n).padStart(2, "0"); }

  function formatTs(ts) {
    if (ts == null || Number.isNaN(ts)) return "—";
    const d = new Date(ts);
    return d.getFullYear() + "-" + pad(d.getMonth() + 1) + "-" + pad(d.getDate()) +
      " " + pad(d.getHours()) + ":" + pad(d.getMinutes()) + ":" + pad(d.getSeconds());
  }

  function formatTsShort(ts) {
    if (ts == null || Number.isNaN(ts)) return "—";
    const d = new Date(ts);
    return pad(d.getMonth() + 1) + "-" + pad(d.getDate()) + " " +
      pad(d.getHours()) + ":" + pad(d.getMinutes()) + ":" + pad(d.getSeconds());
  }

  function inferYear(month, day) {
    const now = new Date();
    let year = now.getFullYear();
    const candidate = new Date(year, month, day, 23, 59, 59);
    if (candidate.getTime() - now.getTime() > 2 * 86400000) year -= 1;
    return year;
  }

  function parseSyslogTime(mon, day, time) {
    const month = MONTHS[mon.slice(0, 3).toLowerCase()];
    if (month == null) return null;
    const parts = time.split(":").map(Number);
    const year = inferYear(month, Number(day));
    return new Date(year, month, Number(day), parts[0], parts[1], parts[2] || 0).getTime();
  }

  function parseApacheTime(value) {
    const m = value.match(/^(\d{1,2})\/([A-Za-z]{3})\/(\d{4}):(\d{2}):(\d{2}):(\d{2})(?:\.\d+)?\s*([+-]\d{4}|[A-Z]+)?$/);
    if (!m) return null;
    const month = MONTHS[m[2].toLowerCase()];
    if (month == null) return null;
    const iso = m[3] + "-" + pad(month + 1) + "-" + pad(Number(m[1])) + "T" + m[4] + ":" + m[5] + ":" + m[6];
    if (m[7] && /^[+-]\d{4}$/.test(m[7])) {
      const off = m[7];
      return Date.parse(iso + off.slice(0, 3) + ":" + off.slice(3));
    }
    return Date.parse(iso + "Z");
  }

  function parsePhpTime(value) {
    const m = value.match(/^(\d{1,2})-([A-Za-z]{3})-(\d{4})\s+(\d{2}):(\d{2}):(\d{2})(?:\.\d+)?\s*(.*)$/);
    if (!m) return null;
    const month = MONTHS[m[2].toLowerCase()];
    if (month == null) return null;
    const zone = (m[7] || "").trim();
    const stamp = Date.UTC(Number(m[3]), month, Number(m[1]), Number(m[4]), Number(m[5]), Number(m[6]));
    if (!zone || /^(UTC|GMT)$/i.test(zone)) return stamp;
    const asLocal = new Date(Number(m[3]), month, Number(m[1]), Number(m[4]), Number(m[5]), Number(m[6])).getTime();
    return asLocal;
  }

  function parseLooseTime(line) {
    let m = line.match(/^\[?(\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\]?/);
    if (m) {
      const ts = Date.parse(m[1].replace(" ", "T"));
      if (!Number.isNaN(ts)) return { ts: ts, rest: line.slice(m[0].length).trim() };
    }
    m = line.match(/^([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d{2}:\d{2}:\d{2})\s+/);
    if (m) return { ts: parseSyslogTime(m[1], m[2], m[3]), rest: line.slice(m[0].length) };
    m = line.match(/^\[([^\]]+)\]\s*/);
    if (m) {
      const ts = parsePhpTime(m[1]) || parseApacheTime(m[1]) || Date.parse(m[1]);
      if (ts && !Number.isNaN(ts)) return { ts: ts, rest: line.slice(m[0].length) };
    }
    return { ts: null, rest: line };
  }

  function baseEntry(fileId, lineNo, raw) {
    return {
      fileId: fileId,
      line: lineNo,
      ts: null,
      level: 6,
      channel: "",
      message: raw,
      ip: "",
      uid: "",
      uri: "",
      referer: "",
      method: "",
      status: null,
      bytes: null,
      host: "",
      raw: raw.length > 8000 ? raw.slice(0, 8000) + "…" : raw
    };
  }

  function watchdogLevel(channel, message) {
    const sev = String(message || "").match(/\b(emergency|alert|critical|error|warning|notice|info|debug)\b/i);
    if (sev) return severityFromText(sev[1]);
    const ch = String(channel || "").toLowerCase();
    if (ch === "php" || ch === "client error") return 3;
    if (ch === "access denied" || ch === "seckit") return 4;
    if (ch === "page not found") return 5;
    return 6;
  }

  function watchdogStatus(channel) {
    const ch = String(channel || "").toLowerCase();
    if (ch === "page not found") return 404;
    if (ch === "access denied") return 403;
    if (ch === "client error") return 400;
    return null;
  }

  function stripSyslogTag(rest) {
    const tagged = String(rest || "").match(/^[A-Za-z0-9._-]+(?:\[\d+\])?:\s+(.*)$/);
    if (tagged && tagged[1].indexOf("|") !== -1) return tagged[1];
    return rest;
  }

  function tryWatchdog(fileId, lineNo, line) {
    let rest = line;
    let syslogTs = null;
    let server = "";
    const sys = line.match(/^(?:<\d+>)?([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d{2}:\d{2}:\d{2})\s+(\S+)\s+(.*)$/);
    if (sys && sys[5].indexOf("|") !== -1) {
      syslogTs = parseSyslogTime(sys[1], sys[2], sys[3]);
      server = sys[4];
      rest = stripSyslogTag(sys[5]);
    } else {
      rest = line.replace(/^(?:<\d+>)?(?:\S+\s+)?(?:drupal|[A-Za-z0-9._-]+)(?:\[\d+\])?:\s+/, "");
    }
    const parts = rest.split("|");
    if (parts.length < 9) return null;
    if (!/^\d{9,11}$/.test(parts[1])) return null;
    const entry = baseEntry(fileId, lineNo, line);
    const unix = Number(parts[1]) * 1000;
    entry.ts = Number.isFinite(unix) ? unix : syslogTs;
    entry.host = parts[0] || "";
    entry.server = server;
    entry.channel = parts[2] || "drupal";
    entry.ip = parts[3] || "";
    entry.uri = parts[4] || "";
    entry.referer = parts[5] || "";
    entry.uid = parts[6] || "";
    entry.message = parts.slice(8).join("|");
    entry.level = watchdogLevel(entry.channel, entry.message);
    entry.status = watchdogStatus(entry.channel);
    if (/\|/.test(parts[7]) === false && parts[7]) entry.link = parts[7];
    return readMeta(entry);
  }

  function readMeta(entry) {
    const blob = (entry.raw || "") + "\n" + (entry.message || "");
    const rid = blob.match(/request_id="([^"]+)"/);
    if (rid && rid[1] && rid[1] !== "-") entry.requestId = rid[1];
    const requestTime = blob.match(/\brequest_time=(\d+)/);
    if (requestTime) entry.requestTime = Number(requestTime[1]) / 1000000;
    const phpTime = blob.match(/\bphp_time=([0-9.]+)/);
    if (phpTime) entry.phpTime = Number(phpTime[1]);
    const queue = blob.match(/\bqueue_wait=(-?[0-9.]+)/);
    if (queue) entry.queueWait = Number(queue[1]);
    return entry;
  }

  function tryDrupalRequest(fileId, lineNo, line) {
    if (line.indexOf("php_time=") === -1) return null;
    const m = line.match(/^\[([^\]]+)\]\s+(\S+)\s+(?:([A-Z]+)\s+)?(\S+)\s+(.*)$/);
    if (!m || m[5].indexOf("php_time=") === -1) return null;
    const entry = baseEntry(fileId, lineNo, line);
    entry.ts = parseApacheTime(m[1]);
    entry.host = m[2];
    entry.method = m[3] || "";
    entry.uri = m[4];
    const code = m[5].match(/\bhttp_code=(\d{3})/);
    entry.status = code ? Number(code[1]) : null;
    const uid = m[5].match(/\buid=(\d+)/);
    entry.uid = uid ? uid[1] : "";
    const query = m[5].match(/\bquery=(\S*)/);
    if (query && query[1]) entry.uri += (entry.uri.indexOf("?") === -1 ? "?" : "&") + query[1];
    entry.channel = "drupal-request";
    entry.level = entry.status == null ? 6 : httpLevel(entry.status);
    entry.message = (entry.method ? entry.method + " " : "") + entry.uri + (entry.status != null ? " → " + entry.status : "");
    return readMeta(entry);
  }

  function tryAccess(fileId, lineNo, line) {
    const m = line.match(/^(\S+)\s+\S+\s+\S+\s+\[([^\]]+)\]\s+"([A-Z]+)\s+([^"]*?)\s+HTTP\/[^"]*"\s+(\d{3})\s+(\S+)(?:\s+"([^"]*)"\s+"([^"]*)")?/);
    if (!m) return null;
    const entry = baseEntry(fileId, lineNo, line);
    entry.ts = parseApacheTime(m[2]);
    entry.ip = m[1];
    entry.method = m[3];
    entry.uri = m[4];
    entry.status = Number(m[5]);
    entry.bytes = m[6] === "-" ? null : Number(m[6]);
    entry.referer = m[7] || "";
    entry.channel = "access";
    entry.level = httpLevel(entry.status);
    entry.message = entry.method + " " + entry.uri + " → " + entry.status;
    if (m[8]) entry.agent = m[8];
    return entry;
  }

  function tryApacheError(fileId, lineNo, line) {
    const m = line.match(/^\[([^\]]+)\]\s+\[([^\]]+)\](?:\s+\[pid [^\]]+\])?(?:\s+\[client ([^\]]+)\])?\s+(.*)$/);
    if (!m) return null;
    const entry = baseEntry(fileId, lineNo, line);
    entry.ts = parseLooseTime("[" + m[1] + "]").ts;
    const mod = m[2].split(":");
    entry.channel = mod[0] || "apache";
    entry.level = severityFromText(mod[1] || m[4]);
    entry.ip = (m[3] || "").replace(/:\d+$/, "");
    entry.message = m[4];
    return entry;
  }

  function tryPhp(fileId, lineNo, line) {
    const m = line.match(/^\[([^\]]+)\]\s+(PHP\s+.*|.*(?:Fatal error|Parse error|Warning|Notice|Deprecated|Strict Standards).*)$/i);
    if (!m && !/^PHP\s+(Fatal|Parse|Warning|Notice|Deprecated)/i.test(line)) return null;
    const entry = baseEntry(fileId, lineNo, line);
    const body = m ? m[2] : line;
    if (m) entry.ts = parsePhpTime(m[1]) || parseLooseTime("[" + m[1] + "]").ts;
    entry.channel = "php";
    entry.level = severityFromText(body);
    entry.message = body;
    const file = body.match(/ in (.+?) on line (\d+)/i);
    if (file) {
      entry.uri = file[1];
      entry.lineRef = file[2];
    }
    return entry;
  }

  function tryGeneric(fileId, lineNo, line) {
    const entry = baseEntry(fileId, lineNo, line);
    const loose = parseLooseTime(line);
    entry.ts = loose.ts;
    entry.message = loose.rest || line;
    entry.level = severityFromText(line);
    const ch = line.match(/\b(php|cron|page not found|access denied|user|system|drupal|nginx|apache|mysql)\b/i);
    entry.channel = ch ? ch[1].toLowerCase() : "log";
    return entry;
  }

  function scoreFormat(lines) {
    const sample = lines.filter(Boolean).slice(0, 80);
    const scores = { watchdog: 0, access: 0, drupal: 0, apache: 0, php: 0 };
    for (let i = 0; i < sample.length; i++) {
      const line = sample[i];
      if (tryWatchdog(0, 0, line)) scores.watchdog++;
      else if (tryAccess(0, 0, line)) scores.access++;
      else if (tryDrupalRequest(0, 0, line)) scores.drupal++;
      else if (tryApacheError(0, 0, line)) scores.apache++;
      else if (tryPhp(0, 0, line)) scores.php++;
    }
    let best = "generic";
    let bestScore = 0;
    Object.keys(scores).forEach(function (key) {
      if (scores[key] > bestScore) {
        best = key;
        bestScore = scores[key];
      }
    });
    if (!sample.length || bestScore / sample.length < 0.25) return "generic";
    return best;
  }

  function isContinuation(format, line) {
    if (!line) return false;
    if (/^\s+/.test(line)) return true;
    if (/^(#\d+|Stack trace:|thrown in |Caused by:|\[previous|Next )/i.test(line)) return true;
    if (format === "php" && !/^\[/.test(line) && !/^PHP\s+/i.test(line)) return true;
    if (format === "apache" && !/^\[/.test(line)) return true;
    if (format === "watchdog" && line.indexOf("|") === -1) return true;
    if (format === "access" && !/^\S+\s+\S+\s+\S+\s+\[/.test(line)) return true;
    if (format === "drupal" && !/^\[/.test(line)) return true;
    return false;
  }

  function parseLine(format, fileId, lineNo, line) {
    if (format === "watchdog") return readMeta(tryWatchdog(fileId, lineNo, line) || tryGeneric(fileId, lineNo, line));
    if (format === "access") return readMeta(tryAccess(fileId, lineNo, line) || tryGeneric(fileId, lineNo, line));
    if (format === "drupal") return tryDrupalRequest(fileId, lineNo, line) || readMeta(tryGeneric(fileId, lineNo, line));
    if (format === "apache") return readMeta(tryApacheError(fileId, lineNo, line) || tryPhp(fileId, lineNo, line) || tryGeneric(fileId, lineNo, line));
    if (format === "php") return readMeta(tryPhp(fileId, lineNo, line) || tryGeneric(fileId, lineNo, line));
    return readMeta(tryWatchdog(fileId, lineNo, line) || tryAccess(fileId, lineNo, line) || tryDrupalRequest(fileId, lineNo, line) || tryApacheError(fileId, lineNo, line) || tryPhp(fileId, lineNo, line) || tryGeneric(fileId, lineNo, line));
  }

  function parseText(text, fileId, onProgress) {
    const entries = [];
    const len = text.length;
    let start = 0;
    let lineNo = 0;
    let format = null;
    const preview = [];
    let scan = 0;
    while (scan < len && preview.length < 80) {
      let end = text.indexOf("\n", scan);
      if (end === -1) end = len;
      preview.push(text.slice(scan, end).replace(/\r$/, ""));
      scan = end + 1;
    }
    format = scoreFormat(preview);
    const head = text.replace(/^\uFEFF/, "").trimStart();
    if (head.charAt(0) === "[" || head.charAt(0) === "{") {
      const jsonEntries = tryJson(head, fileId);
      if (jsonEntries) return { format: "json", entries: jsonEntries };
    }
    const csvEntries = tryCsv(text, fileId);
    if (csvEntries) return { format: "csv", entries: csvEntries };

    let current = null;
    while (start <= len) {
      let end = text.indexOf("\n", start);
      if (end === -1) end = len;
      if (start === len && end === len) break;
      let line = text.slice(start, end);
      if (line.charCodeAt(line.length - 1) === 13) line = line.slice(0, -1);
      start = end + 1;
      lineNo++;
      if (!line) continue;
      if (current && isContinuation(format, line)) {
        current.message += "\n" + line;
        current.raw = (current.raw + "\n" + line).slice(0, 8000);
        readMeta(current);
        continue;
      }
      current = parseLine(format, fileId, lineNo, line);
      current.id = fileId + ":" + lineNo;
      current.search = "";
      entries.push(current);
      if (onProgress && lineNo % 4000 === 0) onProgress(Math.min(0.99, start / len));
      if (start > len) break;
    }
    return { format: format, entries: entries };
  }

  function yieldTick() {
    return new Promise(function (resolve) { setTimeout(resolve, 0); });
  }

  async function parseTextAsync(text, fileId, onProgress) {
    if (text.length < 400000) return parseText(text, fileId, onProgress);
    const entries = [];
    const len = text.length;
    let start = 0;
    let lineNo = 0;
    const preview = [];
    let scan = 0;
    while (scan < len && preview.length < 80) {
      let end = text.indexOf("\n", scan);
      if (end === -1) end = len;
      preview.push(text.slice(scan, end).replace(/\r$/, ""));
      scan = end + 1;
    }
    const format = scoreFormat(preview);
    const head = text.replace(/^\uFEFF/, "").trimStart();
    if (head.charAt(0) === "[" || head.charAt(0) === "{") {
      const jsonEntries = tryJson(head, fileId);
      if (jsonEntries) return { format: "json", entries: jsonEntries };
    }
    const csvEntries = tryCsv(text, fileId);
    if (csvEntries) return { format: "csv", entries: csvEntries };

    let current = null;
    let sinceYield = 0;
    while (start <= len) {
      let end = text.indexOf("\n", start);
      if (end === -1) end = len;
      if (start === len && end === len) break;
      let line = text.slice(start, end);
      if (line.charCodeAt(line.length - 1) === 13) line = line.slice(0, -1);
      start = end + 1;
      lineNo++;
      if (line) {
        if (current && isContinuation(format, line)) {
          current.message += "\n" + line;
          current.raw = (current.raw + "\n" + line).slice(0, 8000);
          readMeta(current);
        } else {
          current = parseLine(format, fileId, lineNo, line);
          current.id = fileId + ":" + lineNo;
          current.search = "";
          entries.push(current);
        }
      }
      sinceYield++;
      if (sinceYield >= 2500) {
        sinceYield = 0;
        if (onProgress) onProgress(Math.min(0.99, start / Math.max(len, 1)));
        await yieldTick();
      }
      if (start > len) break;
    }
    return { format: format, entries: entries };
  }

  function tryJson(text, fileId) {
    const trimmed = text.trim();
    if (trimmed.charAt(0) !== "[" && trimmed.charAt(0) !== "{") return null;
    let data;
    try { data = JSON.parse(trimmed); } catch (err) { return null; }
    const rows = Array.isArray(data) ? data : (Array.isArray(data.logs) ? data.logs : (Array.isArray(data.rows) ? data.rows : null));
    if (!rows || !rows.length || typeof rows[0] !== "object") return null;
    return rows.map(function (row, i) {
      const entry = baseEntry(fileId, i + 1, JSON.stringify(row));
      const ts = row.timestamp || row.time || row.date || row["@timestamp"];
      if (typeof ts === "number") entry.ts = ts < 1e12 ? ts * 1000 : ts;
      else if (ts) entry.ts = Date.parse(ts);
      const sev = row.severity != null ? row.severity : row.level;
      if (typeof sev === "number") entry.level = sev;
      else if (sev != null) entry.level = severityFromText(String(sev));
      entry.channel = String(row.type || row.channel || row.logger || "json");
      entry.message = String(row.message || row.msg || row.text || entry.raw);
      entry.ip = String(row.hostname || row.ip || row.host || "");
      entry.uid = row.uid != null ? String(row.uid) : "";
      entry.uri = String(row.location || row.uri || row.url || row.request_uri || "");
      entry.referer = String(row.referer || "");
      entry.id = fileId + ":" + (i + 1);
      return entry;
    });
  }

  function splitCsvLine(line) {
    const out = [];
    let cur = "";
    let quoted = false;
    for (let i = 0; i < line.length; i++) {
      const ch = line.charAt(i);
      if (quoted) {
        if (ch === '"' && line.charAt(i + 1) === '"') { cur += '"'; i++; }
        else if (ch === '"') quoted = false;
        else cur += ch;
      } else if (ch === '"') quoted = true;
      else if (ch === "," || ch === "\t" || ch === ";") { out.push(cur); cur = ""; }
      else cur += ch;
    }
    out.push(cur);
    return out;
  }

  function tryCsv(text, fileId) {
    const nl = text.indexOf("\n");
    if (nl < 0) return null;
    const header = splitCsvLine(text.slice(0, nl).replace(/\r$/, "")).map(function (h) { return h.trim().toLowerCase(); });
    const hasMsg = header.indexOf("message") !== -1 || header.indexOf("mensaje") !== -1;
    const hasType = header.indexOf("type") !== -1 || header.indexOf("channel") !== -1 || header.indexOf("severity") !== -1;
    if (!hasMsg || !hasType) return null;
    const idx = {};
    header.forEach(function (h, i) { idx[h] = i; });
    const entries = [];
    let start = nl + 1;
    let lineNo = 1;
    while (start < text.length) {
      let end = text.indexOf("\n", start);
      if (end === -1) end = text.length;
      const line = text.slice(start, end).replace(/\r$/, "");
      start = end + 1;
      lineNo++;
      if (!line) continue;
      const cols = splitCsvLine(line);
      const get = function (names) {
        for (let i = 0; i < names.length; i++) {
          if (idx[names[i]] != null) return cols[idx[names[i]]] || "";
        }
        return "";
      };
      const entry = baseEntry(fileId, lineNo, line);
      const ts = get(["timestamp", "date", "time"]);
      if (/^\d{9,13}$/.test(ts)) entry.ts = Number(ts) < 1e12 ? Number(ts) * 1000 : Number(ts);
      else if (ts) entry.ts = Date.parse(ts);
      const sev = get(["severity", "level"]);
      if (/^\d+$/.test(sev)) entry.level = Number(sev);
      else if (sev) entry.level = severityFromText(sev);
      entry.channel = get(["type", "channel"]) || "csv";
      entry.message = get(["message", "mensaje"]);
      entry.uid = get(["uid", "user"]);
      entry.ip = get(["hostname", "ip", "host"]);
      entry.uri = get(["location", "uri", "url"]);
      entry.referer = get(["referer"]);
      entry.id = fileId + ":" + lineNo;
      entries.push(entry);
    }
    return entries;
  }

  function haystack(entry) {
    return (
      (entry.message || "") + " " +
      (entry.channel || "") + " " +
      (entry.ip || "") + " " +
      (entry.uri || "") + " " +
      (entry.uid || "") + " " +
      (entry.referer || "") + " " +
      (entry.status != null ? entry.status : "") + " " +
      (entry.requestId || "") + " " +
      (entry.server || "") + " " +
      (entry.raw || "")
    ).toLowerCase();
  }

  function similarKey(entry) {
    return (entry.channel || "") + "|" + entry.level + "|" + String(entry.message || "")
      .toLowerCase()
      .replace(/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/g, "#")
      .replace(/\b\d{1,3}(?:\.\d{1,3}){3}\b/g, "#")
      .replace(/\b\d+\b/g, "#")
      .replace(/\s+/g, " ")
      .trim();
  }

  global.LogParser = {
    LEVELS: LEVELS,
    levelName: levelName,
    formatTs: formatTs,
    formatTsShort: formatTsShort,
    parseText: parseText,
    parseTextAsync: parseTextAsync,
    haystack: haystack,
    similarKey: similarKey,
    severityFromText: severityFromText
  };
})(typeof self !== "undefined" ? self : this);
