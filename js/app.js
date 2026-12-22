(function () {
  const ROW_H = 34;
  const LEVEL_COLORS = ["#ff4d6d", "#ff4d6d", "#e85d4c", "#e85d4c", "#e0a100", "#5aa7d6", "#8aa0b2", "#6d7b88"];

  const els = {
    fileInput: document.getElementById("file-input"),
    fileList: document.getElementById("file-list"),
    fileEmpty: document.getElementById("file-empty"),
    severity: document.getElementById("severity-filters"),
    channels: document.getElementById("channel-filters"),
    channelSearch: document.getElementById("channel-search"),
    statusSection: document.getElementById("status-section"),
    status: document.getElementById("status-filters"),
    search: document.getElementById("search"),
    groupExact: document.getElementById("group-exact"),
    groupSimilar: document.getElementById("group-similar"),
    sortDesc: document.getElementById("sort-desc"),
    stats: document.getElementById("stats"),
    viewport: document.getElementById("viewport"),
    spacer: document.getElementById("spacer"),
    rows: document.getElementById("rows"),
    empty: document.getElementById("empty"),
    detail: document.getElementById("detail"),
    detailTitle: document.getElementById("detail-title"),
    detailFields: document.getElementById("detail-fields"),
    detailMessage: document.getElementById("detail-message"),
    detailContext: document.getElementById("detail-context"),
    detailOcc: document.getElementById("detail-occ"),
    timeline: document.getElementById("timeline"),
    rangeLabel: document.getElementById("range-label"),
    clearRange: document.getElementById("btn-clear-range"),
    exportBtn: document.getElementById("btn-export"),
    overlay: document.getElementById("drop-overlay"),
    toast: document.getElementById("toast"),
    pasteDialog: document.getElementById("paste-dialog"),
    pasteText: document.getElementById("paste-text"),
    findings: document.getElementById("findings"),
    focusBar: document.getElementById("focus-bar"),
    secCount: document.getElementById("sec-count"),
    caseCount: document.getElementById("case-count"),
    acquiaDialog: document.getElementById("acquia-dialog"),
    acquiaHelp: document.getElementById("acquia-help"),
    acquiaOffline: document.getElementById("acquia-offline"),
    acquiaConnect: document.getElementById("acquia-connect"),
    acquiaReady: document.getElementById("acquia-ready"),
    acquiaKey: document.getElementById("acquia-key"),
    acquiaSecret: document.getElementById("acquia-secret"),
    acquiaAcli: document.getElementById("acquia-acli"),
    acquiaAccount: document.getElementById("acquia-account"),
    acquiaEnv: document.getElementById("acquia-env"),
    acquiaPerm: document.getElementById("acquia-perm"),
    acquiaLogs: document.getElementById("acquia-logs"),
    acquiaFrom: document.getElementById("acquia-from"),
    acquiaTo: document.getElementById("acquia-to"),
    acquiaStatus: document.getElementById("acquia-status"),
    acquiaLogin: document.getElementById("acquia-login"),
    acquiaFetch: document.getElementById("acquia-fetch"),
    acquiaLogout: document.getElementById("acquia-logout"),
    ignoreSection: document.getElementById("ignore-section"),
    ignoreList: document.getElementById("ignore-list")
  };

  const state = {
    files: [],
    entries: [],
    byId: new Map(),
    fileOff: new Set(),
    levelsOff: new Set(),
    channelsOff: new Set(),
    statusOff: new Set(),
    query: "",
    range: null,
    view: [],
    groups: null,
    selected: null,
    nextFile: 1,
    dragDepth: 0,
    parsing: false,
    mode: "events",
    findings: { security: [], cases: [] },
    onlyIds: null,
    focusLabel: "",
    ignoreIps: new Set(),
    ignorePaths: new Set(),
    compareA: null,
    compareB: null
  };

  const SAMPLE = [
    "Dec 21 12:01:04 web-1042 drupal: https://www.ejemplo.com|1797854464|php|203.0.113.10|https://www.ejemplo.com/node/12|https://www.ejemplo.com/|1||Error: Call to undefined function imagewebp() in /var/www/html/modules/image/image.module on line 88",
    "Dec 21 12:01:05 web-1042 drupal: https://www.ejemplo.com|1797854465|php|203.0.113.10|https://www.ejemplo.com/node/12|https://www.ejemplo.com/|1||Error: Call to undefined function imagewebp() in /var/www/html/modules/image/image.module on line 88",
    "Dec 21 12:02:11 web-1042 drupal: https://www.ejemplo.com|1797854531|page not found|198.51.100.22|https://www.ejemplo.com/wp-login.php||0||wp-login.php",
    "Dec 21 12:03:40 web-1042 drupal: https://www.ejemplo.com|1797854620|cron|10.0.0.8|https://www.ejemplo.com/cron.php||0||Cron run completed.",
    "Dec 21 12:04:02 web-1042 drupal: https://www.ejemplo.com|1797854642|user|198.51.100.40|https://www.ejemplo.com/user/login||0||Session opened for admin.",
    "Dec 21 12:08:19 web-1042 drupal: https://www.ejemplo.com|1797854899|access denied|198.51.100.77|https://www.ejemplo.com/admin/config||0||admin/config",
    "Dec 21 12:09:44 web-1042 drupal: https://www.ejemplo.com|1797854984|php|203.0.113.18|https://www.ejemplo.com/checkout|https://www.ejemplo.com/cart|44||Warning: Undefined array key \"sku\" in /var/www/html/modules/custom/cart/src/Cart.php on line 51",
    "",
    "203.0.113.10 - - [21/Dec/2026:12:01:04 +0000] \"GET /node/12 HTTP/1.1\" 500 612 \"https://www.ejemplo.com/\" \"Mozilla/5.0\"",
    "198.51.100.22 - - [21/Dec/2026:12:02:11 +0000] \"GET /wp-login.php HTTP/1.1\" 404 128 \"-\" \"Mozilla/5.0\"",
    "10.0.0.8 - - [21/Dec/2026:12:03:40 +0000] \"GET /cron.php HTTP/1.1\" 204 0 \"-\" \"Drupal\"",
    "203.0.113.18 - - [21/Dec/2026:12:09:44 +0000] \"POST /checkout HTTP/1.1\" 200 4410 \"https://www.ejemplo.com/cart\" \"Mozilla/5.0\"",
    "203.0.113.90 - - [21/Dec/2026:12:11:02 +0000] \"GET /sites/default/files/hero.jpg HTTP/1.1\" 200 88221 \"https://www.ejemplo.com/\" \"Mozilla/5.0\"",
    "",
    "[21-Dec-2026 12:01:04 UTC] PHP Fatal error:  Uncaught Error: Call to undefined function imagewebp() in /var/www/html/modules/image/image.module on line 88",
    "Stack trace:",
    "#0 /var/www/html/core/lib/Drupal/Core/Image/Image.php(12): imagewebp()",
    "#1 {main}",
    "  thrown in /var/www/html/modules/image/image.module on line 88",
    "[21-Dec-2026 12:09:44 UTC] PHP Warning:  Undefined array key \"sku\" in /var/www/html/modules/custom/cart/src/Cart.php on line 51",
    "[21-Dec-2026 12:15:01 UTC] PHP Deprecated:  Optional parameter $id declared before required parameter $type in /var/www/html/modules/custom/legacy/legacy.module on line 17"
  ].join("\n");

  const SAMPLE_CASES = [
    "Dec 21 12:16:10 web-1042 drupal: https://www.ejemplo.com|1797855370|user|198.51.100.40|https://www.ejemplo.com/user/login||0||Login attempt failed for admin.",
    "Dec 21 12:16:18 web-1042 drupal: https://www.ejemplo.com|1797855378|user|198.51.100.40|https://www.ejemplo.com/user/login||0||Login attempt failed for admin.",
    "Dec 21 12:16:26 web-1042 drupal: https://www.ejemplo.com|1797855386|user|198.51.100.40|https://www.ejemplo.com/user/login||0||Login attempt failed for admin.",
    "Dec 21 12:16:34 web-1042 drupal: https://www.ejemplo.com|1797855394|user|198.51.100.40|https://www.ejemplo.com/user/login||0||Login attempt failed for admin.",
    "Dec 21 12:16:42 web-1042 drupal: https://www.ejemplo.com|1797855402|user|198.51.100.40|https://www.ejemplo.com/user/login||0||Login attempt failed for admin.",
    "Dec 21 12:16:50 web-1042 drupal: https://www.ejemplo.com|1797855410|user|198.51.100.40|https://www.ejemplo.com/user/login||0||Login attempt failed for admin.",
    "Dec 21 12:16:58 web-1042 drupal: https://www.ejemplo.com|1797855418|user|198.51.100.40|https://www.ejemplo.com/user/login||0||Login attempt failed for admin.",
    "Dec 21 12:17:06 web-1042 drupal: https://www.ejemplo.com|1797855426|user|198.51.100.40|https://www.ejemplo.com/user/login||0||Login attempt failed for admin.",
    "",
    "203.0.113.77 - - [21/Dec/2026:12:18:01 +0000] \"GET /sites/default/files/hero-portada.jpg HTTP/1.1\" 404 512 \"https://www.ejemplo.com/\" \"Mozilla/5.0\"",
    "203.0.113.77 - - [21/Dec/2026:12:18:02 +0000] \"GET /sites/default/files/equipo.webp HTTP/1.1\" 404 480 \"https://www.ejemplo.com/nosotros\" \"Mozilla/5.0\"",
    "203.0.113.77 - - [21/Dec/2026:12:18:03 +0000] \"GET /themes/custom/sitio/css/style.css HTTP/1.1\" 404 220 \"https://www.ejemplo.com/\" \"Mozilla/5.0\"",
    "198.51.100.9 - - [21/Dec/2026:12:19:11 +0000] \"GET /.env HTTP/1.1\" 404 128 \"-\" \"Mozilla/5.0\"",
    "198.51.100.9 - - [21/Dec/2026:12:19:12 +0000] \"GET /wp-login.php HTTP/1.1\" 404 128 \"-\" \"Mozilla/5.0\"",
    "198.51.100.9 - - [21/Dec/2026:12:19:13 +0000] \"GET /search?q=1%20union%20select%20password HTTP/1.1\" 404 90 \"-\" \"Mozilla/5.0\"",
    "203.0.113.18 - - [21/Dec/2026:12:09:44 +0000] \"POST /checkout HTTP/1.1\" 500 441 \"https://www.ejemplo.com/cart\" \"Mozilla/5.0\""
  ].join("\n");

  function toast(msg) {
    els.toast.hidden = false;
    els.toast.textContent = msg;
    clearTimeout(toast.tid);
    toast.tid = setTimeout(function () { els.toast.hidden = true; }, 2800);
  }

  function esc(value) {
    return String(value == null ? "" : value)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function fileName(id) {
    const file = state.files.find(function (f) { return f.id === id; });
    return file ? file.name : "";
  }

  function parseQuery(input) {
    const tokens = [];
    const re = /"([^"]+)"|(\S+)/g;
    let m;
    while ((m = re.exec(input))) tokens.push(m[1] || m[2]);
    const fields = [];
    const terms = [];
    const blocked = [];
    tokens.forEach(function (token) {
      let neg = false;
      if (token.charAt(0) === "-" && token.length > 1) {
        neg = true;
        token = token.slice(1);
      }
      const cut = token.indexOf(":");
      if (cut > 0) {
        const key = token.slice(0, cut).toLowerCase();
        const value = token.slice(cut + 1).toLowerCase();
        if (["channel", "canal", "level", "nivel", "status", "ip", "file", "archivo", "uid", "uri", "method", "rid"].indexOf(key) !== -1 && value) {
          fields.push({ key: key, value: value, neg: neg });
          return;
        }
      }
      if (neg) blocked.push(token.toLowerCase());
      else terms.push(token.toLowerCase());
    });
    return { fields: fields, terms: terms, blocked: blocked };
  }

  function levelMatches(entry, value) {
    if (/^\d$/.test(value)) return String(entry.level) === value;
    const name = LogParser.levelName(entry.level).toLowerCase();
    if (value === "error" || value === "err") return entry.level <= 3;
    if (value === "warn" || value === "warning") return entry.level === 4;
    if (value === "notice") return entry.level === 5;
    if (value === "info") return entry.level === 6;
    if (value === "debug") return entry.level === 7;
    return name.indexOf(value) !== -1;
  }

  function fieldValue(entry, key) {
    if (key === "channel" || key === "canal") return entry.channel || "";
    if (key === "status") return entry.status == null ? "" : String(entry.status);
    if (key === "ip") return entry.ip || "";
    if (key === "file" || key === "archivo") return fileName(entry.fileId);
    if (key === "uid") return entry.uid || "";
    if (key === "uri") return entry.uri || "";
    if (key === "method") return entry.method || "";
    if (key === "rid") return entry.requestId || "";
    return "";
  }

  function pathOf(entry) {
    const uri = entry.uri || "";
    if (/^https?:\/\//i.test(uri)) {
      try { return new URL(uri).pathname; } catch (err) { return uri.split("?")[0]; }
    }
    return uri.split("?")[0];
  }

  function isIgnored(entry) {
    if (entry.ip && state.ignoreIps.has(entry.ip)) return true;
    const path = pathOf(entry);
    return !!(path && state.ignorePaths.has(path));
  }

  function saveIgnore() {
    localStorage.setItem("lector-ignore", JSON.stringify({
      ips: Array.from(state.ignoreIps),
      paths: Array.from(state.ignorePaths)
    }));
  }

  function loadIgnore() {
    try {
      const saved = JSON.parse(localStorage.getItem("lector-ignore") || "{}");
      state.ignoreIps = new Set(saved.ips || []);
      state.ignorePaths = new Set(saved.paths || []);
    } catch (err) {
      state.ignoreIps = new Set();
      state.ignorePaths = new Set();
    }
  }

  function matchesQuery(entry, query) {
    for (let i = 0; i < query.fields.length; i++) {
      const field = query.fields[i];
      let ok;
      if (field.key === "level" || field.key === "nivel") ok = levelMatches(entry, field.value);
      else ok = fieldValue(entry, field.key).toLowerCase().indexOf(field.value) !== -1;
      if (field.neg ? ok : !ok) return false;
    }
    const hay = entry.search;
    for (let i = 0; i < query.terms.length; i++) {
      if (hay.indexOf(query.terms[i]) === -1) return false;
    }
    for (let i = 0; i < query.blocked.length; i++) {
      if (hay.indexOf(query.blocked[i]) !== -1) return false;
    }
    return true;
  }

  function baseVisible(entry, query, ignore) {
    if (isIgnored(entry)) return false;
    if (state.onlyIds && !state.onlyIds.has(entry.id)) return false;
    if (state.fileOff.has(entry.fileId)) return false;
    if (ignore !== "level" && state.levelsOff.has(entry.level)) return false;
    if (ignore !== "channel" && state.channelsOff.has(entry.channel || "—")) return false;
    if (ignore !== "status" && entry.status != null && state.statusOff.has(String(entry.status))) return false;
    if (state.range) {
      if (entry.ts == null || entry.ts < state.range[0] || entry.ts > state.range[1]) return false;
    }
    return matchesQuery(entry, query);
  }

  function rebuild() {
    const query = parseQuery(state.query);
    const matched = [];
    for (let i = 0; i < state.entries.length; i++) {
      if (baseVisible(state.entries[i], query)) matched.push(i);
    }
    matched.sort(function (a, b) {
      const ta = state.entries[a].ts;
      const tb = state.entries[b].ts;
      if (ta == null && tb == null) return a - b;
      if (ta == null) return 1;
      if (tb == null) return -1;
      return state.sortDesc ? tb - ta : ta - tb;
    });

    const groupMode = els.groupSimilar.checked ? "similar" : (els.groupExact.checked ? "exact" : "");
    if (!groupMode) {
      state.view = matched;
      state.groups = null;
    } else {
      const map = new Map();
      const groups = [];
      matched.forEach(function (index) {
        const entry = state.entries[index];
        const key = groupMode === "similar"
          ? LogParser.similarKey(entry)
          : (entry.channel + "|" + entry.level + "|" + entry.message);
        let group = map.get(key);
        if (!group) {
          group = { key: key, index: index, count: 0, first: entry.ts, last: entry.ts, members: [] };
          map.set(key, group);
          groups.push(group);
        }
        group.count++;
        group.members.push(index);
        if (entry.ts != null) {
          if (group.first == null || entry.ts < group.first) group.first = entry.ts;
          if (group.last == null || entry.ts > group.last) group.last = entry.ts;
        }
      });
      state.groups = groups;
      state.view = groups;
    }
    renderFacets(query);
    renderStats(matched.length);
    renderTimeline(matched);
    renderList();
    renderFindings();
    renderFocus();
    renderIgnore();
    if (state.selected) showDetail(state.selected);
    els.exportBtn.disabled = matched.length === 0;
    els.empty.hidden = state.entries.length > 0 || state.parsing || state.mode !== "events";
  }

  function activeEntries() {
    return state.entries.filter(function (entry) { return !isIgnored(entry); });
  }

  function refreshFindings() {
    const entries = activeEntries();
    state.findings = entries.length ? LogFindings.analyze(entries) : { security: [], cases: [] };
    els.secCount.textContent = String(state.findings.security.length);
    els.caseCount.textContent = String(state.findings.cases.length);
  }

  function setView(view) {
    state.mode = view;
    document.body.dataset.view = view;
    document.querySelectorAll(".view-btn").forEach(function (btn) {
      btn.classList.toggle("active", btn.dataset.view === view);
    });
    const events = view === "events";
    els.findings.hidden = events;
    els.viewport.hidden = !events;
    document.getElementById("table-head").hidden = !events;
    if (!events) {
      els.detail.hidden = true;
      state.selected = null;
    }
    rebuild();
  }

  function renderFocus() {
    if (!state.onlyIds || state.mode !== "events") {
      els.focusBar.hidden = true;
      if (!state.onlyIds) els.focusBar.innerHTML = "";
      return;
    }
    els.focusBar.hidden = false;
    els.focusBar.innerHTML = "<span>Mostrando solo: " + esc(state.focusLabel) + "</span>" +
      '<button type="button" class="linkish" id="btn-clear-focus">Ver todos los eventos</button>';
  }

  function renderIgnore() {
    const items = [];
    state.ignoreIps.forEach(function (ip) { items.push({ kind: "ip", value: ip, label: "IP " + ip }); });
    state.ignorePaths.forEach(function (path) { items.push({ kind: "path", value: path, label: "Ruta " + path }); });
    els.ignoreSection.hidden = items.length === 0;
    els.ignoreList.innerHTML = items.map(function (item) {
      return '<button type="button" data-unignore="' + esc(item.kind) + '" data-value="' + esc(item.value) + '">' + esc(item.label) + " · quitar</button>";
    }).join("");
  }

  function compareHtml() {
    if (state.files.length < 2) return "";
    if (!state.files.some(function (file) { return file.id === state.compareA; })) state.compareA = state.files[state.files.length - 2].id;
    if (!state.files.some(function (file) { return file.id === state.compareB; })) state.compareB = state.files[state.files.length - 1].id;
    const options = function (selected) {
      return state.files.map(function (file) {
        return '<option value="' + file.id + '"' + (file.id === selected ? " selected" : "") + ">" + esc(file.name) + "</option>";
      }).join("");
    };
    const before = activeEntries().filter(function (entry) { return entry.fileId === state.compareA; });
    const after = activeEntries().filter(function (entry) { return entry.fileId === state.compareB; });
    const result = LogFindings.compare(before, after);
    function list(title, rows) {
      if (!rows.length) return "";
      return "<h3>" + title + "</h3><ul>" + rows.map(function (row) {
        return "<li>" + esc(row.sample) + " · " + row.before + " → " + row.after + "</li>";
      }).join("") + "</ul>";
    }
    return '<section class="compare"><h2>Comparar dos archivos</h2>' +
      '<div class="compare-picks"><label>Antes<select id="compare-a">' + options(state.compareA) + "</select></label>" +
      '<label>Después<select id="compare-b">' + options(state.compareB) + "</select></label></div>" +
      '<p class="compare-stats">Eventos ' + result.beforeTotal + " → " + result.afterTotal +
      " · errores " + result.beforeErrors + " → " + result.afterErrors + "</p>" +
      list("Apareció después", result.newer) +
      list("Ya no aparece", result.gone) +
      list("Subió", result.up) +
      list("Bajó", result.down) +
      "</section>";
  }

  function renderFindings() {
    if (state.mode === "events") return;
    const cards = state.mode === "security" ? state.findings.security : state.findings.cases;
    const compare = compareHtml();
    if (!state.entries.length) {
      els.findings.innerHTML = '<div class="finding-empty"><h2>Carga logs para revisar</h2><p>Cuando haya eventos, aquí aparecen agrupados y explicados.</p></div>';
      return;
    }
    if (!cards.length) {
      els.findings.innerHTML = compare + (state.mode === "security"
        ? '<div class="finding-empty"><h2>Sin señales de ataque</h2><p>En los logs cargados no aparecieron intentos, fuerza bruta ni datos sensibles a la vista.</p></div>'
        : '<div class="finding-empty"><h2>Sin incidencias reconocidas</h2><p>No se vieron imágenes faltantes, archivos rotos ni los fallos habituales del sitio.</p></div>');
      return;
    }
    const groups = [];
    const seen = {};
    cards.forEach(function (card) {
      if (!seen[card.group]) {
        seen[card.group] = [];
        groups.push(card.group);
      }
      seen[card.group].push(card);
    });
    let html = compare + (state.mode === "security"
      ? "<p class=\"finding-lead\">Cada tarjeta dice qué se vio, por qué importa y si el servidor lo rechazó o lo aceptó. No es una confirmación de que el sitio fue vulnerado.</p>"
      : "<p class=\"finding-lead\">Casos ya reconocidos en estos logs: archivos que la página pidió y no estaban, y fallos que suelen romper el sitio.</p>");
    groups.forEach(function (group) {
      html += "<section class=\"finding-group\"><h2>" + esc(group) + "</h2>";
      seen[group].forEach(function (card) {
        html += '<article class="finding-card sev-' + esc(card.severity) + '">';
        html += '<header><span class="pill">' + esc(card.severity) + "</span><h3>" + esc(card.title) + "</h3><strong>" + card.count.toLocaleString("es") + "</strong></header>";
        html += "<p>" + esc(card.meaning) + "</p>";
        if (card.extra) html += '<p class="finding-extra">' + esc(card.extra) + "</p>";
        if (card.paths && card.paths.length) {
          html += "<ul class=\"finding-paths\">" + card.paths.map(function (item) {
            return "<li><span>" + esc(item.name) + "</span><b>" + item.count + "</b></li>";
          }).join("") + "</ul>";
        }
        if (card.ips && card.ips.length) {
          html += "<p class=\"finding-meta\">IPs: " + card.ips.map(function (item) {
            return esc(item.name) + " (" + item.count + ")";
          }).join(" · ") + "</p>";
        }
        if (card.samples && card.samples.length) {
          html += "<ul class=\"finding-samples\">" + card.samples.map(function (sample) {
            return "<li><code>" + esc(sample.text) + "</code>" + (sample.note ? "<span>" + esc(sample.note) + "</span>" : "") + "</li>";
          }).join("") + "</ul>";
        }
        html += '<button type="button" class="btn small" data-finding="' + esc(card.area + ":" + card.id) + '">Ver estos eventos</button>';
        html += "</article>";
      });
      html += "</section>";
    });
    els.findings.innerHTML = html;
  }

  function openFinding(key) {
    const parts = key.split(":");
    const list = parts[0] === "security" ? state.findings.security : state.findings.cases;
    const card = list.find(function (item) { return item.id === parts[1]; });
    if (!card) return;
    state.onlyIds = new Set(card.ids);
    state.focusLabel = card.title;
    setView("events");
  }

  function renderStats(matched) {
    if (!state.entries.length) {
      els.stats.textContent = state.parsing ? "Analizando logs…" : "Carga un log de Drupal, Acquia u otro origen para empezar.";
      return;
    }
    let errors = 0;
    for (let i = 0; i < state.entries.length; i++) if (state.entries[i].level <= 3) errors++;
    els.stats.textContent = matched.toLocaleString("es") + " visibles · " +
      state.entries.length.toLocaleString("es") + " eventos · " +
      errors.toLocaleString("es") + " errores · " +
      state.files.length + (state.files.length === 1 ? " archivo" : " archivos");
  }

  function countMap(query, ignore, getter) {
    const map = new Map();
    for (let i = 0; i < state.entries.length; i++) {
      const entry = state.entries[i];
      if (!baseVisible(entry, query, ignore)) continue;
      const key = getter(entry);
      if (key == null || key === "") continue;
      map.set(key, (map.get(key) || 0) + 1);
    }
    return map;
  }

  function renderFacets(query) {
    const levels = countMap(query, "level", function (e) { return e.level; });
    els.severity.innerHTML = "";
    for (let level = 0; level <= 7; level++) {
      const count = levels.get(level) || 0;
      if (!count && !state.entries.some(function (e) { return e.level === level; })) continue;
      const label = document.createElement("label");
      label.innerHTML = '<input type="checkbox" ' + (state.levelsOff.has(level) ? "" : "checked") + ' data-level="' + level + '">' +
        '<span><i class="sev-dot" style="background:' + LEVEL_COLORS[level] + '"></i> ' + LogParser.levelName(level) + "</span>" +
        '<span class="count">' + count + "</span>";
      els.severity.appendChild(label);
    }

    const channelCounts = countMap(query, "channel", function (e) { return e.channel || "—"; });
    const needle = els.channelSearch.value.trim().toLowerCase();
    const channels = Array.from(channelCounts.entries()).sort(function (a, b) { return b[1] - a[1]; });
    els.channels.innerHTML = "";
    channels.forEach(function (pair) {
      if (needle && pair[0].toLowerCase().indexOf(needle) === -1) return;
      const label = document.createElement("label");
      label.innerHTML = '<input type="checkbox" ' + (state.channelsOff.has(pair[0]) ? "" : "checked") + ' data-channel="' + esc(pair[0]) + '">' +
        "<span>" + esc(pair[0]) + '</span><span class="count">' + pair[1] + "</span>";
      els.channels.appendChild(label);
    });

    const statusCounts = countMap(query, "status", function (e) { return e.status == null ? "" : String(e.status); });
    els.statusSection.hidden = statusCounts.size === 0;
    els.status.innerHTML = "";
    Array.from(statusCounts.entries()).sort().forEach(function (pair) {
      const label = document.createElement("label");
      label.innerHTML = '<input type="checkbox" ' + (state.statusOff.has(pair[0]) ? "" : "checked") + ' data-status="' + pair[0] + '">' +
        "<span>" + pair[0] + '</span><span class="count">' + pair[1] + "</span>";
      els.status.appendChild(label);
    });
  }

  function renderFiles() {
    els.fileList.innerHTML = "";
    els.fileEmpty.hidden = state.files.length > 0;
    state.files.forEach(function (file) {
      const li = document.createElement("li");
      li.innerHTML = "<div><strong title=\"" + esc(file.name) + "\">" + esc(file.name) + "</strong><span>" +
        esc(file.format) + " · " + file.count.toLocaleString("es") + " · " +
        (state.fileOff.has(file.id) ? "oculto" : "visible") +
        '</span></div><button type="button" data-remove="' + file.id + '" title="Quitar">×</button>';
      li.querySelector("strong").addEventListener("click", function () {
        if (state.fileOff.has(file.id)) state.fileOff.delete(file.id);
        else state.fileOff.add(file.id);
        renderFiles();
        rebuild();
      });
      els.fileList.appendChild(li);
    });
  }

  function highlight(text, query) {
    const safe = esc(text);
    if (!query.terms.length) return safe;
    let out = safe;
    query.terms.forEach(function (term) {
      if (!term) return;
      const re = new RegExp(term.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"), "ig");
      out = out.replace(re, function (hit) { return "<mark>" + hit + "</mark>"; });
    });
    return out;
  }

  function rowModel(item) {
    if (state.groups) {
      const entry = state.entries[item.index];
      return { entry: entry, count: item.count, key: "g:" + item.key, group: item };
    }
    const entry = state.entries[item];
    return { entry: entry, count: 1, key: entry.id, group: null };
  }

  function renderList() {
    const total = state.view.length;
    els.spacer.style.height = (total * ROW_H) + "px";
    const scroll = els.viewport.scrollTop;
    const height = els.viewport.clientHeight || 400;
    let start = Math.max(0, Math.floor(scroll / ROW_H) - 6);
    let end = Math.min(total, Math.ceil((scroll + height) / ROW_H) + 6);
    const query = parseQuery(state.query);
    const frag = document.createDocumentFragment();
    for (let i = start; i < end; i++) {
      const model = rowModel(state.view[i]);
      const entry = model.entry;
      const row = document.createElement("div");
      row.className = "row" + (state.selected === model.key ? " active" : "");
      row.dataset.key = model.key;
      const msg = (model.count > 1 ? "[" + model.count + "] " : "") + (entry.message || "").split("\n")[0];
      row.innerHTML =
        '<span class="rail lv-' + entry.level + '"></span>' +
        '<span class="time" title="' + esc(LogParser.formatTs(entry.ts)) + '">' + esc(LogParser.formatTsShort(entry.ts)) + "</span>" +
        '<span class="level lv-' + entry.level + '">' + LogParser.levelName(entry.level) + "</span>" +
        '<span class="channel">' + esc(entry.channel || "—") + "</span>" +
        '<span class="msg">' + highlight(msg, query) + "</span>";
      frag.appendChild(row);
    }
    els.rows.style.transform = "translateY(" + (start * ROW_H) + "px)";
    els.rows.replaceChildren(frag);
  }

  function field(label, value) {
    if (value == null || value === "") return "";
    return "<div><dt>" + esc(label) + "</dt><dd>" + esc(value) + "</dd></div>";
  }

  function showDetail(key) {
    state.selected = key;
    let entry;
    let group = null;
    if (String(key).indexOf("g:") === 0 && state.groups) {
      group = state.groups.find(function (g) { return "g:" + g.key === key; });
      if (!group) { els.detail.hidden = true; return; }
      entry = state.entries[group.index];
    } else {
      entry = state.byId.get(key);
    }
    if (!entry) { els.detail.hidden = true; return; }
    els.detail.querySelectorAll(".ignore-actions, .trail").forEach(function (node) { node.remove(); });
    els.detail.hidden = false;
    els.detailTitle.textContent = group ? ("Grupo · " + group.count + " repeticiones") : ("Línea " + entry.line);
    els.detailFields.innerHTML =
      field("Hora", LogParser.formatTs(entry.ts)) +
      field("Nivel", LogParser.levelName(entry.level)) +
      field("Canal", entry.channel) +
      field("Archivo", fileName(entry.fileId)) +
      field("IP", entry.ip) +
      field("Usuario", entry.uid) +
      field("URL", entry.uri) +
      field("Referer", entry.referer) +
      field("Método", entry.method) +
      field("Estado", entry.status) +
      field("Bytes", entry.bytes) +
      field("Host", entry.host) +
      field("Petición", entry.requestId) +
      field("Tiempo PHP", entry.phpTime == null ? "" : entry.phpTime.toFixed(3) + " s") +
      field("Espera PHP", entry.queueWait == null ? "" : entry.queueWait.toFixed(3) + " s") +
      field("Tiempo Apache", entry.requestTime == null ? "" : entry.requestTime.toFixed(3) + " s") +
      (group ? field("Primera", LogParser.formatTs(group.first)) + field("Última", LogParser.formatTs(group.last)) : "");
    els.detailMessage.textContent = entry.message || entry.raw;
    const ignorePath = pathOf(entry);
    let ignoreHtml = '<div class="ignore-actions">';
    if (entry.ip) ignoreHtml += '<button type="button" class="btn small" data-ignore-ip="' + esc(entry.ip) + '">Ignorar esta IP</button>';
    if (ignorePath) ignoreHtml += '<button type="button" class="btn small" data-ignore-path="' + esc(ignorePath) + '">Ignorar esta ruta</button>';
    ignoreHtml += "</div>";
    if (entry.ip || ignorePath) els.detailFields.insertAdjacentHTML("afterend", ignoreHtml);

    const siblings = state.entries.filter(function (e) { return e.fileId === entry.fileId; });
    const pos = siblings.findIndex(function (e) { return e.id === entry.id; });
    const from = Math.max(0, pos - 4);
    const to = Math.min(siblings.length, pos + 5);
    let html = "<h3>Contexto</h3>";
    for (let i = from; i < to; i++) {
      const item = siblings[i];
      html += '<button type="button" data-jump="' + esc(item.id) + '" class="' + (item.id === entry.id ? "current" : "") + '">' +
        esc(LogParser.formatTs(item.ts) + "  " + (item.message || "").split("\n")[0]) + "</button>";
    }
    els.detailContext.innerHTML = html;

    if (entry.requestId) {
      const related = state.entries.filter(function (item) { return item.requestId === entry.requestId && !isIgnored(item); });
      related.sort(function (a, b) { return (a.ts || 0) - (b.ts || 0); });
      let trail = '<div class="trail"><h3>Misma petición</h3><p class="muted">' + esc(entry.requestId) + "</p>";
      related.forEach(function (item) {
        trail += '<button type="button" data-jump="' + esc(item.id) + '" class="' + (item.id === entry.id ? "current" : "") + '">' +
          esc(LogParser.formatTs(item.ts) + "  " + fileName(item.fileId) + "  " + (item.message || "").split("\n")[0]) + "</button>";
      });
      if (related.length < 2) trail += '<p class="muted">No hay otras líneas con este identificador en los logs cargados.</p>';
      trail += "</div>";
      els.detailContext.insertAdjacentHTML("beforebegin", trail);
    }

    if (group) {
      let occ = "<h3>Ocurrencias</h3>";
      group.members.slice(0, 80).forEach(function (index) {
        const item = state.entries[index];
        occ += '<button type="button" data-jump="' + esc(item.id) + '">' +
          esc(LogParser.formatTs(item.ts) + "  " + fileName(item.fileId) + "  línea " + item.line) + "</button>";
      });
      if (group.count > 80) occ += "<p class=\"muted\">Mostrando 80 de " + group.count + ".</p>";
      els.detailOcc.innerHTML = occ;
    } else {
      els.detailOcc.innerHTML = "";
    }
    renderList();
  }

  function timelineBounds(indices) {
    let min = Infinity;
    let max = -Infinity;
    indices.forEach(function (index) {
      const ts = state.entries[index].ts;
      if (ts == null) return;
      if (ts < min) min = ts;
      if (ts > max) max = ts;
    });
    if (!Number.isFinite(min)) return null;
    if (min === max) max = min + 1000;
    return [min, max];
  }

  function renderTimeline(indices) {
    const canvas = els.timeline;
    const ratio = window.devicePixelRatio || 1;
    const width = canvas.clientWidth || 600;
    const height = 72;
    canvas.width = Math.floor(width * ratio);
    canvas.height = Math.floor(height * ratio);
    const ctx = canvas.getContext("2d");
    ctx.setTransform(ratio, 0, 0, ratio, 0, 0);
    ctx.clearRect(0, 0, width, height);
    const bounds = timelineBounds(indices.length ? indices : state.entries.map(function (_, i) { return i; }));
    canvas._bounds = bounds;
    if (!bounds) {
      els.rangeLabel.textContent = "Sin marcas de tiempo";
      return;
    }
    const buckets = Math.max(24, Math.floor(width / 6));
    const cols = Array.from({ length: buckets }, function () { return [0, 0, 0, 0, 0, 0, 0, 0]; });
    const span = bounds[1] - bounds[0];
    indices.forEach(function (index) {
      const entry = state.entries[index];
      if (entry.ts == null) return;
      let b = Math.floor(((entry.ts - bounds[0]) / span) * (buckets - 1));
      if (b < 0) b = 0;
      if (b >= buckets) b = buckets - 1;
      cols[b][entry.level] = (cols[b][entry.level] || 0) + 1;
    });
    let peak = 1;
    cols.forEach(function (col) {
      const sum = col.reduce(function (a, b) { return a + b; }, 0);
      if (sum > peak) peak = sum;
    });
    const barW = width / buckets;
    cols.forEach(function (col, i) {
      let y = height - 4;
      for (let level = 7; level >= 0; level--) {
        const h = (col[level] / peak) * (height - 10);
        if (!h) continue;
        y -= h;
        ctx.fillStyle = LEVEL_COLORS[level];
        ctx.fillRect(i * barW, y, Math.max(1, barW - 1), h);
      }
    });
    if (state.range) {
      const x1 = ((state.range[0] - bounds[0]) / span) * width;
      const x2 = ((state.range[1] - bounds[0]) / span) * width;
      ctx.fillStyle = "rgba(61, 156, 240, 0.16)";
      ctx.fillRect(x1, 0, Math.max(2, x2 - x1), height);
    }
    els.rangeLabel.textContent = state.range
      ? (LogParser.formatTs(state.range[0]) + " → " + LogParser.formatTs(state.range[1]))
      : (LogParser.formatTs(bounds[0]) + " → " + LogParser.formatTs(bounds[1]));
    els.clearRange.hidden = !state.range;
  }

  function bindTimeline() {
    const canvas = els.timeline;
    let dragging = false;
    let origin = 0;
    function xToTs(x) {
      const bounds = canvas._bounds;
      if (!bounds) return null;
      const rect = canvas.getBoundingClientRect();
      const ratio = Math.min(1, Math.max(0, (x - rect.left) / rect.width));
      return bounds[0] + ratio * (bounds[1] - bounds[0]);
    }
    canvas.addEventListener("mousedown", function (ev) {
      dragging = true;
      origin = ev.clientX;
    });
    window.addEventListener("mouseup", function (ev) {
      if (!dragging) return;
      dragging = false;
      const a = xToTs(origin);
      const b = xToTs(ev.clientX);
      if (a == null || b == null) return;
      if (Math.abs(ev.clientX - origin) < 4) {
        const bounds = canvas._bounds;
        const width = bounds[1] - bounds[0];
        const pad = Math.max(1000, width / 40);
        state.range = [a - pad, a + pad];
      } else {
        state.range = [Math.min(a, b), Math.max(a, b)];
      }
      rebuild();
    });
    canvas.addEventListener("dblclick", function () {
      state.range = null;
      rebuild();
    });
  }

  async function ingestNamedTexts(items) {
    state.parsing = true;
    els.empty.hidden = true;
    for (let i = 0; i < items.length; i++) {
      const item = items[i];
      els.stats.textContent = "Analizando " + item.name + "…";
      const fileId = state.nextFile++;
      const parsed = await LogParser.parseTextAsync(item.text, fileId, function (ratio) {
        els.stats.textContent = "Analizando " + item.name + " · " + Math.round(ratio * 100) + "%";
      });
      parsed.entries.forEach(function (entry) {
        entry.search = LogParser.haystack(entry) + " " + item.name.toLowerCase();
        state.byId.set(entry.id, entry);
        state.entries.push(entry);
      });
      state.files.push({ id: fileId, name: item.name, format: parsed.format, count: parsed.entries.length });
    }
    state.parsing = false;
    refreshFindings();
    renderFiles();
    rebuild();
  }

  async function ingestFiles(fileList) {
    const files = Array.from(fileList || []);
    if (!files.length) return;
    const texts = [];
    for (let i = 0; i < files.length; i++) {
      const file = files[i];
      if (file.size > 450 * 1024 * 1024) {
        toast(file.name + " supera 450 MB y se omitió.");
        continue;
      }
      els.stats.textContent = "Leyendo " + file.name + "…";
      try {
        const expanded = await LogArchive.expandFile(file);
        expanded.forEach(function (part) { texts.push(part); });
      } catch (err) {
        toast("No se pudo leer " + file.name + ": " + err.message);
      }
    }
    if (!texts.length) {
      toast("No se encontraron logs en la selección.");
      rebuild();
      return;
    }
    await ingestNamedTexts(texts);
  }

  async function walkEntry(entry, out) {
    if (entry.isFile) {
      const file = await new Promise(function (resolve, reject) { entry.file(resolve, reject); });
      out.push(file);
      return;
    }
    if (!entry.isDirectory) return;
    const reader = entry.createReader();
    const readBatch = function () {
      return new Promise(function (resolve, reject) { reader.readEntries(resolve, reject); });
    };
    let batch = await readBatch();
    while (batch.length) {
      for (let i = 0; i < batch.length; i++) await walkEntry(batch[i], out);
      batch = await readBatch();
    }
  }

  async function filesFromDrop(dt) {
    const items = Array.from(dt.items || []);
    if (items.length && items[0].webkitGetAsEntry) {
      const out = [];
      for (let i = 0; i < items.length; i++) {
        const entry = items[i].webkitGetAsEntry();
        if (entry) await walkEntry(entry, out);
        else if (items[i].getAsFile()) out.push(items[i].getAsFile());
      }
      return out;
    }
    return Array.from(dt.files || []);
  }

  function exportCsv() {
    const rows = [["hora", "nivel", "canal", "archivo", "ip", "uid", "uri", "estado", "mensaje"]];
    const indices = [];
    if (state.groups) {
      state.groups.forEach(function (g) { g.members.forEach(function (i) { indices.push(i); }); });
    } else {
      state.view.forEach(function (i) { indices.push(i); });
    }
    indices.forEach(function (index) {
      const e = state.entries[index];
      rows.push([
        LogParser.formatTs(e.ts),
        LogParser.levelName(e.level),
        e.channel || "",
        fileName(e.fileId),
        e.ip || "",
        e.uid || "",
        e.uri || "",
        e.status == null ? "" : e.status,
        (e.message || "").replace(/\r?\n/g, " ")
      ]);
    });
    const csv = rows.map(function (row) {
      return row.map(function (cell) {
        const value = String(cell);
        return /[",\n]/.test(value) ? '"' + value.replace(/"/g, '""') + '"' : value;
      }).join(",");
    }).join("\n");
    const blob = new Blob([csv], { type: "text/csv;charset=utf-8" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = "logs-filtrados.csv";
    a.click();
    URL.revokeObjectURL(a.href);
  }

  function exportReport() {
    const cards = state.mode === "security" ? state.findings.security : state.findings.cases;
    const title = state.mode === "security" ? "Informe de seguridad" : "Informe de incidencias";
    let html = "<!DOCTYPE html><html lang=\"es\"><head><meta charset=\"utf-8\"><title>" + title + "</title>";
    html += "<style>body{font:15px/1.45 Segoe UI,sans-serif;max-width:860px;margin:32px auto;padding:0 16px;color:#1b242c} h1{font-size:24px} article{border:1px solid #d5dee6;border-radius:10px;padding:12px;margin:10px 0} .muted{color:#5d6b76} code{font-size:13px}</style></head><body>";
    html += "<h1>" + title + "</h1><p class=\"muted\">Archivos: " + state.files.map(function (file) { return esc(file.name); }).join(", ") + "</p>";
    if (state.ignoreIps.size || state.ignorePaths.size) {
      html += "<p class=\"muted\">Se omitió el ruido ignorado: " +
        Array.from(state.ignoreIps).concat(Array.from(state.ignorePaths)).map(esc).join(", ") + "</p>";
    }
    if (state.files.length >= 2) html += compareHtml().replace(/<select[\s\S]*?<\/select>/g, "");
    if (!cards.length) html += "<p>No hay hallazgos en esta vista.</p>";
    cards.forEach(function (card) {
      html += "<article><h2>" + esc(card.title) + " · " + card.count + "</h2><p>" + esc(card.meaning) + "</p>";
      if (card.extra) html += "<p>" + esc(card.extra) + "</p>";
      if (card.paths && card.paths.length) html += "<p>" + card.paths.map(function (item) { return esc(item.name) + " (" + item.count + ")"; }).join("<br>") + "</p>";
      if (card.ips && card.ips.length) html += "<p class=\"muted\">IPs: " + card.ips.map(function (item) { return esc(item.name) + " (" + item.count + ")"; }).join(", ") + "</p>";
      html += "</article>";
    });
    html += "</body></html>";
    const blob = new Blob([html], { type: "text/html;charset=utf-8" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = state.mode === "security" ? "informe-seguridad.html" : "informe-incidencias.html";
    a.click();
    URL.revokeObjectURL(a.href);
  }

  function clearFilters() {
    state.query = "";
    els.search.value = "";
    state.levelsOff.clear();
    state.channelsOff.clear();
    state.statusOff.clear();
    state.fileOff.clear();
    state.range = null;
    state.onlyIds = null;
    state.focusLabel = "";
    els.groupExact.checked = false;
    els.groupSimilar.checked = false;
    renderFiles();
    rebuild();
  }

  function moveSelection(delta) {
    if (!state.view.length) return;
    let index = 0;
    if (state.selected) {
      index = state.view.findIndex(function (item) { return rowModel(item).key === state.selected; });
      if (index < 0) index = 0;
      else index = Math.min(state.view.length - 1, Math.max(0, index + delta));
    }
    const key = rowModel(state.view[index]).key;
    showDetail(key);
    const top = index * ROW_H;
    if (top < els.viewport.scrollTop) els.viewport.scrollTop = top;
    if (top + ROW_H > els.viewport.scrollTop + els.viewport.clientHeight) {
      els.viewport.scrollTop = top + ROW_H - els.viewport.clientHeight;
    }
  }

  function applyTheme(theme) {
    document.documentElement.dataset.theme = theme;
    localStorage.setItem("lector-theme", theme);
  }

  document.getElementById("btn-open").addEventListener("click", function () { els.fileInput.click(); });
  els.fileInput.addEventListener("change", function () {
    ingestFiles(els.fileInput.files);
    els.fileInput.value = "";
  });
  document.getElementById("btn-sample").addEventListener("click", function () {
    ingestNamedTexts([
      { name: "ejemplo-drupal-watchdog.log", text: SAMPLE.split("\n\n")[0] },
      { name: "ejemplo-access.log", text: SAMPLE.split("\n\n")[1] },
      { name: "ejemplo-php-errors.log", text: SAMPLE.split("\n\n")[2] },
      { name: "ejemplo-casos.log", text: SAMPLE_CASES.split("\n\n")[0] },
      { name: "ejemplo-access-casos.log", text: SAMPLE_CASES.split("\n\n")[1] },
      { name: "ejemplo-drupal-requests.log", text: [
        "[21/Dec/2026:12:01:04 +0000] www.ejemplo.com GET /node/12 http_code=500 query= uid=1 php_pid=42 php_time=0.180 queue_wait=0 request_id=\"v-ejemplo-node12\" drupal_version=\"10.3.0\"",
        "[21/Dec/2026:12:20:01 +0000] www.ejemplo.com GET /buscar http_code=200 query=q=hola uid=0 php_pid=44 php_time=4.800 queue_wait=0 request_id=\"v-ejemplo-lento\" drupal_version=\"10.3.0\"",
        "[21/Dec/2026:12:21:10 +0000] www.ejemplo.com GET /checkout http_code=200 query= uid=44 php_pid=45 php_time=0.220 queue_wait=3.000 request_id=\"v-ejemplo-cola\" drupal_version=\"10.3.0\""
      ].join("\n") },
      { name: "ejemplo-access-peticion.log", text: [
        "203.0.113.10 - - [21/Dec/2026:12:01:04 +0000] \"GET /node/12 HTTP/1.1\" 500 612 \"https://www.ejemplo.com/\" \"Mozilla/5.0\" request_time=210000 request_id=\"v-ejemplo-node12\"",
        "203.0.113.55 - - [21/Dec/2026:12:20:01 +0000] \"GET /buscar?q=hola HTTP/1.1\" 200 1200 \"https://www.ejemplo.com/\" \"Mozilla/5.0\" request_time=4900000 request_id=\"v-ejemplo-lento\""
      ].join("\n") },
      { name: "ejemplo-php-peticion.log", text: "[21-Dec-2026 12:01:04 UTC] PHP Fatal error:  Uncaught Error: Call to undefined function imagewebp() in /var/www/html/modules/image/image.module on line 88\nrequest_id=\"v-ejemplo-node12\"" },
      { name: "ejemplo-ayer.log", text: "203.0.113.77 - - [20/Dec/2026:12:18:01 +0000] \"GET /sites/default/files/hero-portada.jpg HTTP/1.1\" 404 512 \"https://www.ejemplo.com/\" \"Mozilla/5.0\"" },
      { name: "ejemplo-hoy.log", text: [
        "203.0.113.77 - - [21/Dec/2026:12:18:01 +0000] \"GET /sites/default/files/hero-portada.jpg HTTP/1.1\" 404 512 \"https://www.ejemplo.com/\" \"Mozilla/5.0\"",
        "203.0.113.77 - - [21/Dec/2026:12:18:02 +0000] \"GET /sites/default/files/equipo.webp HTTP/1.1\" 404 480 \"https://www.ejemplo.com/nosotros\" \"Mozilla/5.0\""
      ].join("\n") }
    ]);
  });
  document.getElementById("btn-paste").addEventListener("click", function () {
    els.pasteText.value = "";
    els.pasteDialog.showModal();
  });
  document.getElementById("paste-ok").addEventListener("click", function (ev) {
    ev.preventDefault();
    const text = els.pasteText.value;
    els.pasteDialog.close();
    if (text.trim()) ingestNamedTexts([{ name: "pegado.log", text: text }]);
  });
  document.getElementById("btn-export").addEventListener("click", function () {
    if (state.mode === "events") exportCsv();
    else exportReport();
  });
  document.getElementById("btn-theme").addEventListener("click", function () {
    applyTheme(document.documentElement.dataset.theme === "light" ? "dark" : "light");
    renderTimeline(state.groups ? [] : state.view);
    rebuild();
  });
  document.getElementById("btn-errors").addEventListener("click", function () {
    state.levelsOff = new Set([4, 5, 6, 7]);
    rebuild();
  });
  document.getElementById("btn-clear-filters").addEventListener("click", clearFilters);
  document.getElementById("btn-clear-range").addEventListener("click", function () {
    state.range = null;
    rebuild();
  });
  document.getElementById("btn-close-detail").addEventListener("click", function () {
    els.detail.hidden = true;
    state.selected = null;
    renderList();
  });
  document.getElementById("btn-copy").addEventListener("click", async function () {
    try {
      await navigator.clipboard.writeText(els.detailMessage.textContent || "");
      toast("Mensaje copiado");
    } catch (err) {
      toast("No se pudo copiar");
    }
  });

  let searchTimer = 0;
  els.search.addEventListener("input", function () {
    clearTimeout(searchTimer);
    searchTimer = setTimeout(function () {
      state.query = els.search.value.trim();
      rebuild();
    }, 120);
  });
  els.groupExact.addEventListener("change", function () {
    if (els.groupExact.checked) els.groupSimilar.checked = false;
    rebuild();
  });
  els.groupSimilar.addEventListener("change", function () {
    if (els.groupSimilar.checked) els.groupExact.checked = false;
    rebuild();
  });
  els.sortDesc.addEventListener("change", function () {
    state.sortDesc = els.sortDesc.checked;
    rebuild();
  });
  els.channelSearch.addEventListener("input", function () { renderFacets(parseQuery(state.query)); });

  els.severity.addEventListener("change", function (ev) {
    const level = Number(ev.target.dataset.level);
    if (ev.target.checked) state.levelsOff.delete(level);
    else state.levelsOff.add(level);
    rebuild();
  });
  els.channels.addEventListener("change", function (ev) {
    const channel = ev.target.dataset.channel;
    if (ev.target.checked) state.channelsOff.delete(channel);
    else state.channelsOff.add(channel);
    rebuild();
  });
  els.status.addEventListener("change", function (ev) {
    const status = ev.target.dataset.status;
    if (ev.target.checked) state.statusOff.delete(status);
    else state.statusOff.add(status);
    rebuild();
  });
  els.fileList.addEventListener("click", function (ev) {
    const id = ev.target.dataset.remove;
    if (!id) return;
    const fileId = Number(id);
    state.files = state.files.filter(function (f) { return f.id !== fileId; });
    state.entries = state.entries.filter(function (e) { return e.fileId !== fileId; });
    state.byId = new Map(state.entries.map(function (e) { return [e.id, e]; }));
    state.fileOff.delete(fileId);
    state.selected = null;
    state.onlyIds = null;
    state.focusLabel = "";
    els.detail.hidden = true;
    refreshFindings();
    renderFiles();
    rebuild();
  });

  els.viewport.addEventListener("scroll", function () { renderList(); });
  els.rows.addEventListener("click", function (ev) {
    const row = ev.target.closest(".row");
    if (row) showDetail(row.dataset.key);
  });
  els.detail.addEventListener("click", function (ev) {
    const ignoreIp = ev.target.dataset.ignoreIp;
    const ignorePath = ev.target.dataset.ignorePath;
    if (ignoreIp || ignorePath) {
      if (ignoreIp) state.ignoreIps.add(ignoreIp);
      if (ignorePath) state.ignorePaths.add(ignorePath);
      saveIgnore();
      els.detail.hidden = true;
      state.selected = null;
      refreshFindings();
      rebuild();
      toast(ignoreIp ? "IP ignorada" : "Ruta ignorada");
      return;
    }
    const jump = ev.target.dataset.jump;
    if (!jump) return;
    if (state.groups) {
      els.groupExact.checked = false;
      els.groupSimilar.checked = false;
      rebuild();
    }
    showDetail(jump);
  });

  window.addEventListener("keydown", function (ev) {
    const tag = (ev.target && ev.target.tagName) || "";
    if (ev.key === "/" && tag !== "INPUT" && tag !== "TEXTAREA") {
      ev.preventDefault();
      els.search.focus();
    } else if (ev.key === "Escape") {
      if (document.activeElement === els.search && els.search.value) {
        els.search.value = "";
        state.query = "";
        rebuild();
      } else {
        els.detail.hidden = true;
        state.selected = null;
        renderList();
      }
    } else if (ev.key === "ArrowDown" && tag !== "INPUT" && tag !== "TEXTAREA") {
      ev.preventDefault();
      moveSelection(1);
    } else if (ev.key === "ArrowUp" && tag !== "INPUT" && tag !== "TEXTAREA") {
      ev.preventDefault();
      moveSelection(-1);
    }
  });

  window.addEventListener("dragenter", function (ev) {
    ev.preventDefault();
    state.dragDepth++;
    els.overlay.hidden = false;
  });
  window.addEventListener("dragover", function (ev) { ev.preventDefault(); });
  window.addEventListener("dragleave", function (ev) {
    ev.preventDefault();
    state.dragDepth = Math.max(0, state.dragDepth - 1);
    if (!state.dragDepth) els.overlay.hidden = true;
  });
  window.addEventListener("drop", async function (ev) {
    ev.preventDefault();
    state.dragDepth = 0;
    els.overlay.hidden = true;
    const files = await filesFromDrop(ev.dataTransfer);
    ingestFiles(files);
  });
  window.addEventListener("resize", function () { rebuild(); });

  document.querySelectorAll(".view-btn").forEach(function (btn) {
    btn.addEventListener("click", function () { setView(btn.dataset.view); });
  });
  els.findings.addEventListener("click", function (ev) {
    const key = ev.target.dataset.finding;
    if (key) openFinding(key);
  });
  els.findings.addEventListener("change", function (ev) {
    if (ev.target.id === "compare-a") state.compareA = Number(ev.target.value);
    else if (ev.target.id === "compare-b") state.compareB = Number(ev.target.value);
    else return;
    renderFindings();
  });
  els.ignoreList.addEventListener("click", function (ev) {
    const kind = ev.target.dataset.unignore;
    const value = ev.target.dataset.value;
    if (!kind || !value) return;
    if (kind === "ip") state.ignoreIps.delete(value);
    else state.ignorePaths.delete(value);
    saveIgnore();
    refreshFindings();
    rebuild();
  });
  els.focusBar.addEventListener("click", function (ev) {
    if (ev.target.id !== "btn-clear-focus") return;
    state.onlyIds = null;
    state.focusLabel = "";
    rebuild();
  });

  function pad(n) { return String(n).padStart(2, "0"); }
  function localValue(date) {
    return date.getFullYear() + "-" + pad(date.getMonth() + 1) + "-" + pad(date.getDate()) +
      "T" + pad(date.getHours()) + ":" + pad(date.getMinutes());
  }
  function withOffset(value) {
    const date = new Date(value);
    const offset = -date.getTimezoneOffset();
    const sign = offset >= 0 ? "+" : "-";
    const abs = Math.abs(offset);
    return value + ":00" + sign + pad(Math.floor(abs / 60)) + ":" + pad(abs % 60);
  }
  function acquiaStatus(text) { els.acquiaStatus.textContent = text || ""; }

  function showAcquiaStep(connected) {
    els.acquiaConnect.hidden = connected;
    els.acquiaReady.hidden = !connected;
    els.acquiaLogin.hidden = connected;
    els.acquiaFetch.hidden = !connected;
    els.acquiaLogout.hidden = !connected;
  }

  async function loadAcquiaEnvironments() {
    acquiaStatus("Buscando aplicaciones…");
    const data = await LogAcquia.environments();
    els.acquiaEnv.innerHTML = "";
    data.applications.forEach(function (app) {
      app.environments.forEach(function (env) {
        if (!env.id) return;
        const option = document.createElement("option");
        option.value = env.id;
        option.textContent = app.name + " · " + (env.label || env.name || env.id);
        option.dataset.name = env.name || "";
        els.acquiaEnv.appendChild(option);
      });
    });
    if (!els.acquiaEnv.options.length) {
      acquiaStatus("La cuenta entró, pero no hay entornos visibles.");
      return;
    }
    await checkAcquiaPermission();
  }

  async function checkAcquiaPermission() {
    const environment = els.acquiaEnv.value;
    if (!environment) return;
    els.acquiaPerm.textContent = "Comprobando el permiso de descarga…";
    els.acquiaPerm.className = "perm";
    els.acquiaFetch.disabled = true;
    const result = await LogAcquia.check(environment);
    if (!result.allowed) {
      els.acquiaPerm.textContent = result.error || "Esta cuenta no puede descargar logs de este entorno.";
      els.acquiaPerm.className = "perm no";
      els.acquiaLogs.innerHTML = "";
      acquiaStatus("");
      return;
    }
    els.acquiaPerm.textContent = "Esta cuenta puede descargar logs de este entorno.";
    els.acquiaPerm.className = "perm yes";
    const labels = result.labels || {};
    els.acquiaLogs.innerHTML = (result.logs || []).map(function (name) {
      const checked = name === "apache-access" || name === "php-error" || name === "drupal-watchdog" ? " checked" : "";
      return '<label><input type="checkbox" value="' + esc(name) + '"' + checked + "> " + esc(labels[name] || name) + "</label>";
    }).join("");
    els.acquiaFetch.disabled = false;
    acquiaStatus("");
  }

  async function openAcquia() {
    els.acquiaDialog.showModal();
    acquiaStatus("");
    els.acquiaOffline.hidden = true;
    try {
      const info = await LogAcquia.status();
      els.acquiaAcli.hidden = !info.acli;
      if (info.connected) {
        els.acquiaAccount.textContent = "Conectado como " + (info.account || "Acquia") + ".";
        showAcquiaStep(true);
        await loadAcquiaEnvironments();
      } else {
        showAcquiaStep(false);
      }
    } catch (err) {
      els.acquiaOffline.hidden = false;
      els.acquiaConnect.hidden = true;
      els.acquiaReady.hidden = true;
      els.acquiaLogin.hidden = true;
      els.acquiaFetch.hidden = true;
      els.acquiaLogout.hidden = true;
    }
  }

  document.getElementById("btn-acquia").addEventListener("click", openAcquia);
  els.acquiaLogin.addEventListener("click", async function () {
    acquiaStatus("Conectando…");
    try {
      await LogAcquia.login({ mode: "api", key: els.acquiaKey.value.trim(), secret: els.acquiaSecret.value });
      els.acquiaSecret.value = "";
      els.acquiaAccount.textContent = "Conectado.";
      showAcquiaStep(true);
      await loadAcquiaEnvironments();
    } catch (err) {
      acquiaStatus(err.message);
    }
  });
  els.acquiaAcli.addEventListener("click", async function () {
    acquiaStatus("Usando Acquia CLI…");
    try {
      await LogAcquia.login({ mode: "acli" });
      els.acquiaAccount.textContent = "Conectado con Acquia CLI.";
      showAcquiaStep(true);
      await loadAcquiaEnvironments();
    } catch (err) {
      acquiaStatus(err.message);
    }
  });
  els.acquiaEnv.addEventListener("change", function () {
    checkAcquiaPermission().catch(function (err) { acquiaStatus(err.message); });
  });
  els.acquiaLogout.addEventListener("click", async function () {
    await LogAcquia.logout();
    els.acquiaKey.value = "";
    els.acquiaSecret.value = "";
    showAcquiaStep(false);
    acquiaStatus("Sesión cerrada. La clave no quedó guardada.");
  });
  els.acquiaFetch.addEventListener("click", async function () {
    const logs = Array.from(els.acquiaLogs.querySelectorAll("input:checked")).map(function (input) { return input.value; });
    els.acquiaFetch.disabled = true;
    try {
      const file = await LogAcquia.fetchLogs({
        environment: els.acquiaEnv.value,
        logs: logs,
        from: withOffset(els.acquiaFrom.value),
        to: withOffset(els.acquiaTo.value)
      }, acquiaStatus);
      els.acquiaDialog.close();
      await ingestFiles([file]);
      toast("Logs de Acquia cargados");
    } catch (err) {
      acquiaStatus(err.message);
    }
    els.acquiaFetch.disabled = false;
  });

  const now = new Date();
  const earlier = new Date(now.getTime() - 6 * 60 * 60 * 1000);
  els.acquiaFrom.value = localValue(earlier);
  els.acquiaTo.value = localValue(now);

  loadIgnore();
  applyTheme(localStorage.getItem("lector-theme") || "dark");
  state.sortDesc = true;
  document.body.dataset.view = "events";
  bindTimeline();
  rebuild();
})();
