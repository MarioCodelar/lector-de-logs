(function (global) {
  const IMAGE = /\.(?:jpe?g|png|gif|webp|svg|avif|ico|bmp)(?:$|\?)/i;
  const STYLE = /\.css(?:$|\?)/i;
  const SCRIPT = /\.m?js(?:$|\?)/i;
  const FONT = /\.(?:woff2?|ttf|otf|eot)(?:$|\?)/i;
  const MEDIA = /\.(?:mp4|webm|mp3|pdf)(?:$|\?)/i;

  const RULES = [
    {
      id: "inject",
      area: "security",
      group: "Intentos de ataque",
      severity: "alta",
      title: "Posible inyección en la dirección",
      meaning: "La URL trae texto típico de un intento de alterar una consulta o un comando. Si el servidor respondió con éxito, conviene revisar esa ruta.",
      test: function (entry, text) {
        return /(?:union(?:\s|\/\*.*?\*\/|\+)+select|information_schema|sleep\s*\(|benchmark\s*\(|waitfor\s+delay|\bor\b\s+1\s*=\s*1|'\s*or\s*'|;\s*(?:drop|insert|update)\s+)/i.test(text);
      }
    },
    {
      id: "xss",
      area: "security",
      group: "Intentos de ataque",
      severity: "media",
      title: "Posible intento de insertar un script",
      meaning: "La petición incluye etiquetas o código de navegador. Suele ser una prueba para ver si el sitio refleja ese texto sin filtrarlo.",
      test: function (entry, text) {
        return /(?:<script|javascript:|onerror\s*=|onload\s*=|<img[^>]+onerror)/i.test(text);
      }
    },
    {
      id: "traversal",
      area: "security",
      group: "Intentos de ataque",
      severity: "alta",
      title: "Intento de leer archivos internos",
      meaning: "La dirección intenta salir de la carpeta pública o abrir archivos del sistema, como configuración o claves.",
      test: function (entry, text) {
        return /(?:\.\.\/|\.\.%2f|%2e%2e|\/etc\/passwd|\/\.env\b|\/\.git\b|wp-config\.php|php:\/\/|file:\/\/|\/proc\/self)/i.test(text);
      }
    },
    {
      id: "command",
      area: "security",
      group: "Intentos de ataque",
      severity: "alta",
      title: "Posible intento de ejecutar comandos",
      meaning: "La petición incluye órdenes de sistema o patrones usados para hacer que el servidor ejecute algo.",
      test: function (entry, text) {
        return /(?:;|\||`|\$\()\s*(?:wget|curl|bash|sh|cmd\.exe|powershell)\b|\/bin\/(?:ba)?sh|\$\{jndi:/i.test(text);
      }
    },
    {
      id: "shell",
      area: "security",
      group: "Intentos de ataque",
      severity: "alta",
      title: "Archivo ejecutable en una carpeta de subidas",
      meaning: "Alguien pidió un archivo de programa dentro de una carpeta pensada para imágenes o documentos. Eso puede ser la búsqueda de una puerta trasera.",
      test: function (entry) {
        const uri = entry.uri || "";
        return /\/(?:sites\/default\/files|wp-content\/uploads|files)\//i.test(uri) && /\.(?:php|phtml|phar|asp|aspx|jsp)(?:$|\?)/i.test(uri);
      }
    },
    {
      id: "scanner",
      area: "security",
      group: "Intentos de ataque",
      severity: "media",
      title: "Herramienta automática de escaneo",
      meaning: "El navegador declarado coincide con un escáner conocido. No siempre es un ataque exitoso, pero sí una revisión hostil o no autorizada.",
      test: function (entry, text) {
        return /(?:sqlmap|nikto|nmap|masscan|dirbuster|gobuster|wpscan|nessus|acunetix|nuclei|zgrab)/i.test((entry.agent || "") + " " + text);
      }
    },
    {
      id: "probe",
      area: "security",
      group: "Intentos de ataque",
      severity: "baja",
      title: "Sondeo de rutas de administración o de otros sistemas",
      meaning: "Pidieron paneles o archivos que este sitio Drupal normalmente no usa, como accesos de WordPress o gestores de base de datos.",
      test: function (entry) {
        return /(?:\/wp-login\.php|\/xmlrpc\.php|\/wp-admin|\/wp-includes\/|\/wp-content\/|wlwmanifest\.xml|\/phpmyadmin|\/administrator\/|\/vendor\/phpunit|\/actuator\/|\/\.aws\/|\/products\.json|\/settings\.json|\/admin\/config\.json|\/composer\/|zzprobe)/i.test(pathOf(entry) + " " + (entry.uri || "") + " " + (entry.message || ""));
      }
    },
    {
      id: "login-fail",
      area: "security",
      group: "Accesos y fuerza bruta",
      severity: "media",
      title: "Inicio de sesión fallido",
      meaning: "Drupal registró un intento de entrar que no funcionó. Uno solo puede ser un error de la persona; muchos seguidos ya son otra cosa.",
      test: function (entry) {
        const channel = (entry.channel || "").toLowerCase();
        const msg = entry.message || "";
        return channel === "user" && /(?:login attempt failed|unrecognized username|failed login|intento de inicio)/i.test(msg);
      }
    },
    {
      id: "denied",
      area: "security",
      group: "Accesos y fuerza bruta",
      severity: "baja",
      title: "Acceso denegado",
      meaning: "Drupal bloqueó una página o acción porque la persona no tenía permiso. Sirve para ver si alguien insiste en zonas privadas.",
      test: function (entry) {
        return (entry.channel || "").toLowerCase() === "access denied" || entry.status === 403 || entry.status === 401;
      }
    },
    {
      id: "exposed",
      area: "security",
      group: "Debilidades visibles",
      severity: "alta",
      title: "El registro muestra un dato sensible",
      meaning: "Un mensaje dejó a la vista algo que no debería quedar en un log, como una clave, un token o una contraseña.",
      test: function (entry, text) {
        return /(?:password|passwd|secret|api[_-]?key|token|authorization)\s*[:=]\s*\S+/i.test(text) && !/user-agent/i.test(text);
      }
    },
    {
      id: "pii",
      area: "security",
      group: "Debilidades visibles",
      severity: "alta",
      title: "El registro guarda datos personales",
      meaning: "Un mensaje dejó nombres, correos, teléfonos o documentos de identidad. Eso no debería quedar en el watchdog ni circular en un archivo de logs.",
      test: function (entry, text) {
        return /(?:"Email"\s*:\s*"[^"]+@"|"NationalId"\s*:\s*"[^"]+"|"MobilePhone"\s*:\s*"[^"]+"|"BankAccHolderName"\s*:\s*"[^"]+")/i.test(text);
      }
    },
    {
      id: "paths",
      area: "security",
      group: "Debilidades visibles",
      severity: "baja",
      title: "El error revela rutas internas del servidor",
      meaning: "El mensaje de PHP o del sistema muestra la ruta completa de un archivo. Eso ayuda a quien depura, y también a quien ataca.",
      test: function (entry) {
        const channel = (entry.channel || "").toLowerCase();
        return (entry.level <= 4 || channel === "access denied" || channel === "client error" || channel === "php") &&
          /(?:\/var\/www\/|\/mnt\/www\/|[A-Z]:\\|[\\/]docroot[\\/])/i.test(entry.message || "");
      }
    }
  ];

  const CASES = [
    {
      id: "images",
      title: "Imágenes que no cargan",
      meaning: "El navegador pidió una imagen y el servidor respondió que no existe. Suele verse como un hueco o un icono roto en la página.",
      test: function (entry) { return isMissing(entry) && IMAGE.test(pathOf(entry)); }
    },
    {
      id: "css",
      title: "Estilos que no cargan",
      meaning: "Falta una hoja CSS. La página puede verse sin diseño, con textos sueltos o colores por defecto.",
      test: function (entry) { return isMissing(entry) && STYLE.test(pathOf(entry)); }
    },
    {
      id: "js",
      title: "Scripts que no cargan",
      meaning: "Falta un archivo JavaScript. Botones, menús o formularios pueden dejar de responder.",
      test: function (entry) { return isMissing(entry) && SCRIPT.test(pathOf(entry)); }
    },
    {
      id: "fonts",
      title: "Fuentes que no cargan",
      meaning: "Falta un archivo de tipografía. El texto sigue visible, pero con otra letra.",
      test: function (entry) { return isMissing(entry) && FONT.test(pathOf(entry)); }
    },
    {
      id: "media",
      title: "Documentos o medios que faltan",
      meaning: "No se encontró un PDF, un video u otro archivo que la página intentó abrir.",
      test: function (entry) { return isMissing(entry) && MEDIA.test(pathOf(entry)); }
    },
    {
      id: "pages",
      title: "Páginas no encontradas",
      meaning: "Alguien abrió una dirección que Drupal o el servidor no reconocen. Puede ser un enlace roto o un rastreo.",
      test: function (entry) {
        const path = pathOf(entry);
        if (IMAGE.test(path) || STYLE.test(path) || SCRIPT.test(path) || FONT.test(path) || MEDIA.test(path)) return false;
        return entry.status === 404 || (entry.channel || "").toLowerCase() === "page not found";
      }
    },
    {
      id: "server",
      title: "Errores del servidor",
      meaning: "La petición terminó en un error 500 o similar. La página no se pudo entregar bien.",
      test: function (entry) { return entry.status >= 500; }
    },
    {
      id: "php",
      title: "Errores de PHP",
      meaning: "El código se detuvo o avisó de un fallo. Si es fatal, esa petición normalmente no terminó.",
      test: function (entry) {
        const text = (entry.channel || "") + " " + (entry.message || "");
        return /(?:php fatal|fatal error|parse error|uncaught)/i.test(text) || ((entry.channel || "").toLowerCase() === "php" && entry.level <= 3);
      }
    },
    {
      id: "database",
      title: "Fallos de base de datos",
      meaning: "Drupal o PHP no pudieron hablar con la base de datos, o una consulta falló.",
      test: function (entry) {
        return /(?:sqlstate|pdoexception|database connection|mysql server has gone away|too many connections|deadlock)/i.test(entry.message || "");
      }
    },
    {
      id: "memory",
      title: "Memoria o tiempo agotado",
      meaning: "Una petición usó más memoria o más tiempo del permitido y se cortó.",
      test: function (entry) {
        return /(?:allowed memory size|out of memory|maximum execution time|timed out)/i.test(entry.message || "");
      }
    },
    {
      id: "permissions",
      title: "Permisos de archivos",
      meaning: "El servidor no pudo leer o escribir un archivo por falta de permiso.",
      test: function (entry) {
        return /(?:permission denied|failed to open stream|failed to write|read-only file system)/i.test(entry.message || "");
      }
    },
    {
      id: "slow-code",
      title: "Peticiones lentas por el código",
      meaning: "PHP tardó 2 segundos o más y casi no hubo espera. El tiempo se fue en la propia petición: código, consultas o un servicio externo.",
      test: function (entry) { return entry.phpTime >= 2 && !(entry.queueWait >= 1); }
    },
    {
      id: "php-queue",
      title: "Peticiones esperando un proceso PHP",
      meaning: "La petición esperó 1 segundo o más a que hubiera un proceso PHP libre. Eso apunta a saturación, no a un fallo puntual del código.",
      test: function (entry) { return entry.queueWait >= 1; }
    },
    {
      id: "slow-http",
      title: "Respuestas lentas del servidor",
      meaning: "Apache tardó 2 segundos o más en entregar la respuesta, y no hay un tiempo de PHP para separar la causa.",
      test: function (entry) { return entry.requestTime >= 2 && entry.phpTime == null; }
    },
    {
      id: "cron",
      title: "Tareas programadas con problema",
      meaning: "El cron de Drupal o una tarea de Acquia dejó un error o no terminó como se esperaba.",
      test: function (entry) {
        const channel = (entry.channel || "").toLowerCase();
        return (channel === "cron" || /cron/i.test(entry.message || "")) && entry.level <= 4;
      }
    },
    {
      id: "blocked-pages",
      title: "Páginas públicas bloqueadas",
      meaning: "Drupal negó el acceso a una ruta que no es de administración. Si es una campaña o una página de donación, la gente no puede abrirla.",
      test: function (entry) {
        const channel = (entry.channel || "").toLowerCase();
        if (channel !== "access denied" && entry.status !== 403) return false;
        const path = pathOf(entry);
        return !/\/(?:admin(?:\/|$|\.)|user\/(?:login|register|password|logout)|node\/add)/i.test(path);
      }
    },
    {
      id: "csp",
      title: "Scripts bloqueados por la política de seguridad",
      meaning: "La política CSP impidió cargar un script. Puede ser un rastreador ajeno, o un recurso propio que falta autorizar y deja de funcionar.",
      test: function (entry) {
        return (entry.channel || "").toLowerCase() === "seckit" || /CSP: Directive/i.test(entry.message || "");
      }
    },
    {
      id: "assets-bad",
      title: "Pedidos rotos de CSS o JavaScript",
      meaning: "Drupal rechazó una petición de estilos o scripts porque faltaban datos, como el tema. A veces es un mapa de depuración; si pasa en páginas reales, el diseño o los botones pueden fallar.",
      test: function (entry) {
        const channel = (entry.channel || "").toLowerCase();
        return channel === "client error" && /(?:AssetController|theme must be passed|libraries to include|css_|js_)/i.test((entry.message || "") + " " + (entry.uri || ""));
      }
    },
    {
      id: "payment-fail",
      title: "Pagos que no se confirmaron",
      meaning: "El canal de pagos registró un intento que no terminó bien. Conviene cruzarlo con el formulario y con la pasarela.",
      test: function (entry) {
        const channel = (entry.channel || "").toLowerCase();
        if (channel.indexOf("payment") === -1) return false;
        return !/(?:success|successfully|created or updated)/i.test(entry.message || "");
      }
    }
  ];

  function pathOf(entry) {
    const channel = (entry.channel || "").toLowerCase();
    if (channel === "page not found") {
      const missing = String(entry.message || "").split(/\s+request_id=/)[0].trim();
      if (missing) return missing;
    }
    if (channel === "access denied") {
      const denied = String(entry.message || "").match(/^Path:\s+(\S+)/);
      if (denied) return denied[1].replace(/\.$/, "");
    }
    return entry.uri || entry.message || "";
  }

  function isMissing(entry) {
    return entry.status === 404 || (entry.channel || "").toLowerCase() === "page not found";
  }

  function textOf(entry) {
    let uri = entry.uri || "";
    try { uri = decodeURIComponent(uri.replace(/\+/g, " ")); } catch (err) { uri = entry.uri || ""; }
    return [uri, entry.message, entry.referer, entry.agent, entry.raw].join(" ");
  }

  function outcome(entry) {
    if (entry.status == null) return "";
    if (entry.status >= 200 && entry.status < 400) return "El servidor la aceptó (" + entry.status + ").";
    if (entry.status === 401 || entry.status === 403) return "El servidor la rechazó (" + entry.status + ").";
    if (entry.status === 404) return "La ruta no existía (404).";
    if (entry.status >= 500) return "El servidor falló al responder (" + entry.status + ").";
    return "Respuesta " + entry.status + ".";
  }

  function bump(map, key, entry) {
    let item = map.get(key);
    if (!item) {
      item = { count: 0, ids: [], ips: {}, samples: [], paths: {} };
      map.set(key, item);
    }
    item.count++;
    if (item.ids.length < 400) item.ids.push(entry.id);
    if (entry.ip) item.ips[entry.ip] = (item.ips[entry.ip] || 0) + 1;
    const path = pathOf(entry).split("?")[0];
    if (path) item.paths[path] = (item.paths[path] || 0) + 1;
    if (item.samples.length < 6) {
      item.samples.push({
        id: entry.id,
        text: (entry.method ? entry.method + " " : "") + (entry.uri || entry.message || "").split("\n")[0],
        note: outcome(entry),
        ip: entry.ip || ""
      });
    }
  }

  function topKeys(map, limit) {
    return Object.keys(map).sort(function (a, b) { return map[b] - map[a]; }).slice(0, limit).map(function (key) {
      return { name: key, count: map[key] };
    });
  }

  function acceptedBoost(bucket) {
    return bucket.samples.some(function (sample) { return /aceptó/.test(sample.note); });
  }

  function analyze(entries) {
    const security = new Map();
    const cases = new Map();
    const loginByIp = {};
    const missingByIp = {};

    for (let i = 0; i < entries.length; i++) {
      const entry = entries[i];
      const text = textOf(entry);
      for (let r = 0; r < RULES.length; r++) {
        if (RULES[r].test(entry, text)) bump(security, RULES[r].id, entry);
      }
      for (let c = 0; c < CASES.length; c++) {
        if (CASES[c].test(entry)) bump(cases, CASES[c].id, entry);
      }
      const loginPath = /(?:\/user\/login|\/wp-login\.php)/i.test(entry.uri || "");
      const failedLogin = (entry.channel || "").toLowerCase() === "user" && /login attempt failed|unrecognized username/i.test(entry.message || "");
      if (entry.ip && (failedLogin || (loginPath && (entry.status === 403 || entry.method === "POST")))) {
        if (!loginByIp[entry.ip]) loginByIp[entry.ip] = [];
        loginByIp[entry.ip].push(entry);
      }
      if (entry.ip && isMissing(entry)) {
        if (!missingByIp[entry.ip]) missingByIp[entry.ip] = [];
        missingByIp[entry.ip].push(entry);
      }
    }

    const bruteIds = [];
    const bruteIps = {};
    Object.keys(loginByIp).forEach(function (ip) {
      if (loginByIp[ip].length < 8) return;
      bruteIps[ip] = loginByIp[ip].length;
      loginByIp[ip].forEach(function (entry) {
        if (bruteIds.length < 400) bruteIds.push(entry.id);
      });
    });

    const scanIds = [];
    const scanIps = {};
    Object.keys(missingByIp).forEach(function (ip) {
      const paths = {};
      missingByIp[ip].forEach(function (entry) { paths[pathOf(entry).split("?")[0]] = true; });
      const distinct = Object.keys(paths).length;
      if (distinct < 25) return;
      scanIps[ip] = distinct;
      missingByIp[ip].forEach(function (entry) {
        if (scanIds.length < 400) scanIds.push(entry.id);
      });
    });

    const securityCards = RULES.map(function (rule) {
      const bucket = security.get(rule.id);
      if (!bucket) return null;
      const accepted = acceptedBoost(bucket);
      return cardFrom(rule, bucket, accepted && rule.severity !== "baja" ? "alta" : rule.severity, accepted
        ? "Al menos una de estas peticiones recibió una respuesta correcta. Revísala antes que las que el servidor rechazó."
        : "");
    }).filter(Boolean);

    if (Object.keys(bruteIps).length) {
      securityCards.push({
        id: "brute",
        area: "security",
        group: "Accesos y fuerza bruta",
        severity: "alta",
        title: "Muchos intentos de inicio de sesión desde la misma IP",
        meaning: "Una misma dirección insistió en entrar varias veces. Eso encaja con una prueba de contraseñas, no con un olvido aislado.",
        extra: "",
        count: Object.keys(bruteIps).reduce(function (sum, ip) { return sum + bruteIps[ip]; }, 0),
        ids: bruteIds,
        ips: topKeys(bruteIps, 5),
        paths: [],
        samples: []
      });
    }

    if (Object.keys(scanIps).length) {
      securityCards.push({
        id: "scan-404",
        area: "security",
        group: "Accesos y fuerza bruta",
        severity: "media",
        title: "Una IP pidió muchas rutas que no existen",
        meaning: "La misma dirección acumuló muchos errores 404 distintos. Suele ser un escaneo buscando paneles, copias de seguridad o archivos olvidados.",
        extra: "",
        count: Object.keys(scanIps).reduce(function (sum, ip) { return sum + scanIps[ip]; }, 0),
        ids: scanIds,
        ips: topKeys(scanIps, 5),
        paths: [],
        samples: []
      });
    }

    const caseCards = CASES.map(function (rule) {
      const bucket = cases.get(rule.id);
      if (!bucket) return null;
      return cardFrom({
        id: rule.id,
        area: "cases",
        group: rule.id === "images" || rule.id === "css" || rule.id === "js" || rule.id === "fonts" || rule.id === "media" ? "Archivos que faltan" : (rule.id === "slow-code" || rule.id === "php-queue" || rule.id === "slow-http" ? "Lentitud" : (rule.id === "csp" || rule.id === "assets-bad" ? "Configuración del sitio" : "Fallos del sitio")),
        severity: rule.id === "server" || rule.id === "php" || rule.id === "database" || rule.id === "memory" || rule.id === "php-queue" || rule.id === "blocked-pages" || rule.id === "payment-fail" ? "alta" : (rule.id === "csp" || rule.id === "assets-bad" ? "baja" : "media"),
        title: rule.title,
        meaning: rule.meaning
      }, bucket, null, "");
    }).filter(Boolean);

    return {
      security: securityCards,
      cases: caseCards
    };
  }

  function cardFrom(rule, bucket, severity, extra) {
    return {
      id: rule.id,
      area: rule.area,
      group: rule.group,
      severity: severity || rule.severity,
      title: rule.title,
      meaning: rule.meaning,
      extra: extra,
      count: bucket.count,
      ids: bucket.ids,
      ips: topKeys(bucket.ips, 5),
      paths: topKeys(bucket.paths, 6),
      samples: bucket.samples
    };
  }

  function signature(entry) {
    return (entry.channel || "") + "|" + String(entry.message || "")
      .toLowerCase()
      .replace(/\b\d{1,3}(?:\.\d{1,3}){3}\b/g, "#")
      .replace(/\b\d+\b/g, "#")
      .replace(/\s+/g, " ")
      .trim()
      .slice(0, 180);
  }

  function bag(entries) {
    const map = new Map();
    let errors = 0;
    entries.forEach(function (entry) {
      if (entry.level <= 3) errors++;
      const key = signature(entry);
      let item = map.get(key);
      if (!item) {
        item = { key: key, count: 0, sample: (entry.message || "").split("\n")[0], ids: [] };
        map.set(key, item);
      }
      item.count++;
      if (item.ids.length < 80) item.ids.push(entry.id);
    });
    return { map: map, errors: errors, total: entries.length };
  }

  function compare(before, after) {
    const left = bag(before);
    const right = bag(after);
    const newer = [];
    const gone = [];
    const up = [];
    const down = [];
    right.map.forEach(function (item, key) {
      const prev = left.map.get(key);
      if (!prev) newer.push({ sample: item.sample, before: 0, after: item.count, ids: item.ids });
      else if (item.count > prev.count) up.push({ sample: item.sample, before: prev.count, after: item.count, ids: item.ids });
    });
    left.map.forEach(function (item, key) {
      const next = right.map.get(key);
      if (!next) gone.push({ sample: item.sample, before: item.count, after: 0, ids: item.ids });
      else if (next.count < item.count) down.push({ sample: item.sample, before: item.count, after: next.count, ids: next.ids });
    });
    function rank(list) {
      return list.sort(function (a, b) { return (b.after + b.before) - (a.after + a.before); }).slice(0, 8);
    }
    return {
      beforeTotal: left.total,
      afterTotal: right.total,
      beforeErrors: left.errors,
      afterErrors: right.errors,
      newer: rank(newer),
      gone: rank(gone),
      up: rank(up),
      down: rank(down)
    };
  }

  global.LogFindings = { analyze: analyze, compare: compare };
})(typeof self !== "undefined" ? self : this);
