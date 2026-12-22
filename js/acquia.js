(function (global) {
  async function readJson(response) {
    const text = await response.text();
    let data = null;
    try { data = text ? JSON.parse(text) : null; } catch (err) { data = null; }
    if (!response.ok) {
      const message = data && data.error ? data.error : ("Error " + response.status);
      throw new Error(message);
    }
    return data;
  }

  async function status() {
    const response = await fetch("/api/acquia/status", { cache: "no-store" });
    return readJson(response);
  }

  async function login(payload) {
    const response = await fetch("/api/acquia/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload)
    });
    return readJson(response);
  }

  async function logout() {
    await fetch("/api/acquia/logout", { method: "POST" });
  }

  async function environments() {
    const response = await fetch("/api/acquia/environments", { cache: "no-store" });
    return readJson(response);
  }

  async function check(environmentId) {
    const response = await fetch("/api/acquia/check?environment=" + encodeURIComponent(environmentId), { cache: "no-store" });
    return readJson(response);
  }

  async function fetchLogs(payload, onProgress) {
    const start = await fetch("/api/acquia/fetch", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload)
    });
    const job = await readJson(start);
    let current = job;
    while (current.state === "running") {
      if (onProgress) onProgress(current.message || "Preparando logs…");
      await new Promise(function (resolve) { setTimeout(resolve, 1500); });
      const poll = await fetch("/api/acquia/job?id=" + encodeURIComponent(current.id), { cache: "no-store" });
      current = await readJson(poll);
    }
    if (current.state !== "done") throw new Error(current.message || "No se pudieron traer los logs.");
    if (onProgress) onProgress("Cargando los archivos…");
    const file = await fetch("/api/acquia/job-file?id=" + encodeURIComponent(current.id), { cache: "no-store" });
    if (!file.ok) throw new Error("Los logs se prepararon, pero no se pudieron descargar al lector.");
    const blob = await file.blob();
    return new File([blob], current.filename || "acquia-logs.zip", { type: "application/zip" });
  }

  global.LogAcquia = {
    status: status,
    login: login,
    logout: logout,
    environments: environments,
    check: check,
    fetchLogs: fetchLogs
  };
})(typeof self !== "undefined" ? self : this);
