#!/usr/bin/env python3
"""Servidor local del lector: archivos estáticos y descarga de logs de Acquia."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tempfile
import threading
import time
import uuid
import zipfile
from datetime import datetime, timedelta, timezone
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qs, quote, urlencode, urlparse
from urllib.request import Request, urlopen

ROOT = os.path.dirname(os.path.abspath(__file__))
HOST = "127.0.0.1"
PORT = 8787
TOKEN_URL = "https://accounts.acquia.com/api/auth/oauth/token"
API = "https://cloud.acquia.com/api"
ENV_RE = re.compile(r"^[A-Za-z0-9._:-]{1,120}$")
LOG_TYPES = {
    "apache-access": "Accesos web",
    "apache-error": "Errores de Apache",
    "php-error": "Errores de PHP",
    "drupal-watchdog": "Watchdog de Drupal",
    "drupal-request": "Peticiones de Drupal",
    "fpm-access": "Accesos de PHP-FPM",
    "fpm-error": "Errores de PHP-FPM",
    "mysql-slow": "Consultas lentas",
}

SESSION = {"mode": None, "key": "", "secret": "", "token": "", "expires": 0.0, "account": ""}
JOBS = {}
LOCK = threading.Lock()


def json_bytes(payload, status=200):
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    return status, body, "application/json; charset=utf-8"


def acli_path():
    return shutil.which("acli") or shutil.which("acli.bat")


def http_json(method, url, headers=None, body=None, timeout=40):
    data = None
    req_headers = dict(headers or {})
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        req_headers["Content-Type"] = "application/json"
    request = Request(url, data=data, headers=req_headers, method=method)
    try:
        with urlopen(request, timeout=timeout) as response:
            raw = response.read()
            return response.status, raw, dict(response.headers)
    except HTTPError as err:
        return err.code, err.read(), dict(err.headers)
    except URLError as err:
        raise RuntimeError("No se pudo contactar a Acquia: " + str(err.reason)) from err


def token():
    if SESSION["mode"] != "api":
        raise RuntimeError("Primero conecta la cuenta de Acquia.")
    if SESSION["token"] and time.time() < SESSION["expires"] - 30:
        return SESSION["token"]
    body = urlencode({
        "client_id": SESSION["key"],
        "client_secret": SESSION["secret"],
        "grant_type": "client_credentials",
    }).encode("utf-8")
    request = Request(TOKEN_URL, data=body, headers={"Content-Type": "application/x-www-form-urlencoded"}, method="POST")
    try:
        with urlopen(request, timeout=30) as response:
            payload = json.loads(response.read().decode("utf-8"))
    except HTTPError:
        raise RuntimeError("Acquia rechazó la clave o el secreto.")
    except URLError as err:
        raise RuntimeError("No se pudo iniciar sesión en Acquia: " + str(err.reason)) from err
    access = payload.get("access_token")
    if not access:
        raise RuntimeError("Acquia no devolvió un acceso válido.")
    SESSION["token"] = access
    SESSION["expires"] = time.time() + int(payload.get("expires_in") or 300)
    return access


def api(method, path, body=None, timeout=40):
    if SESSION["mode"] == "acli":
        return acli_api(method, path, body)
    url = path if path.startswith("http") else API + path
    status, raw, headers = http_json(method, url, {"Authorization": "Bearer " + token(), "Accept": "application/json"}, body, timeout)
    return status, raw, headers


def acli_api(method, path, body=None):
    binary = acli_path()
    if not binary:
        raise RuntimeError("Acquia CLI no está instalado en este equipo.")
    command = [binary, "-n", "--no-interaction"]
    clean = path.split("?", 1)[0]
    parts = [part for part in clean.strip("/").split("/") if part]
    if method == "GET" and parts == ["applications"]:
        command += ["api:applications:list"]
    elif method == "GET" and len(parts) == 3 and parts[0] == "applications" and parts[2] == "environments":
        command += ["api:applications:environment-list", parts[1]]
    elif method == "GET" and len(parts) == 3 and parts[0] == "environments" and parts[2] == "logs":
        command += ["api:environments:log-list", parts[1]]
    elif method == "POST" and len(parts) == 4 and parts[0] == "environments" and parts[2] == "logs":
        command += ["api:environments:log-create", parts[1], parts[3]]
        if body:
            if body.get("from"):
                command.append("--from=" + body["from"])
            if body.get("to"):
                command.append("--to=" + body["to"])
    elif method == "GET" and len(parts) == 4 and parts[0] == "environments" and parts[2] == "logs":
        command += ["api:environments:log-download", parts[1], parts[3]]
    else:
        raise RuntimeError("Esta acción no está disponible con Acquia CLI.")
    try:
        completed = subprocess.run(command, capture_output=True, text=True, timeout=90, check=False)
    except subprocess.TimeoutExpired as err:
        raise RuntimeError("Acquia CLI tardó demasiado.") from err
    output = (completed.stdout or "").strip()
    if completed.returncode != 0:
        detail = (completed.stderr or output or "Acquia CLI no pudo completar la acción.").strip()
        lowered = detail.lower()
        if "403" in detail or "permission" in lowered or "denied" in lowered or "not authorized" in lowered:
            return 403, detail.encode("utf-8"), {}
        if "401" in detail or "login" in lowered or "auth" in lowered:
            return 401, detail.encode("utf-8"), {}
        return 502, detail.encode("utf-8"), {}
    return 200, output.encode("utf-8"), {"Content-Type": "application/json"}


def decode_json(raw):
    if not raw:
        return None
    try:
        return json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None


def items_of(payload):
    if isinstance(payload, list):
        return payload
    if not isinstance(payload, dict):
        return []
    embedded = payload.get("_embedded") or {}
    if isinstance(embedded.get("items"), list):
        return embedded["items"]
    for key in ("logs", "data", "items"):
        if isinstance(payload.get(key), list):
            return payload[key]
    return []


def paged(path):
    collected = []
    next_path = path
    pages = 0
    while next_path and pages < 8:
        status, raw, _headers = api("GET", next_path)
        if status in (401, 403):
            raise PermissionError("La cuenta no puede consultar esta información.")
        if status >= 400:
            raise RuntimeError("Acquia respondió " + str(status) + " al listar datos.")
        payload = decode_json(raw)
        collected.extend(items_of(payload))
        nxt = ""
        if isinstance(payload, dict):
            nxt = ((payload.get("_links") or {}).get("next") or {}).get("href") or ""
        next_path = nxt
        pages += 1
        if len(collected) > 300:
            break
    return collected


def permission_message(environment_id, status):
    prod = environment_id.endswith(".prod") or environment_id.endswith(":prod")
    if status == 401:
        return "La sesión de Acquia no es válida. Vuelve a conectar la cuenta."
    if status == 403 and prod:
        return "Esta cuenta no tiene permiso para descargar logs de producción. En Acquia hace falta el permiso Descargar logs de ese entorno."
    if status == 403:
        return "Esta cuenta no tiene permiso para descargar logs de este entorno."
    if status == 404:
        return "No se encontró ese entorno, o la cuenta no puede verlo."
    return "Acquia no permitió consultar los logs de este entorno."


def safe_download(url):
    parsed = urlparse(url)
    if parsed.scheme != "https" or not parsed.hostname:
        raise RuntimeError("Acquia devolvió un enlace de descarga que no es seguro.")
    request = Request(url, headers={"Accept": "*/*"})
    with urlopen(request, timeout=120) as response:
        data = response.read(220 * 1024 * 1024 + 1)
    if len(data) > 220 * 1024 * 1024:
        raise RuntimeError("El log supera 220 MB y no se cargó.")
    return data


def download_one(environment_id, log_type, start, end, progress):
    progress("Pidiendo " + LOG_TYPES.get(log_type, log_type) + "…")
    status, raw, _headers = api(
        "POST",
        "/environments/" + quote(environment_id) + "/logs/" + quote(log_type),
        {"from": start, "to": end},
        timeout=60,
    )
    if status in (401, 403, 404):
        raise PermissionError(permission_message(environment_id, status))
    if status not in (200, 201, 202, 409) and status >= 400:
        detail = decode_json(raw)
        message = ""
        if isinstance(detail, dict):
            message = detail.get("message") or detail.get("error") or ""
        raise RuntimeError(message or ("Acquia no pudo preparar " + log_type + "."))

    deadline = time.time() + 150
    last_error = "Acquia todavía no entregó el archivo."
    while time.time() < deadline:
        progress("Esperando " + LOG_TYPES.get(log_type, log_type) + "…")
        status, raw, headers = api(
            "GET",
            "/environments/" + quote(environment_id) + "/logs/" + quote(log_type),
            timeout=60,
        )
        if status in (401, 403):
            raise PermissionError(permission_message(environment_id, status))
        if status == 200:
            content_type = (headers.get("Content-Type") or headers.get("content-type") or "").lower()
            payload = decode_json(raw) if "json" in content_type or (raw[:1] in (b"{", b"[")) else None
            if isinstance(payload, dict) and payload.get("url"):
                progress("Descargando " + LOG_TYPES.get(log_type, log_type) + "…")
                return safe_download(payload["url"])
            if payload is None and raw:
                return raw
            last_error = "Acquia respondió sin el archivo de " + log_type + "."
        elif status not in (404, 409, 425):
            last_error = "Acquia respondió " + str(status) + " al descargar " + log_type + "."
        time.sleep(3)
    raise RuntimeError(last_error)


def run_job(job_id, environment_id, log_types, start, end):
    folder = tempfile.mkdtemp(prefix="lector-acquia-")
    try:
        saved = []
        for log_type in log_types:
            def progress(message, current=log_type):
                with LOCK:
                    if job_id in JOBS:
                        JOBS[job_id]["message"] = message

            blob = download_one(environment_id, log_type, start, end, progress)
            name = log_type + ".tar.gz" if blob[:2] == b"\x1f\x8b" else log_type + ".log"
            path = os.path.join(folder, name)
            with open(path, "wb") as handle:
                handle.write(blob)
            saved.append(path)
        zip_path = os.path.join(folder, "acquia-logs.zip")
        with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
            for path in saved:
                archive.write(path, os.path.basename(path))
        with LOCK:
            JOBS[job_id].update({
                "state": "done",
                "message": "Logs listos.",
                "zip": zip_path,
                "folder": folder,
                "filename": environment_id.replace(":", "-") + "-logs.zip",
            })
    except Exception as err:
        shutil.rmtree(folder, ignore_errors=True)
        with LOCK:
            if job_id in JOBS:
                JOBS[job_id].update({"state": "error", "message": str(err)})


def parse_range(payload):
    start = str(payload.get("from") or "")
    end = str(payload.get("to") or "")
    try:
        start_dt = datetime.fromisoformat(start.replace("Z", "+00:00"))
        end_dt = datetime.fromisoformat(end.replace("Z", "+00:00"))
    except ValueError as err:
        raise ValueError("La fecha u hora no es válida.") from err
    if start_dt.tzinfo is None:
        start_dt = start_dt.replace(tzinfo=timezone.utc)
    if end_dt.tzinfo is None:
        end_dt = end_dt.replace(tzinfo=timezone.utc)
    if end_dt <= start_dt:
        raise ValueError("La hora final tiene que ser posterior a la inicial.")
    if end_dt - start_dt > timedelta(hours=24):
        raise ValueError("Acquia solo entrega hasta 24 horas por descarga.")
    if start_dt < datetime.now(timezone.utc) - timedelta(days=31):
        raise ValueError("Acquia solo guarda logs de los últimos 30 días.")
    return start_dt.isoformat(), end_dt.isoformat()


class Handler(SimpleHTTPRequestHandler):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=ROOT, **kwargs)

    def log_message(self, format, *args):
        message = format % args
        if "client_secret" in message or "Authorization" in message:
            return
        super().log_message(format, *args)

    def local_request(self):
        host = (self.headers.get("Host") or "").split(":")[0]
        return host in ("127.0.0.1", "localhost")

    def send_payload(self, status, body, content_type):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def read_json(self):
        length = int(self.headers.get("Content-Length") or 0)
        if length <= 0 or length > 20000:
            raise ValueError("La petición está vacía o es demasiado grande.")
        return json.loads(self.rfile.read(length).decode("utf-8"))

    def do_GET(self):
        parsed = urlparse(self.path)
        if parsed.path.startswith("/api/"):
            if not self.local_request():
                self.send_payload(*json_bytes({"error": "Solo se aceptan peticiones locales."}, 403))
                return
            self.handle_api_get(parsed)
            return
        super().do_GET()

    def do_POST(self):
        parsed = urlparse(self.path)
        if not parsed.path.startswith("/api/"):
            self.send_payload(*json_bytes({"error": "Ruta no encontrada."}, 404))
            return
        if not self.local_request():
            self.send_payload(*json_bytes({"error": "Solo se aceptan peticiones locales."}, 403))
            return
        self.handle_api_post(parsed)

    def handle_api_get(self, parsed):
        try:
            if parsed.path == "/api/acquia/status":
                self.send_payload(*json_bytes({
                    "ok": True,
                    "acli": bool(acli_path()),
                    "connected": bool(SESSION["mode"]),
                    "account": SESSION["account"],
                    "mode": SESSION["mode"],
                }))
                return
            if parsed.path == "/api/acquia/environments":
                if not SESSION["mode"]:
                    self.send_payload(*json_bytes({"error": "Primero conecta la cuenta de Acquia."}, 401))
                    return
                apps = []
                for app in paged("/applications"):
                    app_id = app.get("uuid") or app.get("id")
                    if not app_id:
                        continue
                    envs = []
                    for env in paged("/applications/" + quote(str(app_id)) + "/environments"):
                        envs.append({
                            "id": env.get("id") or env.get("uuid"),
                            "name": env.get("name") or env.get("label") or "",
                            "label": env.get("label") or env.get("name") or "",
                        })
                    apps.append({"id": app_id, "name": app.get("name") or app_id, "environments": envs})
                self.send_payload(*json_bytes({"applications": apps}))
                return
            if parsed.path == "/api/acquia/check":
                environment_id = (parse_qs(parsed.query).get("environment") or [""])[0]
                if not ENV_RE.match(environment_id):
                    self.send_payload(*json_bytes({"error": "El entorno no es válido."}, 400))
                    return
                status, raw, _headers = api("GET", "/environments/" + quote(environment_id) + "/logs")
                if status in (401, 403, 404):
                    self.send_payload(*json_bytes({
                        "allowed": False,
                        "error": permission_message(environment_id, status),
                    }))
                    return
                if status >= 400:
                    self.send_payload(*json_bytes({"allowed": False, "error": "No se pudo comprobar el permiso."}))
                    return
                available = []
                for item in items_of(decode_json(raw)):
                    name = item.get("type") or item.get("name") or item.get("log_type") or ""
                    name = str(name).replace("_", "-")
                    if name in LOG_TYPES and name not in available:
                        available.append(name)
                self.send_payload(*json_bytes({
                    "allowed": True,
                    "logs": available or list(LOG_TYPES.keys()),
                    "labels": LOG_TYPES,
                }))
                return
            if parsed.path == "/api/acquia/job":
                job_id = (parse_qs(parsed.query).get("id") or [""])[0]
                with LOCK:
                    job = JOBS.get(job_id)
                    payload = None if not job else {"id": job_id, "state": job["state"], "message": job["message"], "filename": job.get("filename")}
                if not payload:
                    self.send_payload(*json_bytes({"error": "Esa descarga ya no está disponible."}, 404))
                    return
                self.send_payload(*json_bytes(payload))
                return
            if parsed.path == "/api/acquia/job-file":
                job_id = (parse_qs(parsed.query).get("id") or [""])[0]
                with LOCK:
                    job = JOBS.get(job_id)
                    zip_path = job.get("zip") if job and job.get("state") == "done" else None
                    filename = job.get("filename") if job else "acquia-logs.zip"
                if not zip_path or not os.path.isfile(zip_path):
                    self.send_payload(*json_bytes({"error": "El archivo todavía no está listo."}, 404))
                    return
                with open(zip_path, "rb") as handle:
                    body = handle.read()
                self.send_response(200)
                self.send_header("Content-Type", "application/zip")
                self.send_header("Content-Disposition", "attachment; filename=\"" + filename + "\"")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            self.send_payload(*json_bytes({"error": "Ruta no encontrada."}, 404))
        except PermissionError as err:
            self.send_payload(*json_bytes({"error": str(err)}, 403))
        except Exception as err:
            self.send_payload(*json_bytes({"error": str(err)}, 502))

    def handle_api_post(self, parsed):
        try:
            if parsed.path == "/api/acquia/logout":
                SESSION.update({"mode": None, "key": "", "secret": "", "token": "", "expires": 0.0, "account": ""})
                self.send_payload(*json_bytes({"ok": True}))
                return
            payload = self.read_json() if parsed.path != "/api/acquia/logout" else {}
            if parsed.path == "/api/acquia/login":
                mode = payload.get("mode") or "api"
                if mode == "acli":
                    if not acli_path():
                        self.send_payload(*json_bytes({"error": "Acquia CLI no está instalado en este equipo."}, 400))
                        return
                    SESSION.update({"mode": "acli", "key": "", "secret": "", "token": "", "expires": 0.0, "account": "Acquia CLI"})
                    status, raw, _headers = api("GET", "/applications")
                    if status >= 400:
                        SESSION["mode"] = None
                        self.send_payload(*json_bytes({"error": "Acquia CLI no tiene una sesión activa. Ejecuta acli auth:login."}, 401))
                        return
                    self.send_payload(*json_bytes({"ok": True, "account": "Acquia CLI"}))
                    return
                key = str(payload.get("key") or "").strip()
                secret = str(payload.get("secret") or "").strip()
                if not key or not secret:
                    self.send_payload(*json_bytes({"error": "Falta la clave o el secreto de la API."}, 400))
                    return
                SESSION.update({"mode": "api", "key": key, "secret": secret, "token": "", "expires": 0.0, "account": "Cuenta de Acquia"})
                try:
                    token()
                    status, _raw, _headers = api("GET", "/applications")
                except Exception as err:
                    SESSION.update({"mode": None, "key": "", "secret": "", "token": "", "expires": 0.0})
                    self.send_payload(*json_bytes({"error": str(err)}, 401))
                    return
                if status >= 400:
                    SESSION.update({"mode": None, "key": "", "secret": "", "token": ""})
                    self.send_payload(*json_bytes({"error": "La cuenta entró, pero no pudo listar aplicaciones."}, 403))
                    return
                self.send_payload(*json_bytes({"ok": True, "account": "Cuenta de Acquia"}))
                return
            if parsed.path == "/api/acquia/fetch":
                if not SESSION["mode"]:
                    self.send_payload(*json_bytes({"error": "Primero conecta la cuenta de Acquia."}, 401))
                    return
                environment_id = str(payload.get("environment") or "")
                if not ENV_RE.match(environment_id):
                    self.send_payload(*json_bytes({"error": "El entorno no es válido."}, 400))
                    return
                log_types = [item for item in payload.get("logs") or [] if item in LOG_TYPES]
                if not log_types:
                    self.send_payload(*json_bytes({"error": "Elige al menos un log."}, 400))
                    return
                start, end = parse_range(payload)
                status, _raw, _headers = api("GET", "/environments/" + quote(environment_id) + "/logs")
                if status in (401, 403, 404):
                    self.send_payload(*json_bytes({"error": permission_message(environment_id, status)}, 403))
                    return
                job_id = uuid.uuid4().hex
                with LOCK:
                    JOBS[job_id] = {"state": "running", "message": "Comprobando permiso y preparando la descarga…"}
                thread = threading.Thread(target=run_job, args=(job_id, environment_id, log_types, start, end), daemon=True)
                thread.start()
                self.send_payload(*json_bytes({"id": job_id, "state": "running", "message": JOBS[job_id]["message"]}))
                return
            self.send_payload(*json_bytes({"error": "Ruta no encontrada."}, 404))
        except ValueError as err:
            self.send_payload(*json_bytes({"error": str(err)}, 400))
        except Exception as err:
            self.send_payload(*json_bytes({"error": str(err)}, 502))


def main():
    server = ThreadingHTTPServer((HOST, PORT), Handler)
    print("Lector de logs en http://127.0.0.1:%s" % PORT, flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
