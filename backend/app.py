"""API local de PYRAX (solo biblioteca estándar). Sirve datos reales del motor y la interfaz web.

El explorador estático nunca importa el objetivo; la ejecución (hito 0.3) corre en un
subproceso aparte con límites, nunca dentro de este proceso.
"""
import json
import mimetypes
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from engine.discovery.explorer import PYRAX_VERSION, TargetError, explore_stdlib, read_source
from engine.dynamic.runner import RunError, run_code
from engine.static.analyzer import analyze, overview
from targets.stdlib.samples import samples_for
from targets.stdlib.profiles import PROFILES, list_profiles

FRONTEND = Path(__file__).resolve().parent.parent / "frontend"
_cache = {}
_analysis = {}
_overview = {}
_verify = {}
_oraculos = {}


def _origin_allowed(headers):
    """True si la petición viene de la propia interfaz (o de un cliente sin Origin).

    Un navegador siempre envía `Origin` en peticiones cruzadas; cualquier web abierta
    mientras PYRAX corre podría, sin esto, lanzar código vía POST a 127.0.0.1.
    """
    origin = headers.get("Origin")
    if not origin:
        return True  # curl, tests, scripts locales
    o = urlparse(origin)
    if o.scheme not in ("http", "https"):
        return False
    return (o.netloc or "").lower() == (headers.get("Host") or "").strip().lower()


def get_result(target):
    if target not in PROFILES:
        raise TargetError(f"Objetivo no permitido: {target!r}")
    if target not in _cache:
        _cache[target] = explore_stdlib(target)
    return _cache[target]


def route_api(path, query):
    if path == "/api/health":
        import platform
        return {"status": "ok", "pyrax_version": PYRAX_VERSION, "python": platform.python_version()}
    if path == "/api/targets":
        return {"targets": list_profiles()}
    if path == "/api/explore":
        return get_result(query.get("target", [""])[0])
    if path == "/api/analyze":
        target = query.get("target", [""])[0]
        if target not in PROFILES:
            raise TargetError(f"Objetivo no permitido: {target!r}")
        if target not in _analysis:
            _analysis[target] = analyze(target)
        return _analysis[target]
    if path == "/api/overview":
        if "data" not in _overview:
            _overview["data"] = overview()
        return _overview["data"]
    if path == "/api/oracles":
        from engine.oracles.banco import run as run_oraculos
        solo = query.get("solo", [""])[0]
        clave = solo or "todos"
        if clave not in _oraculos:
            _oraculos[clave] = run_oraculos(solo=[solo] if solo else None)
        return _oraculos[clave]
    if path == "/api/verify":
        from engine.dynamic.probes import verify
        target = query.get("target", [""])[0]
        if target and target not in PROFILES:
            raise TargetError(f"Objetivo no permitido: {target!r}")
        clave = target or "todos"
        if clave not in _verify:
            _verify[clave] = verify([target] if target else None)
        return _verify[clave]
    if path == "/api/samples":
        target = query.get("target", [""])[0]
        if target not in PROFILES:
            raise TargetError(f"Objetivo no permitido: {target!r}")
        return {"target": target, "samples": samples_for(target)}
    if path == "/api/source":
        res = get_result(query.get("target", [""])[0])
        return read_source(res, query.get("symbol_id", [""])[0])
    return None


class Handler(BaseHTTPRequestHandler):
    server_version = "PYRAX"

    def _json(self, code, obj):
        body = json.dumps(obj, ensure_ascii=False).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _drain(self):
        """Descarta el cuerpo pendiente antes de responder: si no, el cliente recibe RST."""
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = 0
        if 0 < length <= 64 * 1024:
            try:
                self.rfile.read(length)
            except OSError:
                pass
        self.close_connection = True

    def _reject(self, code, msg):
        self._drain()
        return self._json(code, {"error": msg})

    def do_GET(self):
        u = urlparse(self.path)
        if u.path.startswith("/api/"):
            try:
                out = route_api(u.path, parse_qs(u.query))
            except TargetError as e:
                return self._json(400, {"error": str(e)})
            except Exception as e:  # noqa: BLE001
                return self._json(500, {"error": f"{type(e).__name__}: {e}"})
            return self._json(404, {"error": "No encontrado"}) if out is None else self._json(200, out)
        rel = "index.html" if u.path in ("", "/") else u.path.lstrip("/")
        f = (FRONTEND / rel).resolve()
        if FRONTEND.resolve() not in f.parents or not f.is_file():
            self.send_error(404)
            return
        body = f.read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", mimetypes.guess_type(f.name)[0] or "application/octet-stream")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        if not _origin_allowed(self.headers):
            return self._reject(403, "Origen no permitido")
        ctype = (self.headers.get("Content-Type") or "").split(";")[0].strip().lower()
        if ctype != "application/json":
            return self._reject(415, "Content-Type debe ser application/json")
        if urlparse(self.path).path != "/api/run":
            return self._reject(404, "No encontrado")
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = 0
        if length <= 0 or length > 64 * 1024:
            return self._reject(400, "Cuerpo inválido")
        try:
            body = json.loads(self.rfile.read(length))
            out = run_code(body.get("target", ""), body.get("code", ""), body.get("timeout", 5))
        except (json.JSONDecodeError, RunError, AttributeError, TypeError) as e:
            return self._json(400, {"error": str(e)})
        except Exception as e:  # noqa: BLE001
            return self._json(500, {"error": f"{type(e).__name__}: {e}"})
        return self._json(200, out)

    def log_message(self, fmt, *args):
        pass


def serve(host=None, port=None):
    host = host or os.environ.get("PYRAX_HOST", "127.0.0.1")
    port = port or int(os.environ.get("PYRAX_PORT", "8000"))
    srv = ThreadingHTTPServer((host, port), Handler)
    print(f"PYRAX v{PYRAX_VERSION} en http://{host}:{port}", flush=True)
    srv.serve_forever()
