"""API local de PYRAX (solo biblioteca estándar). Sirve datos reales del motor y la interfaz web.

No ejecuta ni importa código objetivo: solo llama al explorador estático.
"""
import json
import mimetypes
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from engine.discovery.explorer import PYRAX_VERSION, TargetError, explore_stdlib, read_source
from targets.stdlib.profiles import PROFILES, list_profiles

FRONTEND = Path(__file__).resolve().parent.parent / "frontend"
_cache = {}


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

    def log_message(self, fmt, *args):
        pass


def serve(host=None, port=None):
    host = host or os.environ.get("PYRAX_HOST", "127.0.0.1")
    port = port or int(os.environ.get("PYRAX_PORT", "8000"))
    srv = ThreadingHTTPServer((host, port), Handler)
    print(f"PYRAX v{PYRAX_VERSION} en http://{host}:{port}", flush=True)
    srv.serve_forever()
