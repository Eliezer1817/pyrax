"""Comprueba si una petición HTTP llega a ejecutar un archivo (http.server + CGI).

Levanta un CGIHTTPRequestHandler en 127.0.0.1 con un puerto libre y pide el script.
No sale de la máquina: sirve para confirmar el mecanismo, no para atacar nada.
"""
import functools
import http.server
import socketserver
import tempfile
import threading
import urllib.request
from pathlib import Path

MARCADOR = "EJECUTADO_POR_LA_PETICION"


class Server(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def main():
    with tempfile.TemporaryDirectory() as tmp:
        # run_cgi baja privilegios a `nobody` antes de ejecutar: el directorio tiene que
        # ser atravesable por ese usuario, si no execve falla con EACCES.
        Path(tmp).chmod(0o755)
        script = Path(tmp) / "cgi-bin" / "echo.py"
        script.parent.mkdir(parents=True)
        script.parent.chmod(0o755)
        script.write_text(
            "#!/usr/bin/env python3\n"
            'print("Content-Type: text/plain")\n'
            "print()\n"
            f'print("{MARCADOR}")\n',
            encoding="utf-8",
        )
        script.chmod(0o755)

        handler = functools.partial(http.server.CGIHTTPRequestHandler, directory=tmp)
        srv = Server(("127.0.0.1", 0), handler)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        url = f"http://127.0.0.1:{srv.server_port}/cgi-bin/echo.py"
        try:
            with urllib.request.urlopen(url, timeout=10) as resp:
                cuerpo = resp.read().decode()
        finally:
            srv.shutdown()

        print(f"GET {url}")
        print(f"respuesta: {cuerpo.strip()}")
        print(f"la petición ejecutó el archivo: {MARCADOR in cuerpo}")
        return 0 if MARCADOR in cuerpo else 1


if __name__ == "__main__":
    raise SystemExit(main())
