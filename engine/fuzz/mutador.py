"""Fuzzing por mutación: semillas válidas y variantes generadas sin azar.

Determinista a propósito: la misma semilla y el mismo índice dan siempre el mismo mutante,
así un hallazgo se reproduce con un número. Cada semilla corre en un solo subproceso que
prueba todas sus variantes e imprime el índice en stderr: si el intérprete muere, ese
número es el culpable.
"""
import plistlib
import zipfile

SEMILLAS = [
    ("json", "json", b'{"a":[1,2,{"b":null}],"c":"d\\u00e9","e":-1.5e10}',
     'import json\n    json.loads(m)'),
    ("plistlib", "plistlib", plistlib.dumps({"a": [1, 2, {"b": "c"}], "d": 3.5}, fmt=plistlib.FMT_BINARY),
     'import plistlib\n    plistlib.loads(m)'),
    ("csv", "csv", b'a,b,c\n1,"dos",3\n"x""y",z,\n',
     'import csv, io\n    list(csv.reader(io.StringIO(m.decode("utf-8", "replace"))))'),
    ("xml", "xml.etree.ElementTree", b'<?xml version="1.0"?><raiz a="1"><hijo>t</hijo></raiz>',
     'import xml.etree.ElementTree as ET\n    ET.fromstring(m)'),
    ("email", "email", b'Subject: hola\r\nFrom: a@b.c\r\nContent-Type: text/plain\r\n\r\ncuerpo',
     'import email\n    email.message_from_bytes(m).get_payload()'),
    ("url", "urllib.parse", b'http://usuario:clave@ejemplo.com:8080/a/b?c=d%20e#f',
     'import urllib.parse\n    urllib.parse.urlsplit(m.decode("utf-8", "replace"))'),
    ("config", "configparser", b'[sec]\nclave = valor\notra: 2\n',
     'import configparser\n    c = configparser.ConfigParser()\n    c.read_string(m.decode("utf-8", "replace"))'),
    ("html", "html", b'<html><body><p class="x">t</p></body></html>',
     'from html.parser import HTMLParser\n    HTMLParser().feed(m.decode("utf-8", "replace"))'),
    ("zip", "zipfile", None, 'import io, zipfile\n    zipfile.ZipFile(io.BytesIO(m)).namelist()'),
    ("tar", "tarfile", None, 'import io, tarfile\n    tarfile.open(fileobj=io.BytesIO(m)).getmembers()'),
]

ESPECIALES = [b"\x00", b"\xff", b"\r\n", b'"', b"'", b"[", b"]", b"{", b"}",
              b"\\", b"%", b"<", b">", b"\x7f", b"\xc3", b"\n\n", b"0" * 32]


def _semilla_zip():
    buf = __import__("io").BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("a.txt", b"contenido")
    return buf.getvalue()


def _semilla_tar():
    import io
    import tarfile
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as t:
        info = tarfile.TarInfo("a.txt")
        info.size = 5
        t.addfile(info, io.BytesIO(b"datos"))
    return buf.getvalue()


def codigo(nombre, cuerpo, semilla, n, timeout=3):
    """Código de un subproceso que prueba n mutantes de la semilla."""
    # cada línea entra dentro del try: se suma sangría a todas, no solo a la primera
    cuerpo = chr(10).join("        " + l.strip() for l in cuerpo.splitlines() if l.strip())   # cada linea dentro del try
    return f'''
import sys
DATA = {semilla!r}
ESP = {ESPECIALES!r}
def mutar(d, i):
    b = bytearray(d)
    if not b:
        return bytes(d)
    clase, pos = i % 6, (i * 2654435761) % max(1, len(b))
    if clase == 0:
        b[pos] = (b[pos] + 1 + i % 251) % 256
    elif clase == 1:
        del b[pos:pos + 1 + i % 8]
    elif clase == 2:
        b[pos:pos] = ESP[i % len(ESP)]
    elif clase == 3:
        b = b[:pos]
    elif clase == 4:
        b[pos:pos] = b[pos:pos + 1 + i % 16] * 2
    else:
        b = b[:pos] + b[pos + 1 + i % 4:]
    return bytes(b)
for i in range({n}):
    m = mutar(DATA, i)
    print(i, file=sys.stderr, flush=True)
    try:
{cuerpo}
    except Exception:
        pass
'''


def casos(n=300):
    """Lista de (id, target, pregunta, código) lista para correr."""
    from engine.fuzz.casos import Caso
    salida = []
    for nombre, target, semilla, cuerpo in SEMILLAS:
        if semilla is None:
            semilla = _semilla_zip() if nombre == "zip" else _semilla_tar()
        salida.append(Caso(f"mutar-{nombre}", target, "mutacion",
                           f"¿{n} mutantes de un {nombre} válido hacen fallar al parser?",
                           codigo(nombre, cuerpo, semilla, n)))
    return salida
