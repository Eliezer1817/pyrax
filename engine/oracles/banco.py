"""Banco de oráculos (hito 0.5).

Un oráculo no busca sinks: compara el comportamiento del intérprete contra lo que exige la
especificación. Sirve para lo que el análisis estático no puede ver, que es el parseo
equivocado. Tres familias:

- especificación: un caso con resultado esperado y conocido.
- propiedad: una invariante que debe valer para toda entrada (ida y vuelta).
- versión: comportamiento que cambió entre versiones y hay que declarar.
"""
import base64
import csv
import http.client
import tempfile
import email.utils
import html
import io
import ipaddress
import json
import plistlib
import random
import shlex
import tarfile
from dataclasses import asdict, dataclass
from urllib.parse import parse_qsl, urljoin, urlparse, urlsplit, urlunsplit

from engine.static.analyzer import PYRAX_VERSION

VEREDICTOS = ("cumple", "falla", "no aplica")


@dataclass
class Oraculo:
    id: str
    modulo: str
    familia: str        # especificacion | propiedad | version
    requisito: str
    severidad: str
    referencia: str
    run: object


def _resultado(veredicto, observado, esperado=""):
    return {"veredicto": veredicto, "observado": str(observado)[:300], "esperado": str(esperado)[:300]}


# ---------------------------------------------------------------- especificación
def _url_control_chars():
    """Los caracteres de control iniciales no deben ocultar el esquema (CVE-2023-24329)."""
    observado = urlparse("\nhttps://example.com").scheme
    if observado == "https":
        return _resultado("cumple", f"scheme={observado!r}", "'https'")
    return _resultado("falla", f"scheme={observado!r}: el esquema queda oculto", "'https'")


def _url_punto_y_coma():
    """El ';' ya no separa parámetros de consulta (CVE-2021-23336)."""
    pares = parse_qsl("a=1;b=2")
    if len(pares) == 1:
        return _resultado("cumple", pares, "1 par")
    return _resultado("falla", f"{len(pares)} pares: el ';' sigue separando", "1 par")


def _url_join_protocolo_relativo():
    """Una URL con // cambia de host aunque el esquema venga del base."""
    observado = urljoin("https://a.example/b", "//evil.example/x")
    if observado == "https://evil.example/x":
        return _resultado("cumple", observado, "https://evil.example/x")
    return _resultado("falla", observado, "https://evil.example/x")


def _http_crlf_en_host():
    """Un host o una ruta con CRLF no pueden inyectar cabeceras.

    urlsplit no valida el host a propósito (es permisivo por diseño), así que el requisito
    se mide donde importa: en la capa que arma la petición.
    """
    casos = [("a\r\nX: y", "/"), ("h.example", "/a\r\nX: y"), ("h.example", "/a b")]
    aceptados = []
    for host, ruta in casos:
        try:
            http.client.HTTPConnection(host, timeout=1).putrequest("GET", ruta)
            aceptados.append((host, ruta))
        except Exception:
            pass
    if not aceptados:
        return _resultado("cumple", f"{len(casos)} casos rechazados", "todos rechazados")
    return _resultado("falla", f"aceptó: {aceptados[:2]}", "todos rechazados")


def _html_escape_comillas():
    """html.escape escapa las dos comillas cuando quote=True."""
    observado = html.escape("\"'")
    esperado = "&quot;&#x27;"
    if observado == esperado:
        return _resultado("cumple", observado, esperado)
    return _resultado("falla", observado, esperado)


def _email_parseaddr_un_solo_arroba():
    """Una dirección con dos '@' no debe resolverse al último."""
    nombre, direccion = email.utils.parseaddr("a@b.example@c.example")
    if direccion.count("@") <= 1:
        return _resultado("cumple", (nombre, direccion), "una sola @")
    return _resultado("falla", (nombre, direccion), "una sola @")


def _ipaddress_ceros_iniciales():
    """'010.1.1.1' no es una IPv4 válida: la ambigüedad octal se rechaza."""
    try:
        ipaddress.ip_address("010.1.1.1")
    except ValueError:
        return _resultado("cumple", "ValueError", "ValueError")
    return _resultado("falla", "aceptada como válida", "ValueError")


def _base64_estricto():
    """validate=True rechaza caracteres fuera del alfabeto."""
    try:
        base64.b64decode("ab$c", validate=True)
    except Exception as exc:
        return _resultado("cumple", type(exc).__name__, "error")
    return _resultado("falla", "decodificó sin quejarse", "error")


# ---------------------------------------------------------------- propiedades
def _prop_url_ida_y_vuelta():
    """urlunsplit(urlsplit(u)) debe devolver la misma URL."""
    corpus = ["https://a.example/x?y=1#z", "//h/p", "file:///tmp/a b", "http://u:p@h:81/p?q#f",
              "mailto:a@b.example", "https://a.example/p%20q?x=%26", "http://[::1]:80/"]
    fallos = [u for u in corpus if urlunsplit(urlsplit(u)) != u]
    if not fallos:
        return _resultado("cumple", f"{len(corpus)} URLs", "0 fallos")
    return _resultado("falla", f"no vuelven igual: {fallos[:3]}", "0 fallos")


def _prop_html_ida_y_vuelta():
    """html.unescape(html.escape(s)) debe devolver s."""
    rnd = random.Random(7)
    alfabeto = "abc<>&\"'ñ \n\t0123"
    corpus = ["".join(rnd.choice(alfabeto) for _ in range(rnd.randint(0, 20))) for _ in range(300)]
    corpus += ["<script>", "a&b", "&amp;", "&#x27;", ""]
    fallos = [s for s in corpus if html.unescape(html.escape(s)) != s]
    if not fallos:
        return _resultado("cumple", f"{len(corpus)} cadenas", "0 fallos")
    return _resultado("falla", f"no vuelven igual: {[f[:20] for f in fallos[:3]]}", "0 fallos")


def _prop_csv_ida_y_vuelta():
    """csv writer y reader deben conservar los campos, comas y saltos incluidos."""
    corpus = [["a", "b,c", 'd"e', "f\ng", ""], ["ñ", " ", "\t"], ["1"]]
    fallos = []
    for fila in corpus:
        buf = io.StringIO()
        csv.writer(buf).writerow(fila)
        buf.seek(0)
        if next(csv.reader(buf)) != fila:
            fallos.append(fila)
    if not fallos:
        return _resultado("cumple", f"{len(corpus)} filas", "0 fallos")
    return _resultado("falla", f"no vuelven igual: {fallos[:2]}", "0 fallos")


def _prop_shlex_ida_y_vuelta():
    """shlex.split(shlex.join(x)) debe devolver x."""
    corpus = [["a", "b c"], ['d"e'], ["f'g"], ["h\ti"], ["ñ", ""], []]
    fallos = [x for x in corpus if shlex.split(shlex.join(x)) != x]
    if not fallos:
        return _resultado("cumple", f"{len(corpus)} listas", "0 fallos")
    return _resultado("falla", f"no vuelven igual: {fallos[:2]}", "0 fallos")


def _prop_plist_ida_y_vuelta():
    """plistlib debe conservar tipos y valores."""
    datos = {"s": "ñ\"<>&", "i": 42, "f": 1.5, "b": True, "l": [1, "a"], "d": {"k": b"bytes"}}
    vuelta = plistlib.loads(plistlib.dumps(datos))
    if vuelta == datos:
        return _resultado("cumple", "dict de 6 claves", "igual")
    return _resultado("falla", f"cambia: {vuelta}", "igual")


def _prop_json_ida_y_vuelta():
    """json debe conservar claves y tipos simples."""
    datos = {"s": "ñ<>&", "i": -3, "f": 1.25, "b": False, "l": [1, "a", None], "n": {}}
    if json.loads(json.dumps(datos, ensure_ascii=False)) == datos:
        return _resultado("cumple", "dict de 6 claves", "igual")
    return _resultado("falla", "cambia al volver", "igual")


# ---------------------------------------------------------------- versión
def _ver_tar_filter():
    """Desde 3.12 tarfile trae data_filter y extractall lo aplica por defecto desde 3.14."""
    if not hasattr(tarfile, "data_filter"):
        return _resultado("no aplica", "sin tarfile.data_filter", "existe")
    import io as _io
    buf = _io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        datos = b"x"
        info = tarfile.TarInfo("../fuera.txt")
        info.size = len(datos)
        tf.addfile(info, _io.BytesIO(datos))
    buf.seek(0)
    with tempfile.TemporaryDirectory() as destino:
        try:
            with tarfile.open(fileobj=buf) as tf:
                tf.extractall(destino, filter="data")
        except Exception as exc:
            return _resultado("cumple", f"data_filter rechazó: {type(exc).__name__}", "rechazo")
        return _resultado("falla", "data_filter aceptó '../fuera.txt'", "rechazo")


ORACULOS = [
    Oraculo("url-control-chars", "urllib.parse", "especificacion",
            "los caracteres de control iniciales no ocultan el esquema", "alto",
            "CVE-2023-24329", _url_control_chars),
    Oraculo("url-punto-y-coma", "urllib.parse", "especificacion",
            "el ';' no separa parámetros de consulta", "medio",
            "CVE-2021-23336", _url_punto_y_coma),
    Oraculo("url-join-host", "urllib.parse", "especificacion",
            "una URL con // cambia de host", "alto", "RFC 3986", _url_join_protocolo_relativo),
    Oraculo("http-crlf-cabeceras", "http.client", "especificacion",
            "un host o una ruta con CRLF no pueden inyectar cabeceras", "critico",
            "inyección de cabeceras", _http_crlf_en_host),
    Oraculo("html-comillas", "html", "especificacion",
            "html.escape escapa las dos comillas", "alto", "documentación", _html_escape_comillas),
    Oraculo("email-una-arroba", "email", "especificacion",
            "una dirección con dos '@' no se resuelve al último", "medio",
            "CVE-2019-16056", _email_parseaddr_un_solo_arroba),
    Oraculo("ip-ceros", "ipaddress", "especificacion",
            "'010.1.1.1' se rechaza", "medio", "ambigüedad octal", _ipaddress_ceros_iniciales),
    Oraculo("base64-estricto", "base64", "especificacion",
            "validate=True rechaza caracteres fuera del alfabeto", "bajo",
            "documentación", _base64_estricto),
    Oraculo("prop-url", "urllib.parse", "propiedad",
            "urlunsplit(urlsplit(u)) == u", "alto", "ida y vuelta", _prop_url_ida_y_vuelta),
    Oraculo("prop-html", "html", "propiedad",
            "unescape(escape(s)) == s", "medio", "ida y vuelta", _prop_html_ida_y_vuelta),
    Oraculo("prop-csv", "csv", "propiedad",
            "writer y reader conservan los campos", "medio", "ida y vuelta", _prop_csv_ida_y_vuelta),
    Oraculo("prop-shlex", "shlex", "propiedad",
            "split(join(x)) == x", "bajo", "ida y vuelta", _prop_shlex_ida_y_vuelta),
    Oraculo("prop-plist", "plistlib", "propiedad",
            "dumps y loads conservan tipos", "medio", "ida y vuelta", _prop_plist_ida_y_vuelta),
    Oraculo("prop-json", "json", "propiedad",
            "dumps y loads conservan tipos", "bajo", "ida y vuelta", _prop_json_ida_y_vuelta),
    Oraculo("ver-tar-filter", "tarfile", "version",
            "data_filter rechaza un '../'", "alto", "3.12+", _ver_tar_filter),
]


def run(oraculos=None, solo=None):
    """Ejecuta los oráculos y devuelve veredictos con lo observado y lo esperado."""
    import platform

    elegidos = [o for o in (oraculos or ORACULOS) if not solo or o.id in solo or o.modulo in solo]
    resultados = []
    for o in elegidos:
        try:
            r = o.run()
        except Exception as exc:  # un oráculo roto no puede pasar por 'cumple'
            r = _resultado("no aplica", f"el oráculo no pudo correr: {type(exc).__name__}: {exc}")
        resultados.append({
            "id": o.id, "modulo": o.modulo, "familia": o.familia, "requisito": o.requisito,
            "severidad": o.severidad, "referencia": o.referencia,
            "veredicto": r["veredicto"], "observado": r["observado"], "esperado": r["esperado"],
        })
    resumen = {v: sum(1 for x in resultados if x["veredicto"] == v) for v in VEREDICTOS}
    return {
        "schema_version": "0.5", "pyrax_version": PYRAX_VERSION,
        "python": platform.python_version(),
        "resumen": resumen, "resultados": resultados,
        "limitations": [
            "Un oráculo mide el comportamiento del intérprete que lo ejecuta: el veredicto "
            "cambia con la versión y con los parches del sistema.",
            "Un 'falla' es una discrepancia con la especificación, no todavía una vulnerabilidad: "
            "hay que leer el caso y confirmar el impacto.",
            "Los oráculos cubren lo que está escrito en la especificación; lo que nadie documentó "
            "queda fuera.",
        ],
    }


def render(result):
    """Informe Markdown del banco de oráculos."""
    out = ["# PYRAX · banco de oráculos (hito 0.5)", "",
           f"Python {result['python']} · {len(result['resultados'])} oráculos · "
           f"cumplen {result['resumen']['cumple']} · fallan {result['resumen']['falla']} · "
           f"no aplican {result['resumen']['no aplica']}", "",
           "Un oráculo compara el intérprete contra la especificación, no busca sinks: es lo que "
           "permite ver un parseo equivocado, que es donde viven los fallos de la capa Python.", "",
           "| oráculo | módulo | familia | requisito | severidad | veredicto | observado |",
           "|---|---|---|---|---|---|---|"]
    for r in result["resultados"]:
        out.append(f"| `{r['id']}` | `{r['modulo']}` | {r['familia']} | {r['requisito']} | "
                   f"{r['severidad']} | **{r['veredicto']}** | {r['observado'][:80]} |")
    fallas = [r for r in result["resultados"] if r["veredicto"] == "falla"]
    out += ["", "## Discrepancias con la especificación", ""]
    if fallas:
        for r in fallas:
            out.append(f"### {r['id']} ({r['modulo']}, {r['severidad']})")
            out.append("")
            out.append(f"- requisito: {r['requisito']}")
            out.append(f"- observado: {r['observado']}")
            out.append(f"- esperado: {r['esperado']}")
            out.append(f"- referencia: {r['referencia']}")
            out.append("")
    else:
        out.append("Ninguna: todos los oráculos coinciden con lo esperado en este intérprete.")
        out.append("")
    return "\n".join(out)
