"""Casos hostiles, escritos a mano contra las clases de fallo conocidas.

Cada caso arma su propia entrada dentro del subproceso, así no choca con el límite de
4000 caracteres del runner y puede generar megabytes si hace falta. Los que prueban
muchas variantes imprimen el índice en stderr: si el intérprete muere, ese número dice
cuál fue.
"""
from collections import namedtuple

Caso = namedtuple("Caso", "id target categoria pregunta codigo")

CASOS = [
    # --- json: el escáner en C es donde más muertes hubo ---
    Caso("json-anidado", "json", "profundidad",
         "¿un JSON con 200.000 corchetes agota la pila del escáner?",
         'import json\nd = b"[" * 200000 + b"]" * 200000\njson.loads(d)'),
    Caso("json-entero", "json", "recursos",
         "¿un entero de 200.000 dígitos se convierte sin límite?",
         'import json\njson.loads("1" * 200000)'),
    Caso("json-surrogates", "json", "codificacion",
         "¿un par de surrogates suelto rompe la decodificación?",
         'import json\nfor s in ("\\\\ud800", "\\\\udfff\\\\ud800", "a\\\\ud800b"):\n'
         '    json.loads(\'"\' + s + \'"\')'),
    Caso("json-bytes-invalidos", "json", "codificacion",
         "¿bytes UTF-8 inválidos en 300 variantes rompen el escáner?",
         'import json, sys\nbase = b"{\\"k\\": \\"v\\"}"\n'
         'for i in range(300):\n'
         '    b = bytearray(base)\n'
         '    b[i % len(b)] = (i * 37) % 256\n'
         '    print(i, file=sys.stderr, flush=True)\n'
         '    try:\n        json.loads(bytes(b))\n    except Exception:\n        pass'),
    Caso("json-profundo-mixto", "json", "profundidad",
         "¿objetos y listas anidados 100.000 veces desbordan?",
         'import json\nd = b\'{"a":[\' * 100000 + b"1" + b"]}" * 100000\njson.loads(d)'),

    # --- plistlib: el lector binario lee offsets del archivo ---
    Caso("plist-binario-mutado", "plistlib", "mutacion",
         "¿corromper los offsets de un plist binario cuelga o mata al lector?",
         'import plistlib, sys\n'
         'base = plistlib.dumps({"a": [1, 2, {"b": "c"}], "d": 3.5}, fmt=plistlib.FMT_BINARY)\n'
         'for i in range(400):\n'
         '    b = bytearray(base)\n'
         '    pos = len(b) - 1 - (i % 24)\n'
         '    b[pos] = (i * 31) % 256\n'
         '    print(i, file=sys.stderr, flush=True)\n'
         '    try:\n        plistlib.loads(bytes(b))\n    except Exception:\n        pass'),
    Caso("plist-xml-anidado", "plistlib", "profundidad",
         "¿un plist XML anidado 50.000 veces desborda la pila?",
         'import plistlib\n'
         'x = (b"<?xml version=\\"1.0\\"?><plist><array>" + b"<array>" * 50000\n'
         '     + b"</array>" * 50000 + b"</array></plist>")\n'
         'plistlib.loads(x)'),

    # --- email: cabeceras de entrada externa ---
    Caso("email-crlf", "email", "inyeccion",
         "¿un asunto con CRLF inyecta cabeceras al parsear?",
         'import email\n'
         'raw = b"Subject: hola\\r\\nBcc: victima@example.com\\r\\n\\r\\ncuerpo"\n'
         'm = email.message_from_bytes(raw)\n'
         'assert "victima@example.com" not in str(m["Subject"])'),
    Caso("email-anidado", "email", "profundidad",
         "¿un multipart anidado 2.000 veces agota la recursión?",
         'import email\n'
         'raw = b"MIME-Version: 1.0\\r\\nContent-Type: multipart/mixed; boundary=b\\r\\n\\r\\n"\n'
         'cuerpo = b""\n'
         'for _ in range(2000):\n'
         '    cuerpo = (b"--b\\r\\nContent-Type: multipart/mixed; boundary=b\\r\\n\\r\\n"\n'
         '              + cuerpo + b"\\r\\n--b--\\r\\n")\n'
         'email.message_from_bytes(raw + cuerpo).get_payload()'),
    Caso("email-cabecera-larga", "email", "recursos",
         "¿una cabecera de 4 MB con 100.000 comas dispara el tiempo de parseo?",
         'import email\n'
         'raw = b"To: " + b",".join([b"a@b.c"] * 100000) + b"\\r\\n\\r\\n"\n'
         'email.message_from_bytes(raw)["To"]'),

    # --- tarfile / zipfile: los tamaños vienen del archivo ---
    Caso("tar-tamano-falso", "tarfile", "desborde",
         "¿un tar que declara 8 EB de contenido se lee sin validar?",
         'import io, tarfile\n'
         'buf = bytearray(1024)\n'
         'buf[0:100] = b"x.txt" + b"\\0" * 95\n'
         'buf[100:108] = b"0000644\\0"\n'
         'buf[108:116] = b"0000000\\0"\n'
         'buf[116:124] = b"0000000\\0"\n'
         'buf[124:136] = b"77777777777\\0"\n'
         'buf[136:148] = b"00000000000\\0"\n'
         'buf[148:156] = b"        "\n'
         'buf[156:157] = b"0"\n'
         'buf[257:263] = b"ustar\\0"\n'
         'buf[263:265] = b"00"\n'
         'buf[148:156] = b"        "\n'
         'buf[148:156] = ("%07o" % sum(buf[:512])).encode().rjust(7, b"0") + b"\\0"\n'
         't = tarfile.open(fileobj=io.BytesIO(bytes(buf) + bytes(1024)))\n'
         'm = t.getmembers()[0]\n'
         'assert m.size > 10**9, m.size\n'
         't.extractfile(m).read(1024)'),
    Caso("zip-tamano-falso", "zipfile", "desborde",
         "¿un zip con tamaño descomprimido absurdo intenta reservar todo?",
         'import io, zipfile, struct\n'
         'buf = io.BytesIO()\n'
         'with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:\n'
         '    z.writestr("a.txt", b"x" * 100)\n'
         'raw = bytearray(buf.getvalue())\n'
         'raw[22:26] = struct.pack("<I", 0xFFFFFFF0)\n'
         'try:\n    zipfile.ZipFile(io.BytesIO(bytes(raw))).read("a.txt")\nexcept Exception:\n    pass'),

    # --- urllib.parse: la entrada de todo framework web ---
    Caso("url-percent-anidado", "urllib.parse", "recursos",
         "¿un %2525... anidado 20.000 veces hace trabajo cuadrático?",
         'import urllib.parse\ns = "%25" * 20000\n'
         'for _ in range(3):\n    s = urllib.parse.unquote(s)'),
    Caso("url-idna", "urllib.parse", "codificacion",
         "¿un host con 5.000 puntos y surrogates rompe la normalización?",
         'import urllib.parse\n'
         'for host in ("a." * 5000, "\\ud800" * 10, "xn--" * 1000 + ".com"):\n'
         '    try:\n        urllib.parse.urlparse("http://" + host + "/").hostname\n'
         '    except Exception:\n        pass'),

    # --- xml: superficie clásica ---
    Caso("xml-anidado", "xml.etree.ElementTree", "profundidad",
         "¿un XML anidado 100.000 veces desborda la pila del parser?",
         'import xml.etree.ElementTree as ET\n'
         'ET.fromstring("<a>" * 100000 + "</a>" * 100000)'),
    Caso("xml-atributos", "xml.etree.ElementTree", "recursos",
         "¿50.000 atributos en una etiqueta consumen tiempo desmedido?",
         'import xml.etree.ElementTree as ET\n'
         'ET.fromstring("<a " + " ".join("k%d=\\"v\\"" % i for i in range(50000)) + "/>")'),

    # --- csv / configparser / html ---
    Caso("csv-comillas", "csv", "recursos",
         "¿una comilla sin cerrar con 2 MB detrás hace trabajo cuadrático?",
         'import csv, io\ntexto = \'"\' + "a," * 500000\n'
         'list(csv.reader(io.StringIO(texto)))'),
    Caso("csv-campo-gigante", "csv", "recursos",
         "¿un campo de 8 MB se acumula sin límite?",
         'import csv, io\nlist(csv.reader(io.StringIO("a" * 8000000)))'),
    Caso("config-secciones", "configparser", "recursos",
         "¿100.000 secciones vacías cuestan memoria desmedida?",
         'import configparser\nc = configparser.ConfigParser()\n'
         'c.read_string("\\n".join("[s%d]" % i for i in range(100000)))'),
    Caso("html-etiquetas", "html", "profundidad",
         "¿200.000 etiquetas sin cerrar crecen sin control?",
         'from html.parser import HTMLParser\n'
         'class P(HTMLParser):\n    def handle_starttag(self, *a):\n        pass\n'
         'P().feed("<a>" * 200000)'),

    # --- os / pathlib: rutas armadas ---
    Caso("os-ruta-larga", "os", "recursos",
         "¿una ruta de 100.000 componentes hace trabajo cuadrático?",
         'import os\nos.path.normpath("a/" * 100000)'),
    Caso("pathlib-ruta-larga", "pathlib", "recursos",
         "¿un Path de 100.000 partes se normaliza sin límite?",
         'from pathlib import PurePosixPath\n'
         'for _ in range(50):\n    PurePosixPath("/".join(["a"] * 20000))'),
]
