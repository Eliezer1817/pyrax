#!/usr/bin/env python3
"""Verificación de los candidatos de extracción del hito 0.2.

No es un exploit contra nadie: arma un archivo con una ruta que intenta salir del
directorio destino y comprueba si el intérprete que ejecuta esto lo permite. Sirve para
distinguir un candidato real de un falso positivo del análisis estático.

Uso:  python experiments/verify_extraction.py
"""
import io
import os
import shutil
import sys
import tarfile
import tempfile
import zipfile


def _escape_tar(destino):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        data = b"pwned\n"
        info = tarfile.TarInfo("../escapado_tar.txt")
        info.size = len(data)
        tf.addfile(info, io.BytesIO(data))
    buf.seek(0)
    with tarfile.open(fileobj=buf) as tf:
        tf.extractall(destino)
    return os.path.exists(os.path.join(destino, "..", "escapado_tar.txt"))


def _escape_zip(destino):
    ruta = os.path.join(os.path.dirname(destino), "malicioso.zip")
    with zipfile.ZipFile(ruta, "w") as z:
        z.writestr("../../escapado_zip.txt", "pwned\n")
    shutil.unpack_archive(ruta, destino)
    return os.path.exists(os.path.join(destino, "..", "..", "escapado_zip.txt"))


def main():
    base = tempfile.mkdtemp(prefix="pyrax-verify-")
    try:
        out = os.path.join(base, "sub", "out")
        os.makedirs(out)

        print(f"intérprete: {sys.version.split()[0]}")
        print(f"filtro por defecto de tarfile: "
              f"{'data_filter' if sys.version_info >= (3, 14) else 'fully_trusted'}")
        print()

        escapo_tar = _escape_tar(out)
        print(f"tarfile.extractall sin filter=  -> ruta escapada: {escapo_tar}")
        print("  esperado: True en <3.14 (CVE-2007-4559), False desde 3.14 (data_filter)")

        out2 = os.path.join(base, "sub", "out2")
        os.makedirs(out2)
        escapo_zip = _escape_zip(out2)
        print(f"shutil.unpack_archive(.zip)     -> ruta escapada: {escapo_zip}")
        print("  esperado: False siempre: zipfile descarta los componentes '..' y la unidad")
        return 0
    finally:
        shutil.rmtree(base, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
