"""Ejemplos de ejecución por objetivo (hito 0.3). El código se evalúa con `m` = módulo objetivo."""

SAMPLES = {
    "json": [
        {"name": "dumps indentado", "code": "m.dumps({'a': [1, 2, 3]}, indent=2)"},
        {"name": "carga inválida", "code": "m.loads('{no json}')"},
        {"name": "dumps con default", "code": "m.dumps({'fecha': set()}, default=str)"},
    ],
    "pathlib": [
        {"name": "normalizar con ..", "code": "str(m.PurePosixPath('/a/b/../../c.txt'))"},
        {"name": "resolver ruta", "code": "str(m.Path('/tmp/../datos').resolve())"},
        {"name": "nombre y sufijo", "code": "(m.PurePosixPath('/x/y.tar.gz').name, m.PurePosixPath('/x/y.tar.gz').suffixes)"},
    ],
    "os": [
        {"name": "normpath", "code": "m.path.normpath('../../datos/config')"},
        {"name": "join absoluto", "code": "m.path.join('/base', '/absoluto/datos')"},
        {"name": "commonprefix", "code": "m.path.commonprefix(['/a/b', '/a/bc'])"},
    ],
    "pickle": [
        {"name": "ida y vuelta", "code": "m.loads(m.dumps({'a': 1}))"},
        {"name": "carga inválida", "code": "m.loads(b'not a pickle')"},
    ],
    "zipfile": [
        {"name": "es zip", "code": "m.is_zipfile('no-existe.zip')"},
    ],
    "tarfile": [
        {"name": "es tar", "code": "m.is_tarfile('no-existe.tar')"},
    ],
    "subprocess": [
        {"name": "list2cmdline", "code": "m.list2cmdline(['ls', 'a b', 'c\"d'])"},
    ],
    "asyncio": [
        {"name": "corrutina simple", "code": "m.run(m.sleep(0, result=42))"},
    ],
}


def samples_for(target):
    return SAMPLES.get(target, [{"name": "expresión", "code": "m"}])
