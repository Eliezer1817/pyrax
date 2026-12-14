"""Perfiles de objetivos iniciales de la biblioteca estándar (sección 5 de la especificación)."""

PROFILES = {
    "os": "Rutas, archivos, permisos y operaciones del sistema.",
    "pathlib": "Rutas, archivos, permisos y operaciones del sistema.",
    "pickle": "Serialización, deserialización y validación.",
    "json": "Serialización, deserialización y validación.",
    "zipfile": "Procesamiento de archivos comprimidos y rutas de extracción.",
    "tarfile": "Procesamiento de archivos comprimidos y rutas de extracción.",
    "shutil": "Copias, empaquetado y extracción de archivos comprimidos.",
    "subprocess": "Creación de procesos y manejo de argumentos.",
    "asyncio": "Concurrencia, cancelación, estado y orden de eventos.",
    "http": "Servidor HTTP y CGI: rutas de la petición que terminan en ejecución de procesos.",
    # sectores muy usados: donde la entrada externa llega de verdad a lógica en Python
    "urllib.parse": "Parseo de URL: la entrada de cualquier framework web pasa por acá.",
    "email": "Parseo de correo y cabeceras: entrada externa en casi todo lo que manda mail.",
    "ssl": "TLS: verificación de certificados y de nombres de host.",
    "csv": "Parseo de CSV: entrada de archivos y de respuestas externas.",
    "plistlib": "Parseo de plists: entrada de archivos y de datos de dispositivos.",
    "netrc": "Credenciales: lectura de archivos con permisos.",
    "configparser": "Parseo de configuración: entrada de archivos.",
    "html": "Escapado de HTML: la barrera contra inyección en las plantillas.",
    "xml.etree.ElementTree": "Parseo de XML: el que usan casi todos los frameworks.",
    "xml.sax": "Parseo de XML por eventos: superficie clásica de XXE.",
    "xml.dom.minidom": "Parseo de XML a DOM.",
}


def list_profiles():
    return [{"name": n, "reason": r} for n, r in sorted(PROFILES.items())]
