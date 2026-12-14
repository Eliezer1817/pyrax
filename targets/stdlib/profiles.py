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
}


def list_profiles():
    return [{"name": n, "reason": r} for n, r in sorted(PROFILES.items())]
