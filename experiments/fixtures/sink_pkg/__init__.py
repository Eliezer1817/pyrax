"""Fixture del hito 0.2: cadenas públicas hacia sinks, y sinks solo alcanzables en privado."""
import os
import pickle
import subprocess


def public_entry(payload):
    return _inner(payload)


def _inner(payload):
    return eval(payload)


def public_safe(value):
    return str(value)


def public_shell(command):
    return subprocess.run(["ls", command])


def public_constante():
    """Sink con dato interno: no lo controla el llamador."""
    return eval("1 + 1")


def public_borra(ruta):
    os.remove(ruta)


def _solo_privado():
    return os.system("ls")


class Handler:
    def handle(self, blob):
        return pickle.loads(blob)

    def _interno(self):
        return eval("1")
