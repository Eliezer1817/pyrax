import ast
import unittest

from engine.fuzz.casos import CASOS
from engine.fuzz.corrida import clasificar, correr, ejecutar, render_fuzz
from engine.fuzz.mutador import casos as mutados


class ClasificacionTests(unittest.TestCase):
    def test_crash_es_critico(self):
        """Un intérprete que muere es un fallo de verdad: la única vía al nivel crítico."""
        self.assertEqual(clasificar({"status": "crash", "returncode": -11}), ("crash", "critico"))

    def test_cuelgue_es_alto(self):
        self.assertEqual(clasificar({"status": "timeout"}), ("cuelgue", "alto"))

    def test_rechazo_documentado_no_es_hallazgo(self):
        for tipo in ("ValueError", "_csv.Error", "tarfile.ReadError", "JSONDecodeError",
                     "RecursionError", "MemoryError"):
            self.assertIsNone(clasificar({"status": "error", "exception": {"type": tipo}})[1], tipo)

    def test_excepcion_inesperada_es_alto(self):
        for tipo in ("SystemError", "struct.error", "AssertionError"):
            self.assertEqual(clasificar({"status": "error", "exception": {"type": tipo}}),
                             ("error_interno", "alto"), tipo)

    def test_crash_real_detectado(self):
        """Un segfault de verdad, en el subproceso, se clasifica crítico."""
        r = ejecutar("import os, signal\nos.kill(os.getpid(), signal.SIGSEGV)")
        self.assertEqual(clasificar(r), ("crash", "critico"))


class CasosTests(unittest.TestCase):
    def test_catalogo_es_valido(self):
        self.assertGreater(len(CASOS), 15)
        for c in CASOS:
            ast.parse(c.codigo)
            self.assertTrue(c.pregunta.endswith("?"))

    def test_mutantes_son_deterministas(self):
        a = [c.codigo for c in mutados(20)]
        b = [c.codigo for c in mutados(20)]
        self.assertEqual(a, b)
        self.assertEqual(len(a), 10)

    def test_corrida_deja_repros_solo_de_hallazgos(self):
        c = correr([x for x in CASOS if x.id == "json-entero"], timeout=5)
        self.assertEqual(c["resumen"]["casos"], 1)
        self.assertIsNotNone(render_fuzz(c))


if __name__ == "__main__":
    unittest.main()
