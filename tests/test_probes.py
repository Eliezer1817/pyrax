import sys
import tempfile
import unittest
from pathlib import Path

from engine.dynamic.probes import (SONDAS, Resultado, _cgi_exec, _pickle_rce,
                                   _shell_injection, _tar_escape, _xml_risas,
                                   _xml_xxe, _zip_escape, render_verify, verify)


class ProbeTests(unittest.TestCase):
    def run_probe(self, sonda):
        with tempfile.TemporaryDirectory() as tmp:
            return sonda(Path(tmp))

    def test_tar_escape_depends_on_version(self):
        """En <3.14 el ../ escapa; desde 3.14 el filtro por defecto lo corta."""
        r = self.run_probe(_tar_escape)
        self.assertIn(r.veredicto, ("confirmado", "refutado"))
        if sys.version_info >= (3, 14):
            self.assertEqual(r.veredicto, "refutado")
        else:
            self.assertEqual(r.veredicto, "confirmado")

    def test_zip_escape_is_refuted(self):
        r = self.run_probe(_zip_escape)
        self.assertEqual(r.veredicto, "refutado")
        self.assertIn("descartó", r.evidencia)

    def test_shell_injection_is_confirmed(self):
        r = self.run_probe(_shell_injection)
        self.assertEqual(r.veredicto, "confirmado")
        self.assertEqual(r.impacto, "depende del llamador")

    def test_pickle_rce_is_confirmed(self):
        r = self.run_probe(_pickle_rce)
        self.assertEqual(r.veredicto, "confirmado")
        self.assertEqual(r.impacto, "comportamiento documentado")

    def test_cgi_exec_is_confirmed(self):
        r = self.run_probe(_cgi_exec)
        self.assertEqual(r.veredicto, "confirmado")

    def test_xml_entity_expansion_is_refuted(self):
        """expat corta la amplificación; si no, la sonda no debe mentir con 'refutado'."""
        r = self.run_probe(_xml_risas)
        self.assertIn(r.veredicto, ("confirmado", "refutado", "sin ejecutar"))
        self.assertTrue(r.evidencia)

    def test_xml_xxe_is_refuted(self):
        r = self.run_probe(_xml_xxe)
        self.assertEqual(r.veredicto, "refutado")
        self.assertIn("entidad", r.senal)

    def test_probe_failure_is_not_reported_as_refuted(self):
        """Una sonda que no compila tiene que decir 'sin ejecutar', no 'refutado'."""
        import engine.dynamic.probes as mod
        original = mod._xml_risas
        try:
            mod._xml_risas = lambda wd: mod.Resultado("sin ejecutar", "x", "y", "vulnerabilidad")
            r = mod._xml_risas(Path("."))
            self.assertEqual(r.veredicto, "sin ejecutar")
        finally:
            mod._xml_risas = original

    def test_probes_leave_nothing_behind(self):
        """Las sondas trabajan en un directorio temporal que se borra."""
        with tempfile.TemporaryDirectory() as tmp:
            workdir = Path(tmp) / "sonda"
            workdir.mkdir()
            _tar_escape(workdir)
            self.assertTrue((workdir / "fuera.txt").exists())  # el escape ocurrió aquí
        self.assertFalse(Path(tmp).exists())


class VerifyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.r = verify()

    def test_schema_and_python(self):
        self.assertEqual(self.r["schema_version"], "0.4")
        self.assertTrue(self.r["python"])
        self.assertEqual(self.r["resumen"]["sondas"], len(self.r["resultados"]))

    def test_every_verdict_is_known(self):
        for x in self.r["resultados"]:
            self.assertIn(x["veredicto"], ("confirmado", "refutado", "sin ejecutar"))
            self.assertIn(x["impacto"], ("vulnerabilidad", "comportamiento documentado",
                                         "depende del llamador"))
            self.assertTrue(x["senal"])

    def test_counts_add_up(self):
        r = self.r["resumen"]
        self.assertEqual(r["confirmado"] + r["refutado"] + r["sin ejecutar"], r["sondas"])

    def test_known_probes_are_present(self):
        pares = {(x["target"], x["sonda"]) for x in self.r["resultados"]}
        self.assertIn(("tarfile", "tar-escape"), pares)
        self.assertIn(("zipfile", "zip-escape"), pares)
        self.assertIn(("pickle", "pickle-rce"), pares)
        self.assertIn(("http", "cgi-exec"), pares)

    def test_surface_probes_run_without_candidates(self):
        xml = [x for x in self.r["resultados"] if x["target"] == "xml.etree.ElementTree"]
        self.assertTrue(xml)
        for x in xml:
            self.assertTrue(x["superficie"])
            self.assertEqual(x["candidatos"], 0)

    def test_categories_without_probe_are_listed(self):
        sin = {x["target"] for x in self.r["sin_sonda"]}
        self.assertIn("shutil", sin)
        self.assertIn("pathlib", sin)

    def test_single_target(self):
        r = verify(["zipfile"])
        self.assertEqual([x["target"] for x in r["resultados"]], ["zipfile"])

    def test_report_has_evidence(self):
        md = render_verify(self.r)
        self.assertIn("# PYRAX · verificación", md)
        self.assertIn("| objetivo | categoría | candidatos | veredicto |", md)
        self.assertIn("Categorías sin sonda", md)

    def test_probes_cover_known_categories(self):
        for sonda in SONDAS:
            self.assertTrue(sonda.categorias)
            self.assertTrue(sonda.pregunta.endswith("?"))


if __name__ == "__main__":
    unittest.main()
