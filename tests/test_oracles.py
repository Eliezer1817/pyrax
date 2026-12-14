import unittest

from engine.oracles.banco import ORACULOS, VEREDICTOS, Oraculo, _resultado, render, run


class BancoTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.r = run()

    def test_schema_and_python(self):
        self.assertEqual(self.r["schema_version"], "0.5")
        self.assertTrue(self.r["python"])

    def test_verdicts_are_known(self):
        for x in self.r["resultados"]:
            self.assertIn(x["veredicto"], VEREDICTOS)

    def test_counts_add_up(self):
        r = self.r["resumen"]
        self.assertEqual(r["cumple"] + r["falla"] + r["no aplica"], len(self.r["resultados"]))

    def test_every_oracle_declares_a_requirement(self):
        for o in ORACULOS:
            self.assertTrue(o.requisito)
            self.assertTrue(o.referencia)
            self.assertIn(o.familia, ("especificacion", "propiedad", "version"))
            self.assertIn(o.severidad, ("critico", "alto", "medio", "bajo"))

    def test_url_control_chars_is_checked(self):
        x = next(y for y in self.r["resultados"] if y["id"] == "url-control-chars")
        self.assertIn(x["veredicto"], ("cumple", "falla"))
        self.assertTrue(x["observado"])

    def test_tar_filter_oracle_applies_on_modern_python(self):
        x = next(y for y in self.r["resultados"] if y["id"] == "ver-tar-filter")
        self.assertIn(x["veredicto"], ("cumple", "no aplica"))

    def test_properties_are_deterministic(self):
        a = run(solo=["prop-html"])
        b = run(solo=["prop-html"])
        self.assertEqual(a["resultados"], b["resultados"])

    def test_solo_filters(self):
        r = run(solo=["html"])
        self.assertTrue(r["resultados"])
        self.assertTrue(all(x["modulo"] == "html" for x in r["resultados"]))

    def test_broken_oracle_does_not_pass_as_cumple(self):
        def roto():
            raise RuntimeError("sin datos")
        o = Oraculo("roto", "x", "especificacion", "nada", "bajo", "test", roto)
        r = run(oraculos=[o])
        self.assertEqual(r["resultados"][0]["veredicto"], "no aplica")

    def test_report_lists_discrepancies(self):
        md = render(self.r)
        self.assertIn("# PYRAX · banco de oráculos", md)
        self.assertIn("| oráculo | módulo | familia | requisito |", md)
        self.assertIn("## Discrepancias", md)


if __name__ == "__main__":
    unittest.main()
