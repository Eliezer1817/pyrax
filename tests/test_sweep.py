import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from engine.sweep.runner import barrer, objetivos, render

RAIZ = Path(__file__).resolve().parent.parent


class BarridoTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def barrer(self, **kw):
        kw.setdefault("objetivos", ["os", "pathlib"])
        kw.setdefault("sondas", False)
        kw.setdefault("oraculos", False)
        return barrer(dir_salida=self.dir, **kw)

    def test_deja_resumen_e_informe(self):
        r = self.barrer()
        self.assertEqual(r["schema_version"], "0.6")
        carpeta = Path(r["carpeta"])
        self.assertTrue((carpeta / "resumen.json").exists())
        self.assertTrue((carpeta / "informe.md").exists())
        self.assertEqual(r["resumen"]["ok"], 2)
        self.assertEqual(r["resumen"]["con_error"], 0)

    def test_no_inventa_criticos(self):
        """La regla: sin fallo confirmado no hay crítico, y el barrido no lo fabrica."""
        r = self.barrer()
        self.assertEqual(r["criticos"], [])
        self.assertEqual(r["resumen"]["criticos"], 0)
        self.assertTrue(r["altos"])

    def test_desde_critico_no_guarda_nada(self):
        r = self.barrer(desde="critico")
        self.assertEqual(r["altos"], [])
        self.assertEqual(r["nuevos"], [])

    def test_registro_no_repite_entre_vueltas(self):
        primera = self.barrer()
        lineas = (self.dir / "hallazgos.jsonl").read_text(encoding="utf-8").splitlines()
        self.assertEqual(len(lineas), primera["resumen"]["nuevos"])
        segunda = self.barrer()
        self.assertEqual(segunda["resumen"]["nuevos"], 0)
        self.assertEqual(len((self.dir / "hallazgos.jsonl").read_text(encoding="utf-8").splitlines()),
                         len(lineas))
        self.assertFalse(segunda["cambios"]["primera_vuelta"])

    def test_dos_vueltas_no_se_pisan(self):
        a = self.barrer()
        b = self.barrer()
        self.assertNotEqual(a["carpeta"], b["carpeta"])
        self.assertEqual(len(list(self.dir.glob("*/resumen.json"))), 2)

    def test_modulo_nativo_no_es_error(self):
        r = self.barrer(objetivos=["binascii"])
        self.assertEqual(r["resumen"]["nativos"], 1)
        self.assertEqual(r["resumen"]["con_error"], 0)
        self.assertEqual(r["objetivos"][0]["estado"], "nativo")

    def test_modulo_inexistente_queda_como_nativo(self):
        r = self.barrer(objetivos=["json", "no_existe_este_modulo"])
        self.assertEqual(r["resumen"]["ok"], 1)
        self.assertEqual(r["resumen"]["nativos"], 1)
        self.assertEqual(r["resumen"]["con_error"], 0)

    def test_objetivo_roto_no_corta_el_barrido(self):
        import engine.sweep.runner as runner
        real = runner.analyze

        def falso(nombre):
            if nombre == "roto":
                raise RuntimeError("explotó el analizador")
            return real(nombre)

        runner.analyze = falso
        try:
            r = self.barrer(objetivos=["json", "roto"])
        finally:
            runner.analyze = real
        self.assertEqual(r["resumen"]["ok"], 1)
        self.assertEqual(r["resumen"]["con_error"], 1)
        self.assertIn("RuntimeError", r["errores"][0]["error"])

    def test_informe_dice_la_regla(self):
        md = render(self.barrer())
        self.assertIn("Críticos: 0", md)
        self.assertIn("fallo confirmado", md)
        self.assertIn("| objetivo | entrada | sink |", md)

    def test_objetivos_todos_es_mas_grande(self):
        self.assertGreater(len(objetivos(todos=True)), len(objetivos()))
        self.assertIn("json", objetivos(todos=True))
        self.assertIn("xml.etree.ElementTree", objetivos(todos=True))

    def test_cli_escribe_el_barrido(self):
        proc = subprocess.run(
            [sys.executable, "main.py", "sweep", "--solo", "json", "--sin-sondas",
             "--sin-oraculos", "--out", str(self.dir)],
            cwd=RAIZ, capture_output=True, text=True, timeout=180)
        self.assertEqual(proc.returncode, 0, proc.stderr[-400:])
        self.assertIn("críticos 0", proc.stdout)
        self.assertTrue(list(self.dir.glob("*/informe.md")))


if __name__ == "__main__":
    unittest.main()
