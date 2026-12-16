import ast
import unittest

from engine.continuity.arbol import contar, normalizar, primera_divergencia
from engine.continuity.corpus import CORPUS
from engine.continuity.fronteras import FRONTERAS, b1_estructura
from engine.continuity.modelo import ESTATUS, PERMITIDO
from engine.continuity.runner import correr, render


class ArbolTests(unittest.TestCase):
    def test_las_ubicaciones_no_cuentan(self):
        a = ast.parse("x = 1\n")
        b = ast.parse("\n\n\nx = 1\n")
        self.assertEqual(normalizar(a), normalizar(b))
        self.assertIsNone(primera_divergencia(a, b))

    def test_detecta_el_operador(self):
        d = primera_divergencia(ast.parse("x = 1 + 2\n"), ast.parse("x = 1 - 2\n"))
        self.assertEqual(d["ruta"], "modulo.body[0].value.op")
        self.assertEqual((d["antes"], d["despues"]), ("Add", "Sub"))

    def test_reporta_la_primera_no_la_ultima(self):
        d = primera_divergencia(ast.parse("x = 1 + 2\ny = 3\n"), ast.parse("x = 1 - 2\ny = 4\n"))
        self.assertEqual(d["ruta"], "modulo.body[0].value.op")

    def test_detecta_cambio_de_tipo_de_nodo(self):
        d = primera_divergencia(ast.parse("x = 1\n"), ast.parse("x = [1]\n"))
        self.assertEqual((d["antes"], d["despues"]), ("Constant", "List"))

    def test_detecta_cantidad_de_elementos(self):
        d = primera_divergencia(ast.parse("f(1)\n"), ast.parse("f(1, 2)\n"))
        self.assertEqual(d["ruta"], "modulo.body[0].value.args")
        self.assertIn("elemento", d["antes"])

    def test_detecta_un_campo_ausente(self):
        d = primera_divergencia(ast.parse("x = 1\n"), ast.parse("x: int = 1\n"))
        self.assertEqual(d["antes"], "Assign")
        self.assertEqual(d["despues"], "AnnAssign")

    def test_cuenta_nodos(self):
        self.assertGreater(contar(ast.parse("x = 1 + 2\n")), 3)


class FronteraTests(unittest.TestCase):
    def test_b1_responde_las_seis_preguntas(self):
        r = b1_estructura("x = 1\n")
        for clave in ("esperado", "observado", "estatus", "permitido_por_spec",
                      "primera_divergencia", "evidencia"):
            self.assertIn(clave, r)
        self.assertIn(r["estatus"], ESTATUS)
        self.assertIn(r["permitido_por_spec"], PERMITIDO)

    def test_conserva_la_estructura(self):
        r = b1_estructura("x = [n for n in range(3)]\n")
        self.assertEqual(r["estatus"], "cumple")
        self.assertEqual(r["primera_divergencia"], {})

    def test_fuente_invalido_no_aplica(self):
        r = b1_estructura("def (:\n")
        self.assertEqual(r["estatus"], "no aplica")
        self.assertEqual(r["primera_divergencia"], {})

    def test_las_fronteras_declaradas_tienen_funcion(self):
        self.assertEqual(FRONTERAS, ("B1",))


class RunnerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.r = correr()

    def test_schema_y_python(self):
        self.assertEqual(self.r["schema_version"], "0.8")
        self.assertTrue(self.r["python"])
        self.assertEqual(self.r["frontera"], "B1")

    def test_conteos_suman(self):
        s = self.r["resumen"]
        self.assertEqual(s["cumple"] + s["falla"] + s["no aplica"], s["total"])
        self.assertEqual(s["total"], len(CORPUS))
        self.assertEqual(s["aciertos"] + s["desaciertos"], s["total"])

    def test_control_negativo(self):
        cal = self.r["calibracion"]
        self.assertTrue(cal["negativo_ok"], cal["negativo_detalle"])

    def test_control_positivo(self):
        pos = self.r["calibracion"]["positivo"]
        self.assertTrue(pos["ok"], pos)
        self.assertEqual(pos["ruta_observada"], pos["ruta_esperada"])

    def test_instrumento_valido(self):
        self.assertTrue(self.r["calibracion"]["instrumento_valido"])

    def test_el_instrumento_coincide_con_lo_declarado(self):
        self.assertEqual(self.r["resumen"]["desaciertos"], 0,
                         [h["id"] for h in self.r["hallazgos"] if not h["acierta"]])

    def test_cada_hallazgo_responde_las_seis(self):
        for h in self.r["hallazgos"]:
            self.assertTrue(h["esperado"])
            self.assertTrue(h["observado"])
            self.assertEqual(h["frontera"], "B1")
            self.assertIn(h["estatus"], ESTATUS)
            self.assertIn(h["permitido_por_spec"], PERMITIDO)
            self.assertIsInstance(h["reproducible"], bool)

    def test_todo_es_reproducible(self):
        for h in self.r["hallazgos"]:
            self.assertTrue(h["reproducible"], h["id"])

    def test_el_corpus_declara_antes_de_medir(self):
        for caso in CORPUS:
            self.assertIn(caso.esperado, ESTATUS)
            self.assertTrue(caso.nota, caso.id)

    def test_render_incluye_la_calibracion(self):
        texto = render(self.r)
        self.assertIn("frontera B1", texto)
        self.assertIn("Calibración del instrumento", texto)
        self.assertIn("control positivo", texto)

    def test_frontera_desconocida(self):
        with self.assertRaises(ValueError):
            correr(frontera="B9")


if __name__ == "__main__":
    unittest.main()
