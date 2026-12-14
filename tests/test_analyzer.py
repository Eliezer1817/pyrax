import json
import subprocess
import sys
import unittest
from pathlib import Path

from engine.discovery.explorer import explore
from engine.static.analyzer import LEVELS, analyze, analyze_result, render_report

FIX = Path(__file__).resolve().parent.parent / "experiments" / "fixtures"


class SinkFixtureTests(unittest.TestCase):
    """Hito 0.2 · alcanzabilidad a sinks sobre el fixture sink_pkg."""

    @classmethod
    def setUpClass(cls):
        cls.r = analyze_result(explore("sink_pkg", FIX, origin="fixture"), FIX)
        cls.by_entry = {}
        for f in cls.r["findings"]:
            cls.by_entry.setdefault(f["entry"], []).append(f)

    def test_transitive_path_is_found(self):
        f = next(x for x in self.by_entry["sink_pkg.public_entry"] if x["sink"] == "eval")
        self.assertEqual(f["depth"], 1)
        self.assertEqual(f["path"], ["sink_pkg.public_entry", "sink_pkg._inner"])
        self.assertEqual(f["severity"], "alto")          # techo estático
        self.assertEqual(f["base_severity"], "critico")  # el sink sigue siendo de catálogo crítico
        self.assertEqual(f["category"], "ejecucion")

    def test_direct_sink_is_found(self):
        f = next(x for x in self.by_entry["sink_pkg.Handler.handle"] if x["sink"] == "pickle.loads")
        self.assertEqual((f["depth"], f["category"]), (0, "deserializacion"))

    def test_private_entries_are_not_reported(self):
        """os.system y eval viven en funciones privadas: no son superficie pública."""
        entries = set(self.by_entry)
        self.assertNotIn("sink_pkg._solo_privado", entries)
        self.assertNotIn("sink_pkg.Handler._interno", entries)
        self.assertNotIn("sink_pkg._inner", entries)

    def test_shell_severity_depends_on_shell_kwarg(self):
        f = self.by_entry["sink_pkg.public_shell"][0]
        self.assertEqual(f["sink"], "subprocess.run")
        self.assertEqual(f["severity"], "medio")
        self.assertIn("shell=True", f["note"])

    def test_clean_function_has_no_findings(self):
        self.assertNotIn("sink_pkg.public_safe", self.by_entry)

    def test_schema_and_stats(self):
        self.assertEqual(self.r["schema_version"], "0.2")
        self.assertEqual(self.r["stats"]["findings"], len(self.r["findings"]))
        self.assertEqual(self.r["stats"]["by_severity"],
                         {"critico": 0, "alto": 4, "medio": 1, "bajo": 0})
        self.assertEqual(self.r["stats"]["tainted"], 4)
        self.assertTrue(self.r["limitations"])

    def test_four_levels(self):
        self.assertEqual(LEVELS, ["bajo", "medio", "alto", "critico"])
        niveles = {f["severity"] for f in self.r["findings"]}
        self.assertTrue(niveles <= set(LEVELS))
        # crítico se reserva para un fallo confirmado del intérprete: el estático no llega
        self.assertNotIn("critico", niveles)

    def test_caller_data_raises_priority_within_the_ceiling(self):
        """El mismo eval: el dato del llamador sube la prioridad, pero no pasa de alto."""
        f = {x["entry"]: x for x in self.r["findings"]}
        self.assertEqual(f["sink_pkg.Handler.handle"]["severity"], "alto")
        self.assertEqual(f["sink_pkg.public_constante"]["severity"], "alto")
        self.assertGreater(f["sink_pkg.Handler.handle"]["score"], f["sink_pkg.public_constante"]["score"])
        self.assertIn("datos internos", f["sink_pkg.public_constante"]["rubric"])
        self.assertIn("techo estático", f["sink_pkg.Handler.handle"]["rubric"])

    def test_rubric_explains_the_level(self):
        f = self.by_entry["sink_pkg.public_entry"][0]
        self.assertIn("llamador", f["rubric"])
        self.assertIn("techo estático", f["rubric"])
        self.assertEqual(f["severity"], "alto")

    def test_taint_separates_caller_data_from_constants(self):
        """El mismo sink cambia de prioridad según si el argumento viene del llamador."""
        f = {x["entry"]: x for x in self.r["findings"]}
        self.assertTrue(f["sink_pkg.Handler.handle"]["tainted"])
        self.assertTrue(f["sink_pkg.public_borra"]["tainted"])
        self.assertFalse(f["sink_pkg.public_constante"]["tainted"])
        self.assertGreater(f["sink_pkg.Handler.handle"]["score"],
                           f["sink_pkg.public_constante"]["score"])

    def test_taint_propagates_through_calls(self):
        f = next(x for x in self.by_entry["sink_pkg.public_entry"] if x["sink"] == "eval")
        self.assertTrue(f["tainted"])
        self.assertGreater(f["score"], 3.0)

    def test_destructive_category(self):
        f = self.by_entry["sink_pkg.public_borra"][0]
        self.assertEqual((f["sink"], f["category"]), ("os.remove", "destructivo"))

    def test_deterministic(self):
        again = analyze_result(explore("sink_pkg", FIX, origin="fixture"), FIX)
        self.assertEqual(json.dumps(self.r, sort_keys=True), json.dumps(again, sort_keys=True))

    def test_sorted_by_priority(self):
        scores = [f["score"] for f in self.r["findings"]]
        self.assertEqual(scores, sorted(scores, reverse=True))

    def test_tainted_only_filter(self):
        only = [f for f in self.r["findings"] if f["tainted"]]
        self.assertEqual(len(only), 4)
        self.assertTrue(all(f["tainted"] for f in only))


class ReachTests(unittest.TestCase):
    """El alcance mide cuántos módulos de la stdlib importan al objetivo."""

    def test_os_is_widely_used(self):
        r = analyze("os")
        self.assertEqual(r["stats"]["reach"]["level"], "extendido")
        self.assertGreater(r["stats"]["reach"]["importers"], 100)

    def test_niche_module(self):
        r = analyze("tarfile")
        self.assertEqual(r["stats"]["reach"]["level"], "nicho")

    def test_os_popen_tops_at_high(self):
        r = analyze("os")
        f = next(x for x in r["findings"] if x["sink"] == "subprocess.Popen")
        self.assertEqual(f["severity"], "alto")
        self.assertEqual(f["base_severity"], "critico")
        self.assertGreater(f["score"], 8.0)
        self.assertIn("alcance extendido", f["rubric"])
        self.assertIn("techo estático", f["rubric"])

    def test_no_static_finding_reaches_critical(self):
        """La regla, sobre todos los objetivos: sin fallo confirmado no hay crítico."""
        from targets.stdlib.profiles import PROFILES
        for t in PROFILES:
            for f in analyze(t)["findings"]:
                self.assertNotEqual(f["severity"], "critico", f"{t}:{f['entry']}")


class StdlibAnalysisTests(unittest.TestCase):
    def test_pathlib_and_tarfile(self):
        r = analyze("pathlib")
        self.assertEqual(r["schema_version"], "0.2")
        self.assertGreater(r["stats"]["functions"], 50)
        self.assertGreater(r["stats"]["edges"], 50)
        entries = {f["entry"] for f in r["findings"]}
        self.assertIn("pathlib.Path.chmod", entries)
        self.assertEqual(set(r["stats"]["by_severity"]), set(LEVELS))

    def test_render_report(self):
        md = render_report([analyze("pathlib")])
        self.assertIn("# PYRAX · informe estático", md)
        self.assertIn("| `pathlib` |", md)
        self.assertIn("No son vulnerabilidades", md)
        self.assertIn("| **critico** |", md)
        self.assertIn("fallo confirmado", md)
        self.assertIn("alcance", md)


class AnalyzerCliTests(unittest.TestCase):
    def run_cli(self, *args):
        root = Path(__file__).resolve().parent.parent
        return subprocess.run([sys.executable, "main.py", *args], cwd=root, capture_output=True, text=True)

    def test_analyze_outputs_json(self):
        p = self.run_cli("analyze", "json", "--compact")
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(json.loads(p.stdout)["schema_version"], "0.2")

    def test_tainted_flag_filters(self):
        p = self.run_cli("analyze", "pathlib", "--compact", "--tainted")
        self.assertEqual(p.returncode, 0, p.stderr)
        j = json.loads(p.stdout)
        self.assertTrue(all(f["tainted"] for f in j["findings"]))
        self.assertEqual(j["stats"]["findings"], len(j["findings"]))

    def test_disallowed_target(self):
        self.assertEqual(self.run_cli("analyze", "sys").returncode, 2)

    def test_report_file(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            out = Path(d) / "r.md"
            p = self.run_cli("analyze", "json", "--out", str(Path(d) / "r.json"), "--report", str(out))
            self.assertEqual(p.returncode, 0, p.stderr)
            self.assertIn("informe estático", out.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
