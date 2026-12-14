import json
import subprocess
import sys
import unittest
from pathlib import Path

from engine.discovery.explorer import explore
from engine.static.analyzer import analyze, analyze_result, render_report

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
        self.assertEqual(f["severity"], "alta")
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
        self.assertEqual(f["severity"], "baja")
        self.assertIn("shell=True", f["note"])

    def test_clean_function_has_no_findings(self):
        self.assertNotIn("sink_pkg.public_safe", self.by_entry)

    def test_schema_and_stats(self):
        self.assertEqual(self.r["schema_version"], "0.2")
        self.assertEqual(self.r["stats"]["findings"], len(self.r["findings"]))
        self.assertEqual(self.r["stats"]["by_severity"], {"alta": 2, "baja": 1})
        self.assertTrue(self.r["limitations"])

    def test_deterministic(self):
        again = analyze_result(explore("sink_pkg", FIX, origin="fixture"), FIX)
        self.assertEqual(json.dumps(self.r, sort_keys=True), json.dumps(again, sort_keys=True))

    def test_severity_sorted_first(self):
        sev = [f["severity"] for f in self.r["findings"]]
        self.assertEqual(sev, sorted(sev, key=lambda s: {"alta": 0, "media": 1, "baja": 2}[s]))


class StdlibAnalysisTests(unittest.TestCase):
    def test_pathlib_and_tarfile(self):
        r = analyze("pathlib")
        self.assertEqual(r["schema_version"], "0.2")
        self.assertGreater(r["stats"]["functions"], 50)
        self.assertGreater(r["stats"]["edges"], 50)
        entries = {f["entry"] for f in r["findings"]}
        self.assertIn("pathlib.Path.chmod", entries)

    def test_render_report(self):
        md = render_report([analyze("pathlib")])
        self.assertIn("# PYRAX · informe estático", md)
        self.assertIn("| `pathlib` |", md)
        self.assertIn("No son vulnerabilidades", md)


class AnalyzerCliTests(unittest.TestCase):
    def run_cli(self, *args):
        root = Path(__file__).resolve().parent.parent
        return subprocess.run([sys.executable, "main.py", *args], cwd=root, capture_output=True, text=True)

    def test_analyze_outputs_json(self):
        p = self.run_cli("analyze", "json", "--compact")
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(json.loads(p.stdout)["schema_version"], "0.2")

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
