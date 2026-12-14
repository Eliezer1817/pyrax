import json
import subprocess
import sys
import unittest
from pathlib import Path

from engine.discovery.explorer import TargetError, explore, explore_stdlib, locate_stdlib, read_source

FIX = Path(__file__).resolve().parent.parent / "experiments" / "fixtures"
REQUIRED = {"symbol_id", "module_id", "qualified_name", "kind", "file", "line_start", "line_end", "parent_id", "confidence"}


class FixtureTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.r = explore("sample_pkg", FIX, origin="fixture")
        cls.by = {s["symbol_id"]: s for s in cls.r["symbols"]}

    def test_required_fields_and_schema(self):
        self.assertEqual(self.r["schema_version"], "0.1")
        for s in self.r["symbols"]:
            self.assertTrue(REQUIRED <= s.keys(), s)

    def test_known_symbols_and_lines(self):
        g = self.by["sample_pkg.core.Greeter"]
        self.assertEqual((g["kind"], g["line_start"], g["line_end"]), ("class", 13, 23))
        m = self.by["sample_pkg.core.Greeter.greet"]
        self.assertEqual((m["kind"], m["parent_id"]), ("method", "sample_pkg.core.Greeter"))
        self.assertIn("name: str", m["signature"])
        self.assertTrue(self.by["sample_pkg.core.Greeter.greet_later"]["is_async"])
        self.assertEqual(self.by["sample_pkg.core.add"]["kind"], "function")
        self.assertEqual(self.by["sample_pkg.core.LIMIT"]["kind"], "variable")
        self.assertEqual(self.by["sample_pkg.core"]["parent_id"], "sample_pkg")
        self.assertEqual(self.by["sample_pkg"]["kind"], "package")

    def test_conditional_lowers_confidence(self):
        p = self.by["sample_pkg.core.platform_only"]
        self.assertTrue(p["conditional"])
        self.assertLess(p["confidence"], 1.0)

    def test_imports(self):
        mod = next(m for m in self.r["modules"] if m["name"] == "sample_pkg.core")
        names = {(i["module"], i["conditional"]) for i in mod["imports"]}
        self.assertIn(("os", False), names)
        self.assertIn(("json", True), names)

    def test_parse_error_is_recorded_not_raised(self):
        mod = next(m for m in self.r["modules"] if m["name"] == "sample_pkg.broken")
        self.assertIn("SyntaxError", mod["parse_error"])

    def test_deterministic(self):
        self.assertEqual(json.dumps(self.r), json.dumps(explore("sample_pkg", FIX, origin="fixture")))

    def test_ids_unique(self):
        ids = [s["symbol_id"] for s in self.r["symbols"]]
        self.assertEqual(len(ids), len(set(ids)))

    def test_read_source(self):
        src = read_source(self.r, "sample_pkg.core.add")
        self.assertTrue(src["lines"][0].startswith("def add"))


class LoopBodyTests(unittest.TestCase):
    """Hito 0.1 · las definiciones dentro de bucles y match no deben perderse."""

    @classmethod
    def setUpClass(cls):
        cls.r = explore("loop_pkg", FIX, origin="fixture")
        cls.by = {s["qualified_name"]: s for s in cls.r["symbols"]}

    def test_for_while_and_match_are_visited(self):
        for qn, kind in (("loop_pkg.inside_for", "function"),
                         ("loop_pkg.LOOP_CONST", "variable"),
                         ("loop_pkg.inside_while", "function"),
                         ("loop_pkg.inside_match", "function"),
                         ("loop_pkg.Box.inside_class_for", "method")):
            self.assertIn(qn, self.by, f"falta {qn}")
            self.assertEqual(self.by[qn]["kind"], kind, qn)

    def test_loop_bodies_lower_confidence(self):
        for qn in ("loop_pkg.inside_for", "loop_pkg.inside_while", "loop_pkg.inside_match"):
            self.assertTrue(self.by[qn]["conditional"], qn)
            self.assertLess(self.by[qn]["confidence"], 1.0, qn)
        self.assertFalse(self.by["loop_pkg.visible_top"]["conditional"])


class StdlibTests(unittest.TestCase):
    def test_json_and_pathlib(self):
        for name in ("json", "pathlib", "os"):
            r = explore_stdlib(name)
            self.assertGreater(r["stats"]["symbols"], 10, name)
        ids = {s["symbol_id"] for s in explore_stdlib("json")["symbols"]}
        self.assertIn("json.decoder.JSONDecoder", ids)

    def test_rejects_bad_targets(self):
        for bad in ("../etc/passwd", "requests", "sys", "os; rm", ""):
            with self.assertRaises(TargetError):
                locate_stdlib(bad)

    def test_does_not_import_target(self):
        before = set(sys.modules)
        explore_stdlib("zipfile")
        self.assertNotIn("zipfile", set(sys.modules) - before)


class CliTests(unittest.TestCase):
    def run_cli(self, *args):
        root = Path(__file__).resolve().parent.parent
        return subprocess.run([sys.executable, "main.py", *args], cwd=root, capture_output=True, text=True)

    def test_explore_outputs_json(self):
        p = self.run_cli("explore", "json", "--compact")
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(json.loads(p.stdout)["target"]["name"], "json")

    def test_disallowed_target(self):
        self.assertEqual(self.run_cli("explore", "sys").returncode, 2)


if __name__ == "__main__":
    unittest.main()
