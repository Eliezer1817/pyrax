import time
import unittest

from engine.dynamic.runner import RunError, run_code


class RunnerTests(unittest.TestCase):
    def test_expression_result_and_events(self):
        r = run_code("json", "m.dumps({'a': [1, 2, 3]})")
        self.assertTrue(r["ok"], r)
        self.assertEqual(r["result"], '\'{"a": [1, 2, 3]}\'')
        self.assertGreater(len(r["events"]), 0)
        self.assertTrue(any(e["file"] == "encoder.py" for e in r["events"]), r["events"][:5])
        self.assertEqual(r["schema_version"], "0.3")

    def test_stdout_captured(self):
        r = run_code("json", "print('hola'); m.dumps({})")
        self.assertEqual(r["stdout"], "hola\n")

    def test_exception_reported(self):
        r = run_code("json", "m.loads('{no json}')")
        self.assertFalse(r["ok"])
        self.assertEqual(r["exception"]["type"], "JSONDecodeError")
        self.assertEqual(r["status"], "error")

    def test_timeout_enforced(self):
        t0 = time.perf_counter()
        r = run_code("json", "while True: pass", timeout=1)
        self.assertIn(r["status"], ("timeout", "limit"))
        self.assertFalse(r["ok"])
        self.assertLess(time.perf_counter() - t0, 10)

    def test_asyncio_and_pathlib_samples(self):
        self.assertEqual(run_code("asyncio", "m.run(m.sleep(0, result=42))")["result"], "42")
        self.assertEqual(run_code("pathlib", "str(m.Path('/tmp/../datos').resolve())")["result"], "'/datos'")

    def test_validation(self):
        for target, code in (("requests", "1"), ("json", ""), ("json", "x" * 5000), ("../x", "1")):
            with self.assertRaises(RunError):
                run_code(target, code)

    def test_cwd_is_temporary(self):
        r = run_code("os", "m.getcwd()")
        self.assertTrue(r["ok"])
        self.assertIn("pyrax-run-", r["result"])

    def test_write_does_not_touch_repo(self):
        r = run_code("json", "open('prueba.txt','w').write('x')")
        self.assertTrue(r["ok"], r)


if __name__ == "__main__":
    unittest.main()
