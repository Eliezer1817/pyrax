import json
import threading
import unittest
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer

from backend.app import Handler


class ApiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        cls.base = f"http://127.0.0.1:{cls.srv.server_port}"
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()

    def get(self, path):
        try:
            with urllib.request.urlopen(self.base + path) as r:
                return r.status, r.read()
        except urllib.error.HTTPError as e:
            return e.code, e.read()

    def test_endpoints(self):
        self.assertEqual(self.get("/api/health")[0], 200)
        c, b = self.get("/api/targets")
        self.assertIn("asyncio", [t["name"] for t in json.loads(b)["targets"]])
        c, b = self.get("/api/explore?target=json")
        self.assertEqual(c, 200)
        self.assertEqual(json.loads(b)["schema_version"], "0.1")
        c, b = self.get("/api/source?target=json&symbol_id=json.dumps")
        self.assertIn("def dumps", json.loads(b)["lines"][0])

    def test_rejections(self):
        self.assertEqual(self.get("/api/explore?target=sys")[0], 400)
        self.assertEqual(self.get("/api/explore?target=../x")[0], 400)
        self.assertEqual(self.get("/api/nope")[0], 404)
        self.assertEqual(self.get("/../main.py")[0], 404)

    def post(self, path, body):
        req = urllib.request.Request(self.base + path, data=json.dumps(body).encode(),
                                     headers={"Content-Type": "application/json"}, method="POST")
        try:
            with urllib.request.urlopen(req) as r:
                return r.status, json.loads(r.read())
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read())

    def test_run_endpoint(self):
        c, j = self.post("/api/run", {"target": "json", "code": "m.dumps({'a': 1})"})
        self.assertEqual(c, 200)
        self.assertTrue(j["ok"])
        self.assertGreater(len(j["events"]), 0)
        self.assertEqual(self.post("/api/run", {"target": "sys", "code": "1"})[0], 400)
        self.assertEqual(self.post("/api/run", {"target": "json", "code": ""})[0], 400)

    def test_samples_endpoint(self):
        c, b = self.get("/api/samples?target=json")
        self.assertEqual(c, 200)
        self.assertTrue(json.loads(b)["samples"])
        self.assertEqual(self.get("/api/samples?target=sys")[0], 400)

    def test_index_served(self):
        self.assertEqual(self.get("/")[0], 200)


if __name__ == "__main__":
    unittest.main()
