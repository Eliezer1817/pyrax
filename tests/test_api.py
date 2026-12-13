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

    def test_index_served(self):
        self.assertEqual(self.get("/")[0], 200)


if __name__ == "__main__":
    unittest.main()
