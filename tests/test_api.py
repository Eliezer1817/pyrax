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

    def post_raw(self, path, body, content_type, origin=None):
        headers = {"Content-Type": content_type}
        if origin:
            headers["Origin"] = origin
        req = urllib.request.Request(self.base + path, data=body.encode(),
                                     headers=headers, method="POST")
        try:
            with urllib.request.urlopen(req) as r:
                return r.status, json.loads(r.read())
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read())

    def test_run_rejects_foreign_origin(self):
        """Una web cualquiera no puede ejecutar código vía POST a 127.0.0.1."""
        body = json.dumps({"target": "json", "code": "m.dumps(1)"})
        self.assertEqual(self.post_raw("/api/run", body, "application/json",
                                       origin="https://evil.example")[0], 403)
        self.assertEqual(self.post_raw("/api/run", body, "application/json",
                                       origin="null")[0], 403)

    def test_run_requires_json_content_type(self):
        """text/plain es petición simple: sin preflight CORS, así que se rechaza."""
        body = json.dumps({"target": "json", "code": "m.dumps(1)"})
        # el Origin ajeno se rechaza antes (403); sin Origin, lo corta el Content-Type
        self.assertIn(self.post_raw("/api/run", body, "text/plain",
                                    origin="https://evil.example")[0], (403, 415))
        self.assertEqual(self.post_raw("/api/run", body, "text/plain")[0], 415)

    def test_run_accepts_same_origin(self):
        body = json.dumps({"target": "json", "code": "m.dumps(1)"})
        c, j = self.post_raw("/api/run", body, "application/json", origin=self.base)
        self.assertEqual(c, 200)
        self.assertTrue(j["ok"])

    def test_samples_endpoint(self):
        c, b = self.get("/api/samples?target=json")
        self.assertEqual(c, 200)
        self.assertTrue(json.loads(b)["samples"])
        self.assertEqual(self.get("/api/samples?target=sys")[0], 400)

    def test_analyze_endpoint(self):
        c, b = self.get("/api/analyze?target=pathlib")
        self.assertEqual(c, 200)
        j = json.loads(b)
        self.assertEqual(j["schema_version"], "0.2")
        self.assertGreater(j["stats"]["functions"], 50)
        self.assertEqual(self.get("/api/analyze?target=sys")[0], 400)
        self.assertEqual(self.get("/api/analyze?target=../x")[0], 400)

    def test_rejection_drains_body(self):
        """Responder 403 sin leer el cuerpo hacía que el cliente recibiera RST."""
        req = urllib.request.Request(
            self.base + "/api/run", data=b'{"target":"json","code":"1"}', method="POST",
            headers={"Content-Type": "text/plain", "Origin": "https://evil.example"})
        with self.assertRaises(urllib.error.HTTPError) as cm:
            urllib.request.urlopen(req)
        self.assertEqual(cm.exception.code, 403)
        self.assertIn("Origen", json.loads(cm.exception.read())["error"])

    def test_overview_endpoint(self):
        c, b = self.get("/api/overview")
        self.assertEqual(c, 200)
        j = json.loads(b)
        self.assertEqual(j["schema_version"], "0.2")
        self.assertEqual(set(j["by_severity"]), {"critico", "alto", "medio", "bajo"})
        self.assertGreater(j["totals"]["functions"], 500)
        self.assertGreater(j["totals"]["findings"], 0)
        self.assertLessEqual(len(j["top"]), 12)
        self.assertEqual(j["totals"]["findings"], sum(j["by_severity"].values()))
        scores = [f["score"] for f in j["top"]]
        self.assertEqual(scores, sorted(scores, reverse=True))

    def test_verify_endpoint(self):
        c, b = self.get("/api/verify?target=zipfile")
        self.assertEqual(c, 200)
        j = json.loads(b)
        self.assertEqual(j["schema_version"], "0.4")
        self.assertEqual([x["target"] for x in j["resultados"]], ["zipfile"])
        self.assertEqual(j["resultados"][0]["veredicto"], "refutado")
        self.assertEqual(self.get("/api/verify?target=sys")[0], 400)

    def test_oracles_endpoint(self):
        c, b = self.get("/api/oracles")
        self.assertEqual(c, 200)
        j = json.loads(b)
        self.assertEqual(j["schema_version"], "0.5")
        self.assertTrue(j["resultados"])

    def test_oracles_solo_filter(self):
        c, b = self.get("/api/oracles?solo=html")
        self.assertEqual(c, 200)
        j = json.loads(b)
        self.assertTrue(all(x["modulo"] == "html" for x in j["resultados"]))

    def test_index_served(self):
        self.assertEqual(self.get("/")[0], 200)


if __name__ == "__main__":
    unittest.main()
