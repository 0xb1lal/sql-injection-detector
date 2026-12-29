"""Endpoint tests.  Run: python -m unittest"""
import os
import tempfile
import unittest

os.environ["SQLI_DB"] = os.path.join(tempfile.mkdtemp(), "test.db")
from app import app  # noqa: E402


class ApiTest(unittest.TestCase):
    def setUp(self):
        self.c = app.test_client()
        self.c.delete("/api/history")

    def analyze(self, q):
        return self.c.post("/api/analyze", json={"query": q}).get_json()

    def test_attacks(self):
        for q in ["' OR '1'='1", "admin'--", "%27%20OR%201%3D1--", "1' UNION SELECT a,b FROM users--"]:
            r = self.analyze(q)
            self.assertTrue(r["is_sqli"], q)
            self.assertGreaterEqual(r["confidence"], 0.5)

    def test_normal(self):
        for q in ["O'Reilly", "I'd like to select a product", "hello world", "50% off", "Black & Decker; update your cart"]:
            r = self.analyze(q)
            self.assertFalse(r["is_sqli"], q)

    def test_rule_layer(self):
        r = self.analyze("1; DROP TABLE users")
        self.assertEqual((r["is_sqli"], r["danger"], r["decided_by"]), (True, "Critical", "rule"))

    def test_quick_check_not_saved(self):
        self.assertTrue(self.c.post("/api/quick-check", json={"query": "1 OR 1=1"}).get_json()["is_sqli"])
        self.assertEqual(self.c.get("/api/history").get_json()["total"], 0)

    def test_history(self):
        for q in ["' OR '1'='1", "hello", "100% cotton"]:
            self.analyze(q)
        get = lambda qs="": [i["query"] for i in self.c.get("/api/history" + qs).get_json()["items"]]
        self.assertEqual(len(get()), 3)
        self.assertEqual(get("?q=HELLO"), ["hello"])
        self.assertEqual(get("?q=%25"), ["100% cotton"])
        self.assertEqual(get("?result=sqli"), ["' OR '1'='1"])
        self.assertEqual(self.c.delete("/api/history").get_json()["deleted"], 3)
        self.assertEqual(get(), [])

    def test_bad_input(self):
        for body in [{}, {"query": "  "}, {"query": 5}, []]:
            self.assertEqual(self.c.post("/api/analyze", json=body).status_code, 400)
        self.assertEqual(self.c.post("/api/analyze", json={"query": "a" * 5001}).status_code, 413)

    def test_models(self):
        d = self.c.get("/api/models").get_json()
        self.assertGreaterEqual(len(d["models"]), 3)
        self.assertIn(d["best"], d["models"])


if __name__ == "__main__":
    unittest.main()
