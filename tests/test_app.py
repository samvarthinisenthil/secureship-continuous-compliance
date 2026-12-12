import unittest
from secure_ship import app


class SmokeTests(unittest.TestCase):
    def test_health(self):
        response = app.test_client().get("/healthz")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json, {"status": "ok"})

    def test_missing_route(self):
        self.assertEqual(app.test_client().get("/missing").status_code, 404)
