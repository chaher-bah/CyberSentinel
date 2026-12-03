import json
import tempfile
import unittest
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
from cybersentinel.app import create_app, LAB_PASSWORD, LAB_USERNAME
from cybersentinel.client import run_scenario


class BaselineTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.now = 1000.0
        self.database = Path(self.temp.name) / "test.sqlite3"
        self.app = create_app(self.database, clock=lambda: self.now)
        self.app.testing = True
        self.client = self.app.test_client()

    def login(self, password="incorrect", client=None, **kwargs):
        return (client or self.client).post("/login", json={"username": LAB_USERNAME, "password": password}, **kwargs)

    def test_threshold_and_credentials_blocked_after_detection(self):
        self.assertEqual(self.login(LAB_PASSWORD).status_code, 200)
        self.assertEqual([self.login().status_code for _ in range(5)], [401]*5)
        denied = self.login(LAB_PASSWORD)
        self.assertEqual(denied.status_code, 429)
        self.assertEqual(denied.headers["Retry-After"], "30")
        status = self.client.get("/api/status").get_json()
        self.assertEqual(status["counts"]["alert"], 1)
        self.assertEqual(status["counts"]["response_block"], 1)

    def test_monitor_alerts_but_does_not_block(self):
        client = create_app(self.database, mode="monitor", clock=lambda: self.now).test_client()
        for _ in range(6):
            self.assertEqual(self.login(client=client).status_code, 401)
        self.assertEqual(self.login(LAB_PASSWORD, client=client).status_code, 200)
        status = client.get("/api/status").get_json()
        self.assertEqual(status["counts"]["alert"], 1)
        self.assertNotIn("response_block", status["counts"])

    def test_expiry_requires_fresh_failures(self):
        for _ in range(5):
            self.login()
        self.now += 30
        self.assertEqual(self.login(LAB_PASSWORD).status_code, 200)
        self.assertEqual(self.login().status_code, 401)
        self.assertEqual(self.client.get("/api/status").get_json()["active_blocks"], [])

    def test_failures_outside_rolling_window_do_not_accumulate(self):
        for _ in range(4):
            self.login()
        self.now += 61
        self.login()
        status = self.client.get("/api/status").get_json()
        self.assertNotIn("alert", status["counts"])

    def test_headers_cannot_spoof_source_to_bypass_block(self):
        for _ in range(5):
            self.login()
        response = self.login(LAB_PASSWORD, headers={"X-Forwarded-For": "127.0.0.2"})
        self.assertEqual(response.status_code, 429)
        self.assertEqual(self.login(environ_overrides={"REMOTE_ADDR": "192.0.2.5"}).status_code, 403)

    def test_malformed_json_and_cross_origin_are_rejected(self):
        for payload in [[], {}, {"username": [], "password": "x"}, {"username": "x", "password": 3}]:
            self.assertEqual(self.client.post("/login", json=payload).status_code, 400)
        self.assertEqual(self.login(headers={"Origin": "https://example.org"}).status_code, 403)
        self.assertEqual(self.client.post("/login", data="{"*5000, content_type="application/json").status_code, 413)

    def test_passwords_are_not_logged(self):
        self.login("PRIVATE_TEST_PASSWORD")
        events = json.dumps(self.client.get("/api/events").get_json())
        self.assertNotIn("PRIVATE_TEST_PASSWORD", events)
        self.assertNotIn(LAB_PASSWORD, events)

    def test_simulator_limits_are_enforced_before_network_access(self):
        for attempts, delay in [(21, 0.1), (0, 0.1), (6, 0)]:
            with self.assertRaises(ValueError):
                run_scenario(8765, attempts, delay)

    def test_concurrent_attempts_trigger_one_block(self):
        def attempt(_):
            with self.app.test_client() as client:
                return self.login(client=client).status_code
        with ThreadPoolExecutor(max_workers=8) as executor:
            codes = list(executor.map(attempt, range(8)))
        self.assertEqual(codes.count(401), 5)
        self.assertEqual(codes.count(429), 3)
        self.assertEqual(self.client.get("/api/status").get_json()["counts"]["response_block"], 1)


if __name__ == "__main__":
    unittest.main()
