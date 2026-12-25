"""Route integration tests for the VYRO Flask web application (no API, no Jinja2, no SQLite)."""

from __future__ import annotations

import io
import re
import tempfile
import unittest
from pathlib import Path

from backend.app import create_app
from backend.config import Config


class _TestConfig(Config):
    TESTING = True
    SECRET_KEY = "test-only-ephemeral-value"


class VyroRoutesTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        tmp_path = Path(self._tmp.name)

        class LocalTestConfig(_TestConfig):
            MODEL_DIR = tmp_path / "empty_models"
            HISTORY_FILE_PATH = tmp_path / "test_history.json"

        self.app = create_app(LocalTestConfig)
        self.client = self.app.test_client()

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _get_csrf(self, path: str = "/overview") -> str:
        res = self.client.get(path)
        self.assertEqual(res.status_code, 200)
        html_body = res.get_data(as_text=True)
        match = re.search(r'name="csrf_token"\s+value="([^"]+)"', html_body)
        self.assertIsNotNone(match, f"CSRF token missing on {path}")
        return match.group(1)

    def test_all_page_routes_render_html(self) -> None:
        for path in ("/", "/overview", "/traffic", "/evaluation", "/history", "/dataset", "/status"):
            res = self.client.get(path)
            self.assertEqual(res.status_code, 200, f"Route failed: {path}")
            self.assertIn("text/html", res.content_type)

    def test_upload_requires_trained_model_and_redirects(self) -> None:
        csrf = self._get_csrf("/dataset")
        data = {
            "csrf_token": csrf,
            "file": (io.BytesIO(b"Destination Port,Flow Duration\n80,1000\n"), "sample.csv"),
        }
        res = self.client.post("/upload", data=data, content_type="multipart/form-data", follow_redirects=True)
        self.assertEqual(res.status_code, 200)
        body = res.get_data(as_text=True).lower()
        self.assertTrue("missing" in body or "train_lstm.py" in body)

    def test_threshold_form_updates_session(self) -> None:
        csrf = self._get_csrf("/overview")
        res = self.client.post(
            "/threshold",
            data={"csrf_token": csrf, "threshold": "0.62", "next": "/overview"},
            follow_redirects=True,
        )
        self.assertEqual(res.status_code, 200)
        self.assertIn("0.62", res.get_data(as_text=True))

    def test_history_toggle_and_clear_via_form_routes(self) -> None:
        svc = self.app.config["HISTORY_SERVICE"]
        svc.record_batch(
            [
                {
                    "id": "TST-0001",
                    "srcIp": "192.168.10.5",
                    "dstIp": "192.168.10.50",
                    "destinationPort": 80,
                    "protocol": "TCP",
                    "groundTruth": "DDoS",
                    "predictedClass": "DDoS",
                    "anomalyScore": 0.9123,
                    "confidence": 0.96,
                    "severity": "Critical",
                    "isAnomalyPredicted": True,
                    "explanation": "High packet flood deviation.",
                    "featureContributions": [{"feature": "Flow Packets/s", "error": 0.42}],
                }
            ],
            source="unit-test",
        )
        csrf = self._get_csrf("/history")
        rec_id = svc.list_history()["items"][0]["id"]

        res = self.client.post(
            f"/history/{rec_id}/toggle",
            data={"csrf_token": csrf, "acknowledged": "1", "status_back": "open"},
            follow_redirects=True,
        )
        self.assertEqual(res.status_code, 200)
        self.assertEqual(svc.list_history()["openAlerts"], 0)

        res_clear = self.client.post("/history/clear", data={"csrf_token": csrf}, follow_redirects=True)
        self.assertEqual(res_clear.status_code, 200)
        self.assertEqual(svc.list_history()["total"], 0)

    def test_downloads_work(self) -> None:
        res_csv = self.client.get("/download/sample-csv")
        self.assertEqual(res_csv.status_code, 200)
        self.assertIn("text/csv", res_csv.content_type)

        res_flt = self.client.get("/download/filtered-csv")
        self.assertEqual(res_flt.status_code, 200)
        self.assertIn("text/csv", res_flt.content_type)

    def test_post_without_csrf_rejected(self) -> None:
        res = self.client.post("/history/clear", data={})
        self.assertEqual(res.status_code, 400)


if __name__ == "__main__":
    unittest.main()
