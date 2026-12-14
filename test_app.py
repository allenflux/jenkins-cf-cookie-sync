"""Offline unit tests for jenkins-cf-cookie-sync."""
import base64
import json
import tempfile
import time
import unittest
from unittest.mock import patch

import app


def make_jwt(exp_ts, email="tester@example.invalid"):
    h = base64.urlsafe_b64encode(json.dumps({"alg": "RS256"}).encode()).decode().rstrip("=")
    p = base64.urlsafe_b64encode(json.dumps({"exp": exp_ts, "email": email}).encode()).decode().rstrip("=")
    return f"{h}.{p}.sig"


class SyncAppTests(unittest.TestCase):
    def test_normalize_cookie(self):
        hdr, jwt = app.normalize_cookie("a.b.c")
        self.assertEqual(hdr, "CF_Authorization=a.b.c")
        self.assertEqual(jwt, "a.b.c")
        hdr2, jwt2 = app.normalize_cookie("Cookie: foo=1; CF_Authorization=x.y.z")
        self.assertEqual(hdr2, "foo=1; CF_Authorization=x.y.z")
        self.assertEqual(jwt2, "x.y.z")
        with self.assertRaises(ValueError):
            app.normalize_cookie("bad\ncookie")

    def test_decode_jwt_exp(self):
        future = int(time.time()) + 7200
        info = app.decode_jwt_exp(make_jwt(future), tz_offset_hours=7)
        self.assertFalse(info["expired"])
        self.assertGreater(info["remaining_hours"], 1.9)
        past = int(time.time()) - 3600
        info_old = app.decode_jwt_exp(make_jwt(past))
        self.assertTrue(info_old["expired"])

    def test_extract_login_url(self):
        line = "A browser window should have opened at the following URL: https://app.example.invalid/cdn-cgi/access/cli?edge_token_transfer=true"
        self.assertEqual(
            app.extract_login_url(line),
            "https://app.example.invalid/cdn-cgi/access/cli?edge_token_transfer=true",
        )

    def test_secret_text_xml_escapes(self):
        xml = app.JenkinsClient.build_secret_text_xml("my-id", "a&b<c>", "desc")
        self.assertIn("<id>my-id</id>", xml)
        self.assertIn("<secret>a&amp;b&lt;c&gt;</secret>", xml)

    def test_sync_service_redacts_secrets_and_alerts_once(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = {
                "DATA_DIR": tmp,
                "TARGET_APP_URL": "https://app.example.invalid",
                "TARGET_PROBE_PATH": "/system_stats",
                "JENKINS_URL": "https://jenkins.example.invalid",
                "JENKINS_USER": "u",
                "JENKINS_PASSWORD": "p",
                "JENKINS_VERIFY_TLS": True,
                "COOKIE_CREDENTIAL_ID": "comfyui-cf-cookie",
                "CF_CLIENT_ID_CREDENTIAL_ID": "cid",
                "CF_CLIENT_SECRET_CREDENTIAL_ID": "csec",
                "WARN_BEFORE_HOURS": 4.0,
                "CHECK_INTERVAL_MINUTES": 30.0,
                "TZ_OFFSET_HOURS": 7.0,
                "ALERT_WEBHOOK_URL": "https://webhook.example.invalid/hook",
                "PUBLIC_PANEL_URL": "https://panel.example.invalid",
            }
            svc = app.SyncService(cfg)
            soon_jwt = make_jwt(int(time.time()) + 3600)
            with patch.object(app, "probe_target_app", return_value={"ok": True, "http_status": 200, "detail": {}}), \
                 patch.object(svc.jenkins, "upsert_secret_text", return_value="updated"):
                res = svc.sync_cookie(soon_jwt, source="unit")
                self.assertEqual(res["action"], "updated")

            # Raw JWT must never appear in public_status()
            pub = json.dumps(svc.public_status())
            self.assertNotIn(soon_jwt, pub)

            # Health check sends expiring_soon alert once (deduplicated on second check)
            with patch.object(app, "probe_target_app", return_value={"ok": True, "http_status": 200, "detail": {}}), \
                 patch.object(app, "send_webhook_alert", return_value=True) as mock_alert:
                svc.run_health_check(send_alerts=True)
                svc.run_health_check(send_alerts=True)
                self.assertEqual(mock_alert.call_count, 1)


if __name__ == "__main__":
    unittest.main()
