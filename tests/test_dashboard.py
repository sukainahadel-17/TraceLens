from pathlib import Path
from unittest import TestCase
from tracelens.core import investigate
from tracelens.dashboard import render_dashboard

class DashboardTests(TestCase):
    def test_render_contains_real_sample_results(self):
        sample = Path(__file__).resolve().parents[1] / "samples" / "auth_events.jsonl"
        html = render_dashboard(investigate(sample))
        self.assertIn("192.0.2.15", html)
        self.assertIn("AUTH-001", html)
        self.assertIn("Evidence integrity", html)

    def test_escapes_untrusted_log_values(self):
        report = {
            "evidence": {"filename": "<script>alert(1)</script>", "sha256": "abc"},
            "alerts": [],
            "timeline": [{"timestamp": "2026-01-01", "host": "<img src=x onerror=alert(1)>", "source_ip": "192.0.2.1", "event_type": "login_failed"}],
        }
        html = render_dashboard(report)
        self.assertNotIn("<script>", html)
        self.assertNotIn("<img src=x", html)
        self.assertIn("&lt;script&gt;", html)
