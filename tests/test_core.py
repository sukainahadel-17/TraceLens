from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from tracelens.core import sha256_file, parse_events, investigate, detect_failed_logins

class TraceLensTests(TestCase):
    def test_hash(self):
        with TemporaryDirectory() as directory:
            p = Path(directory) / "abc"
            p.write_bytes(b"abc")
            self.assertEqual(sha256_file(p), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")

    def test_alert(self):
        p = Path(__file__).resolve().parents[1] / "samples" / "auth_events.jsonl"
        result = investigate(p)
        self.assertEqual(result["evidence"]["event_count"], 7)
        self.assertEqual(len(result["alerts"]), 1)

    def test_invalid(self):
        with TemporaryDirectory() as directory:
            p = Path(directory) / "bad.jsonl"
            p.write_text("{}\n")
            with self.assertRaisesRegex(ValueError, "line 1"):
                parse_events(p)

    def test_threshold(self):
        p = Path(__file__).resolve().parents[1] / "samples" / "auth_events.jsonl"
        self.assertEqual(detect_failed_logins(parse_events(p), threshold=10), [])
