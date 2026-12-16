import base64
import io
import json
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

from ops import quarantine, summarize


class ContainmentTests(unittest.TestCase):
    def setUp(self):
        root = tempfile.TemporaryDirectory()
        self.addCleanup(root.cleanup)
        self.path = Path(root.name, "devices.json")
        self.thumbs = [base64.urlsafe_b64encode(bytes([i]) * 32).decode().rstrip("=") for i in range(3)]
        self.data = {"updated_at": 1234, "revoked": ["revoked-id"], "devices": [
            {"subject": str(i), "thumbprint": thumb, "compliant": True}
            for i, thumb in enumerate(self.thumbs[:2])]}
        self.path.write_text(json.dumps(self.data))
        self.path.chmod(0o640)

    def test_dry_run_idempotent_and_preserves_neighbors(self):
        before = self.path.read_bytes()
        quarantine(self.path, self.thumbs[0])
        self.assertEqual(before, self.path.read_bytes())
        quarantine(self.path, self.thumbs[0], True)
        self.assertFalse(quarantine(self.path, self.thumbs[0], True)["applied"])
        self.data["devices"][0]["compliant"] = False
        self.assertEqual(self.data, json.loads(self.path.read_bytes()))
        self.assertEqual(self.path.stat().st_mode & 0o777, 0o640)

    def test_quarantine_thumbprint_starting_with_hyphen(self):
        thumb = base64.urlsafe_b64encode(b"\xf8" * 32).decode().rstrip("=")
        self.data["devices"][0]["thumbprint"] = thumb
        self.path.write_text(json.dumps(self.data))
        subprocess.run([sys.executable, "ops.py", "quarantine", "--apply", "--", self.path, thumb],
                       check=True, stdout=subprocess.PIPE)
        self.assertFalse(json.loads(self.path.read_text())["devices"][0]["compliant"])

    def test_unknown_or_ambiguous_is_not_written(self):
        for thumb in (self.thumbs[2], self.thumbs[0]):
            if thumb == self.thumbs[0]:
                self.data["devices"].append(self.data["devices"][0])
                self.path.write_text(json.dumps(self.data))
            before = self.path.read_bytes()
            with self.assertRaises(ValueError):
                quarantine(self.path, thumb, True)
            self.assertEqual(self.path.read_bytes(), before)

    def test_no_link_or_public_file_updates(self):
        link = self.path.with_name("link")
        link.symlink_to(self.path)
        for target in (link, self.path):
            if target == self.path:
                target.chmod(0o644)
            with self.assertRaises(ValueError):
                quarantine(target, self.thumbs[0], True)
        self.assertEqual(self.data, json.loads(self.path.read_text()))


class AnalyticsTests(unittest.TestCase):
    now = 1_800_000_000

    def event(self, age=0, **overrides):
        when = datetime.fromtimestamp(self.now-age, timezone.utc).isoformat()
        return (json.dumps(dict(dict(time=when, decision="allow", status=200,
                                    reason="authorized", app="/ledger", duration_ms=12), **overrides)) + "\n").encode()

    def test_boundary_and_sanitized_alerts(self):
        denied = self.event(300, decision="deny", status=403, reason="posture_or_revocation")
        data = denied * 5 + self.event(301) + self.event(0, decision="error", status=502,
                                                         reason="sensitive-detail", duration_ms=2100)
        result = summarize(io.BytesIO(data), self.now)
        self.assertEqual(result["counts"], {"deny": 5, "error": 1, "posture_or_revocation": 5, "slow": 1})
        self.assertEqual(set(result["alerts"]), {"posture_denial", "deny_burst", "service_failure", "slow_request"})
        self.assertNotIn("sensitive-detail", json.dumps(result))
        self.assertIn("no_recent_decisions", summarize(io.BytesIO(self.event(301)), self.now)["alerts"])
        self.assertFalse(summarize(io.BytesIO(self.event()), self.now)["alerts"])

    def test_reject_malformed_or_future_decisions(self):
        for data in [self.event(-1), self.event(status=403), b"{}", b"{" * 5000, self.event(token="private")]:
            with self.assertRaises(ValueError):
                summarize(io.BytesIO(data), self.now)
