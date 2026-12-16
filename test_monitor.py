import json
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

import monitor
import soc
from desk import dashboard


class MonitoringTests(unittest.TestCase):
    def setUp(self):
        workspace = tempfile.TemporaryDirectory()
        self.addCleanup(workspace.cleanup)
        self.db = Path(workspace.name, "events.db")
        self.expected = monitor.inventory(json.loads(Path("build/plan.json").read_text()))
        self.now = datetime(2026, 12, 16, 12, tzinfo=timezone.utc)
        self.poll = {"time": self.now.isoformat(), "entries": 9, "inspected": 4, "ignored": 0,
                     "monitor": [[node, detail, "up"] for node, detail in self.expected.values()],
                     "syslog": [["HUB-CHI", "signature 2004", "ips_alert"]] * 4}

    def send(self):
        return monitor.collect(self.db, self.expected, self.poll, self.now)

    def test_missing_or_duplicate_path_cannot_mask_a_failed_sensor(self):
        self.poll["monitor"][0] = self.poll["monitor"][1]
        with self.assertRaisesRegex(ValueError, "component"):
            self.send()
        self.assertFalse(self.db.exists())

    def test_signature_does_not_prove_a_drop_or_authorize_unknown_senders(self):
        for sensor, signal in (("HUB-CHI", "ips_drop"), ("R1", "ips_alert"), ("PC4", "configuration")):
            self.poll["syslog"][0] = [sensor, "signature 2004", signal]
            with self.assertRaises(ValueError):
                self.send()
        self.assertFalse(self.db.exists())

    def test_missing_events_are_not_passed_off_as_a_complete_interval(self):
        self.poll["inspected"] += 1
        with self.assertRaisesRegex(ValueError, "SYSLOG interval"):
            self.send()

    def test_identical_alerts_preserved_but_replay_is_idempotent(self):
        self.send()
        self.assertTrue(all(row["duplicate"] for row in self.send()))
        snapshot = soc.status(self.db, self.now)
        self.assertEqual(snapshot["counts"]["sources"]["syslog"], 4)
        self.assertEqual([row["type"] for row in snapshot["alerts"]], ["repeated_sensor_alert"])
        self.poll["monitor"][0][2] = "down"
        with self.assertRaisesRegex(ValueError, "batch ID"):
            self.send()

    def test_snapshot_does_not_count_stale_or_missing_paths_as_up(self):
        self.send()
        for when in (self.now, self.now + timedelta(seconds=301)):
            view = dashboard(soc.status(self.db, when), self.expected, replay=False)
            current = len([d for d, v in self.expected.values() if " to " in v])
            good = current if when == self.now else 0
            self.assertIn(f">{good} / {current}</text>", view)
            self.assertIn("HUB-CHI", view)
            self.assertNotIn("RECORDED EXERCISE", view)

    def test_silent_interval_does_not_refresh_the_syslog_clock(self):
        self.send()
        self.now += timedelta(seconds=301)
        self.poll.update(time=self.now.isoformat(), inspected=0, syslog=[])
        self.send()
        sources = {s["source"]: s["state"] for s in soc.status(self.db, self.now)["collection"]}
        self.assertEqual(sources["syslog"], "stale")
        self.assertEqual(sources["monitor"], "receiving")
