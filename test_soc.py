import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

import soc


class SocTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.db = Path(self.tmp.name, "soc.sqlite")
        self.now = datetime(2026, 12, 16, 12, tzinfo=timezone.utc)

    def stamp(self, age=0):
        return (self.now - timedelta(seconds=age)).isoformat().replace("+00:00", "Z")

    def audit(self, age=0, **changes):
        event = {"time": self.stamp(age), "decision": "allow", "status": 200,
                 "reason": "authorized", "app": "/ledger", "duration_ms": 4}
        event.update(changes)
        return event

    def observation(self, age=0, signal="up", node="R1", detail="GigabitEthernet0/1"):
        return {"time": self.stamp(age), "node": node, "signal": signal, "detail": detail}

    def data(self, *events):
        return b"".join(json.dumps(event).encode() + b"\n" for event in events)

    def send(self, source, batch, *events, now=None):
        return soc.ingest(self.db, source, batch, io.BytesIO(self.data(*events)), now or self.now)

    def snapshot(self, now=None):
        return soc.status(self.db, now or self.now)

    def test_missing_and_read_only_snapshot(self):
        empty = self.snapshot()
        self.assertFalse(self.db.exists())
        self.assertEqual(empty["counts"]["events"], 0)
        self.assertEqual({row["state"] for row in empty["collection"]}, {"missing"})
        self.assertEqual({row["source"] for row in empty["alerts"]}, {"syslog", "monitor"})
        self.send("edge-a", "batch-a", self.audit())
        self.assertEqual(self.db.stat().st_mode & 0o777, 0o600)
        before = self.db.read_bytes()
        self.snapshot()
        self.assertEqual(self.db.read_bytes(), before)

    def test_atomic_rejection_of_malformed_batch(self):
        with self.assertRaises(ValueError):
            self.send("edge-a", "future", self.audit(age=-1))
        self.assertFalse(self.db.exists())
        self.send("edge-a", "seed", self.audit())
        good = self.data(self.audit())
        malformed = [
            b'{"time":"2026-12-16T12:00:00Z","time":"2026-12-16T12:00:00Z",'
            b'"decision":"allow","status":200,"reason":"authorized","app":"/ledger","duration_ms":4}\n',
            self.data(self.audit(status=True)),
            self.data(self.audit(time="2026-12-16T12:00:00+01:00")),
            self.data(self.audit(age=-1)),
            self.data(self.audit(extra="secret")),
            self.data(self.audit(reason="ips_quarantine", decision="deny", status=403)),
            b"x" * 4097,
        ]
        for index, bad in enumerate(malformed):
            with self.subTest(index=index):
                with self.assertRaises((ValueError, TypeError)):
                    soc.ingest(self.db, "edge-a", f"bad-{index}", io.BytesIO(good + bad), self.now)
                self.assertEqual(self.snapshot()["counts"]["events"], 1)
        for event in (self.observation(signal="interface_down", node="<R1>"),
                      self.observation(signal="interface_down", detail="foo<script>"),
                      self.observation(signal="not-a-signal")):
            with self.assertRaises(ValueError):
                self.send("syslog", "bad-observation", event)
        self.assertEqual(self.snapshot()["counts"]["events"], 1)

    def test_idempotent_ids_and_independent_simultaneous_events(self):
        event = self.audit(decision="deny", status=404, reason="path")
        self.assertEqual(self.send("edge-a", "first", event, event)["accepted"], 2)
        self.assertTrue(self.send("edge-a", "first", event, event)["duplicate"])
        self.assertEqual(self.send("edge-a", "second", event)["accepted"], 1)
        with self.assertRaises(ValueError):
            self.send("edge-a", "first", event)
        with self.assertRaises(ValueError):
            self.send("edge-b", "first", event, event)
        result = self.snapshot()
        self.assertEqual(result["counts"]["sources"]["edge-a"], 3)
        self.assertEqual(next(i for i in result["incidents"] if i["type"] == "path_detection")["occurrences"], 3)
        later = self.now + timedelta(seconds=soc.RETENTION + 1)
        self.assertTrue(self.send("edge-a", "first", event, event, now=later)["duplicate"])
        with self.assertRaises(ValueError):
            self.send("edge-a", "new-old-data", event, now=later)

    def test_concurrent_replays_do_not_merge_distinct_batches(self):
        event = self.audit(decision="deny", status=404, reason="path")
        with ThreadPoolExecutor(max_workers=4) as pool:
            futures = [pool.submit(self.send, "edge-a", batch, event) for batch in ("same", "same", "other", "other")]
            outcomes = [future.result() for future in futures]
        self.assertEqual(sorted(result["accepted"] for result in outcomes), [0, 0, 1, 1])
        snapshot = self.snapshot()
        self.assertEqual(snapshot["counts"]["events"], 2)
        self.assertEqual(next(i for i in snapshot["incidents"] if i["type"] == "path_detection")["occurrences"], 2)

    def test_rolling_burst_boundaries_and_late_cross_batch_event(self):
        deny = self.audit(decision="deny", status=403, reason="authorization")
        early = self.audit(age=300, decision="deny", status=403, reason="authorization")
        self.send("edge-a", "first", deny, deny)
        self.send("edge-a", "second", deny, deny)
        self.assertNotIn("deny_burst", {a["type"] for a in self.snapshot()["alerts"]})
        self.send("edge-a", "late", early)
        self.assertIn("deny_burst", {a["type"] for a in self.snapshot()["alerts"]})
        self.assertTrue(self.send("edge-a", "late", early)["duplicate"])
        burst = next(i for i in self.snapshot()["incidents"] if i["type"] == "deny_burst")
        self.assertEqual(burst["occurrences"], 1)

        outside = self.audit(age=301, decision="deny", status=403, reason="authorization")
        self.send("edge-b", "outside", outside)
        self.send("edge-b", "newer", deny, deny, deny, deny)
        self.assertNotIn("edge-b", {i["source"] for i in self.snapshot()["incidents"]
                                     if i["type"] == "deny_burst"})

    def test_nanosecond_window_boundaries(self):
        earlier = self.audit(decision="deny", status=403, reason="authorization",
                             time="2026-12-16T11:55:00.000000001Z")
        boundary = self.audit(decision="deny", status=403, reason="authorization",
                              time="2026-12-16T12:00:00.000000001Z")
        outside = self.audit(decision="deny", status=403, reason="authorization",
                             time="2026-12-16T12:00:00.000000002Z")
        reference = self.now + timedelta(microseconds=1)
        self.send("edge-a", "ns-old-a", earlier, earlier, earlier, earlier, now=reference)
        self.send("edge-a", "ns-outside", outside, now=reference)
        self.send("edge-b", "ns-old-b", earlier, earlier, earlier, earlier, now=reference)
        self.send("edge-b", "ns-boundary", boundary, now=reference)
        bursts = {i["source"] for i in self.snapshot(reference)["incidents"] if i["type"] == "deny_burst"}
        self.assertEqual(bursts, {"edge-b"})

    def test_burst_requires_one_common_window(self):
        def deny(age):
            return self.audit(age=age, decision="deny", status=403, reason="authorization")
        self.send("edge-a", "past", deny(600), deny(600))
        self.send("edge-a", "future", deny(0), deny(0))
        self.send("edge-a", "middle", deny(300))
        self.assertNotIn("deny_burst", {i["type"] for i in self.snapshot()["incidents"]})
        self.send("edge-a", "match", deny(300), deny(300))
        self.assertIn("deny_burst", {i["type"] for i in self.snapshot()["incidents"]})

    def test_sensor_and_correlation_exclude_outside_window(self):
        self.send("syslog", "old-sensor", self.observation(age=301, signal="ips_alert"))
        recent = self.observation(signal="ips_alert")
        self.send("syslog", "recent-sensor", recent, recent, recent)
        self.send("syslog", "old-change", self.observation(age=301, signal="configuration"))
        self.send("edge-a", "deny", self.audit(decision="deny", status=403, reason="authorization"))
        self.assertFalse({"repeated_sensor_alert", "network_app_correlation"} &
                         {i["type"] for i in self.snapshot()["incidents"]})
        self.send("syslog", "boundary-change", self.observation(age=300, signal="routing_change"))
        self.assertIn("network_app_correlation", {i["type"] for i in self.snapshot()["incidents"]})

    def test_sensor_threshold_and_cross_source_correlation(self):
        one = self.observation(age=300, signal="ips_alert", node="R1-branch", detail="Gi0/1")
        recent = self.observation(signal="ips_drop", node="R1-branch", detail="Gi0/1")
        self.send("syslog", "sensor-1", recent, recent, recent)
        self.assertNotIn("repeated_sensor_alert", {i["type"] for i in self.snapshot()["incidents"]})
        self.send("syslog", "sensor-2", one)
        hit = next(i for i in self.snapshot()["incidents"] if i["type"] == "repeated_sensor_alert")
        self.assertEqual(hit["component_id"], soc.component_id("syslog", "R1-branch", "Gi0/1"))
        self.assertNotIn("network_app_correlation", {i["type"] for i in self.snapshot()["incidents"]})
        self.send("syslog", "change", self.observation(age=300, signal="configuration"))
        self.send("edge-b", "app-failure", self.audit(decision="error", status=502, reason="origin_response"))
        kinds = {i["type"] for i in self.snapshot()["incidents"]}
        self.assertTrue({"network_app_correlation", "service_failure"}.issubset(kinds))

    def test_path_quarantine_posture_and_privacy(self):
        self.send("edge-a", "events",
                  self.audit(decision="deny", status=404, reason="path", app="/private?token=hidden"),
                  self.audit(decision="deny", status=429, reason="ips_quarantine", app=""),
                  self.audit(decision="deny", status=403, reason="posture_or_revocation"),
                  self.audit(decision="error", status=502, reason="attacker-secret", app="/secret"))
        self.send("syslog", "private-label",
                  self.observation(signal="ips_alert", node="Secret-Node", detail="Secret-Component"))
        result = self.snapshot()
        kinds = {i["type"] for i in result["incidents"]}
        self.assertTrue({"path_detection", "ips_quarantine", "posture_or_revocation", "service_failure"} <= kinds)
        rendered = json.dumps(result)
        for secret in ("/private", "token=hidden", "attacker-secret", "/secret", "Secret-Node", "Secret-Component"):
            self.assertNotIn(secret, rendered)
        self.assertIn("ledger", rendered)

    def test_stale_missing_recovery_and_late_observations(self):
        self.send("monitor", "down", self.observation(signal="down", node="R1-branch", detail="edge-a"))
        baseline = self.snapshot()
        self.assertEqual(baseline["components"][0]["state"], "down")
        self.assertIn("monitoring_outage", {a["type"] for a in baseline["alerts"]})
        boundary = self.snapshot(self.now + timedelta(seconds=300))
        self.assertEqual(boundary["components"][0]["state"], "down")
        stale = self.snapshot(self.now + timedelta(seconds=300, microseconds=1))
        self.assertEqual(stale["components"][0]["state"], "stale")
        collection = {item["source"]: item for item in stale["collection"]}
        self.assertEqual(collection["monitor"]["state"], "stale")
        self.assertEqual(collection["syslog"]["state"], "missing")
        recovery_time = self.now + timedelta(seconds=301)
        up = self.observation(signal="up", node="R1-branch", detail="edge-a")
        up["time"] = recovery_time.isoformat().replace("+00:00", "Z")
        self.send("monitor", "up", up, now=recovery_time)
        self.send("monitor", "late-down", self.observation(age=1, signal="down", node="R1-branch", detail="edge-a"),
                  now=recovery_time)
        recovered = self.snapshot(recovery_time)
        self.assertEqual(recovered["components"][0]["state"], "up")
        self.assertEqual(next(row for row in recovered["collection"] if row["source"] == "monitor")["state"], "receiving")
        self.assertNotIn("monitoring_outage", {a["type"] for a in recovered["alerts"]})
        self.assertIn("monitoring_outage", {i["type"] for i in recovered["incidents"]})

    def test_latency_and_analyst_history_survive_a_full_monitor_sweep(self):
        self.send("edge-a", "boundary", self.audit(age=301, duration_ms=9000),
                  self.audit(age=300, duration_ms=1999), self.audit(age=2, duration_ms=2000))
        incident = next(i for i in self.snapshot()["incidents"] if i["type"] == "slow_request")
        self.assertEqual(incident["occurrences"], 2)
        soc.transition(self.db, incident["id"], "ack", "analyst", self.now - timedelta(seconds=1))
        self.send("monitor", "sweep", *[self.observation(detail=f"port{i}") for i in range(110)])
        result = self.snapshot()
        self.assertEqual(result["services"], [{"source": "edge-a", "requests": 2, "allowed": 2, "denied": 0,
                                               "errors": 0, "max_duration_ms": 2000}])
        self.assertEqual(result["actions"][0]["action"], "ack")
        self.assertEqual(result["actions"][0]["incident_id"], incident["id"])

    def test_previously_active_service_can_go_silent(self):
        self.send("edge-b", "grant", self.audit())
        alerts = self.snapshot(self.now + timedelta(seconds=301))["alerts"]
        stale = {a["source"] for a in alerts if a["type"] == "collection_stale"}
        self.assertEqual(stale, {"edge-b"})

    def test_transitions_audit_recurrence_and_retention(self):
        path = self.audit(decision="deny", status=404, reason="path")
        self.send("edge-a", "initial", path)
        first = next(i["id"] for i in self.snapshot()["incidents"] if i["type"] == "path_detection")
        with self.assertRaises(ValueError):
            soc.transition(self.db, first, "close", "alice", self.now)
        with self.assertRaises(ValueError):
            soc.transition(self.db, first, "ack", "alice", self.now - timedelta(seconds=1))
        self.assertEqual(soc.transition(self.db, first, "ack", "alice", self.now)["state"], "acknowledged")
        with self.assertRaises(ValueError):
            soc.transition(self.db, first, "ack", "alice", self.now)
        with self.assertRaises(ValueError):
            soc.transition(self.db, first, "close", "alice", self.now - timedelta(seconds=1))
        self.assertEqual(soc.transition(self.db, first, "close", "alice", self.now)["state"], "closed")
        with self.assertRaises(ValueError):
            soc.transition(self.db, first, "close", "alice", self.now)
        self.send("edge-a", "recurrence", path)
        result = self.snapshot()
        self.assertEqual(result["counts"]["incidents"]["open"], 1)
        self.assertEqual(result["counts"]["incidents"]["closed"], 1)
        self.assertEqual({item["action"] for item in result["timeline"] if item["kind"] == "action"}, {"ack", "close"})
        later = self.now + timedelta(seconds=soc.RETENTION + 1)
        fresh = self.audit()
        fresh["time"] = later.isoformat().replace("+00:00", "Z")
        self.send("edge-b", "fresh", fresh, now=later)
        retained = self.snapshot(later)
        self.assertEqual(retained["counts"]["events"], 1)
        self.assertEqual(retained["counts"]["incidents"]["open"], 1)
        self.assertEqual(retained["counts"]["incidents"]["closed"], 0)
        self.assertNotIn("action", {item["kind"] for item in retained["timeline"]})
        self.assertEqual(next(c for c in retained["collection"] if c["source"] == "edge-a")["state"], "stale")

    def test_capacity_rejection_is_atomic(self):
        with patch.object(soc, "MAX_EVENTS", 2):
            self.send("edge-a", "one", self.audit())
            with self.assertRaises(ValueError):
                self.send("edge-a", "overflow", self.audit(), self.audit())
            self.assertEqual(self.snapshot()["counts"]["events"], 1)
            self.assertEqual(self.send("edge-a", "overflow", self.audit())["accepted"], 1)
        with patch.object(soc, "MAX_BATCHES", 2):
            with self.assertRaises(ValueError):
                self.send("edge-b", "third", self.audit())
            self.assertTrue(self.send("edge-a", "overflow", self.audit())["duplicate"])

    def test_component_and_incident_capacity_reject_whole_batch(self):
        with patch.object(soc, "MAX_COMPONENTS", 1):
            with self.assertRaises(ValueError):
                self.send("monitor", "components", self.observation(node="R1"), self.observation(node="R2"))
            self.assertEqual(self.snapshot()["counts"]["events"], 0)
        with patch.object(soc, "MAX_INCIDENTS", 1):
            with self.assertRaises(ValueError):
                self.send("edge-a", "incidents",
                          self.audit(decision="deny", status=404, reason="path"),
                          self.audit(decision="deny", status=429, reason="ips_quarantine"))
            self.assertEqual(self.snapshot()["counts"]["events"], 0)

    def test_unsafe_file_paths(self):
        self.send("edge-a", "seed", self.audit())
        link = self.db.with_name("link")
        link.symlink_to(self.db)
        with self.assertRaises(ValueError):
            soc.status(link, self.now)
        hardlink = self.db.with_name("hardlink")
        os.link(self.db, hardlink)
        with self.assertRaises(ValueError):
            self.snapshot()
        hardlink.unlink()
        self.db.chmod(0o644)
        with self.assertRaises(ValueError):
            self.snapshot()

    def test_cli_json_and_state_changes(self):
        script = str(Path(soc.__file__))
        common = [sys.executable, "-B", script, "--db", str(self.db)]
        event = self.audit(decision="deny", status=404, reason="path")
        event["time"] = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
        result = subprocess.run(common + ["ingest", "--source", "edge-a", "--batch", "cli"],
                                input=self.data(event), capture_output=True, check=True)
        self.assertEqual(json.loads(result.stdout)["accepted"], 1)
        result = subprocess.run(common + ["status"], capture_output=True, check=True)
        incident_id = json.loads(result.stdout)["incidents"][0]["id"]
        for command, state in (("ack", "acknowledged"), ("close", "closed")):
            result = subprocess.run(common + [command, str(incident_id), "--analyst", "analyst-1"],
                                    capture_output=True, check=True)
            self.assertEqual(json.loads(result.stdout)["state"], state)
        result = subprocess.run(common + ["close", str(incident_id), "--analyst", "analyst-1"], capture_output=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(result.stdout)


if __name__ == "__main__":
    unittest.main()
