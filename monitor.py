"""Import a read-only PT sweep, render the live desk, or replay the recorded SOC exercise."""

import argparse
import hashlib
import io
import json
import sqlite3
import sys
import tempfile
from datetime import datetime, timedelta
from pathlib import Path

import soc
from desk import dashboard
from ops import unique


SENSORS = {"IPS-HQ", "HUB-CHI", "HUB-DAL"}
SENDERS = SENSORS | {"R1", "R2", "R5"}


def inventory(plan):
    """Only names from the locally rendered plan may appear in the desk."""
    components = {(d["name"], "HTTPS") for d in plan["devices"] if d["model"] == "Server-PT"}
    components.add(("SIEM", "SYSLOG"))
    for link in plan["links"]:
        a, b = link["device_a"], link["device_b"]
        components.add((a, f"{link['port_a']} to {b}"))
        if b in ("ISP-A", "ISP-B"):
            components.update(((a, "OSPF 13"), (b, "OSPF 13")))
    return {soc.component_id("monitor", *pair): pair for pair in sorted(components)}


def labels(expected):
    trusted = dict(expected)
    for node in SENDERS:
        for detail in ("configuration", "OSPF 13", "signature 2004"):
            trusted[soc.component_id("syslog", node, detail)] = (node, detail)
    return trusted


def require(condition, message):
    if not condition:
        raise ValueError(message)


def feed(db, source, batch, events, now=None):
    stream = io.BytesIO(b"".join((json.dumps(event, sort_keys=True) + "\n").encode() for event in events))
    return soc.ingest(db, source, batch, stream, now)


def collect(db, expected, sample, now=None):
    stamp = sample["time"]
    observed = sample["monitor"]
    require(len(observed) == len(expected) and {(d, k) for d, k, state in observed if state in ("up", "down")}
            == set(expected.values()), "incomplete or unknown monitor component")
    require(0 <= sample["ignored"] <= sample["inspected"] <= min(200, sample["entries"]) and
            len(sample["syslog"]) + sample["ignored"] == sample["inspected"], "invalid SYSLOG interval")
    for node, detail, signal in sample["syslog"]:
        require(node in SENDERS and signal in soc.NETWORK_SIGNALS and soc.DETAIL_RE.fullmatch(detail) and detail.strip(),
                "invalid network source or signal")
        if signal.startswith("ips_"):
            require(node in SENSORS and signal == "ips_alert" and detail == "signature 2004", "unverified sensor event")
    batch = hashlib.sha256(stamp.encode()).hexdigest()[:32]
    return [feed(db, source, f"pt-{source}-{batch}",
                 ({"time": stamp, "node": node, "detail": detail, "signal": signal}
                  for node, detail, signal in sample[source]), now)
            for source in ("monitor", "syslog") if sample[source]]


def exercise(db, expected, samples, access):
    """Use captured UTC times. Never inject an archive into an operator database or re-date old observations."""
    require(len(samples) >= 3 and samples[0]["inspected"] == 0, "missing initial SYSLOG cursor")
    outage = soc.component_id("monitor", "SIEM", "SYSLOG")
    previous = None
    incident = None
    for sample in samples:
        when = datetime.fromisoformat(sample["time"])
        if previous:
            require(when > datetime.fromisoformat(previous["time"]) and
                    sample["entries"] - previous["entries"] == sample["inspected"], "non-contiguous capture")
        collect(db, expected, sample, when)
        snapshot = soc.status(db, when)
        failed = {c["component_id"] for c in snapshot["components"] if c["state"] != "up"}
        require(not failed or (previous and failed == {outage}), "unexpected fault in collector exercise")
        if failed and incident is None:
            require(any(a["type"] == "monitoring_outage" and a["component_id"] == outage for a in snapshot["alerts"]),
                    "disabled log receiver did not alert")
            incident = next(i["id"] for i in snapshot["incidents"] if i["component_id"] == outage)
            soc.transition(db, incident, "ack", "shift-lead", when)
        previous = sample
    require(incident is not None and not failed and not any(a["component_id"] == outage for a in snapshot["alerts"]),
            "missing receiver shutdown or recovery")
    require(all(r["duplicate"] for r in collect(db, expected, samples[-1], when)), "capture replay duplicated events")
    senders = {name for sample in samples for name, _, signal in sample["syslog"] if signal == "configuration"}
    require(senders == SENDERS, "missing fresh forwarding evidence")
    streams = dict(access["serviceAudits"], **{"edge-a": access["incidentExercise"] + access["ipsExercise"]})
    require(set(streams) == set(soc.GATEWAYS), "missing application source")
    end = max(when, *(datetime.fromisoformat(r["time"]) for events in streams.values() for r in events))
    for name, events in streams.items():
        feed(db, name, "app-" + name, events, end)
    soc.transition(db, incident, "close", "shift-lead", end)
    final = soc.status(db, end)
    require(all(c["state"] == "receiving" for c in final["collection"]) and
            all(c["state"] == "up" for c in final["components"] if c["source"] == "monitor"),
            "expired or incomplete end-of-exercise visibility")
    require({"ips_quarantine", "path_detection", "service_failure", "deny_burst", "posture_or_revocation",
             "network_app_correlation"} <= {a["type"] for a in final["alerts"]}, "missing SOC detections")
    sensors = {soc.component_id("syslog", name, "signature 2004") for name in SENSORS}
    require({a["component_id"] for a in final["alerts"] if a["type"] == "repeated_sensor_alert"} == sensors,
            "missing repeated sensor detection")
    require(any(i["id"] == incident and i["state"] == "closed" for i in final["incidents"]), "incident not closed")
    require([a["action"] for a in reversed(final["actions"]) if a["incident_id"] == incident] == ["ack", "close"],
            "missing analyst history")
    silent = soc.status(db, end + timedelta(seconds=soc.WINDOW + 1))
    require({a["source"] for a in silent["alerts"] if a["type"] == "collection_stale"} == set(soc.SOURCES),
            "lost monitoring was reported healthy")
    return final


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("collect").add_argument("--db", type=Path, required=True)
    report = commands.add_parser("report")
    report.add_argument("--db", type=Path, required=True)
    report.add_argument("--json", action="store_true", help="include trusted local component names and per-service metrics")
    commands.add_parser("replay")
    args = parser.parse_args()
    try:
        expected = inventory(json.loads(Path("build/plan.json").read_text()))
        if args.command == "collect":
            data = sys.stdin.buffer.read(262145)
            require(len(data) <= 262144, "snapshot too large")
            print(json.dumps(collect(args.db, expected, json.loads(data, object_pairs_hook=unique))))
        elif args.command == "report":
            result = soc.status(args.db)
            print(json.dumps(dict(result, inventory=labels(expected))) if args.json else dashboard(result, expected, replay=False))
        else:
            with tempfile.TemporaryDirectory() as temp:
                result = exercise(Path(temp, "replay.db"), expected, json.loads(Path("evidence/telemetry.json").read_text()),
                                  json.loads(Path("evidence/access.json").read_text()))
            Path("build/soc.json").write_text(json.dumps(dict(result, inventory=labels(expected)), indent=2) + "\n")
            Path("build/soc.svg").write_text(dashboard(result, expected, replay=True) + "\n")
            print(f"SOC replay: {result['counts']['events']} events, {len(expected)} components, "
                  f"{len(result['collection'])} feeds. SYSLOG loss, triage, recovery and stale feeds verified.")
    except (OSError, KeyError, TypeError, ValueError, OverflowError, RecursionError, sqlite3.Error) as exc:
        parser.exit(2, f"monitor: {exc}\n")


if __name__ == "__main__":
    main()
