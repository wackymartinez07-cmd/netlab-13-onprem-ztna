"""Local, privacy-preserving event collection and incident tracking."""

import argparse
import fcntl
import hashlib
import json
import os
import re
import sqlite3
import stat
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

from ops import unique


GATEWAYS = ("edge-a", "edge-b", "portal", "origin-ledger", "origin-stock", "origin-console")
SOURCES = GATEWAYS + ("syslog", "monitor")
NETWORK_SIGNALS = frozenset(("interface_down", "interface_up", "configuration", "ips_alert",
                             "ips_drop", "routing_change", "policy_deny"))
WINDOW = 300
RETENTION = 7 * 24 * 60 * 60
MAX_BATCH_EVENTS = 1000
# Seven days of the full 67-component sweep every three minutes, plus application events.
MAX_EVENTS = 300000
MAX_BATCHES = 50000
MAX_INCIDENTS = 2000
MAX_COMPONENTS = 256
RECENT = 100
APP_ID = 1314082627
EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)
TIME_RE = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|\+00:00)\Z", re.ASCII)
NAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,31}\Z", re.ASCII)
DETAIL_RE = re.compile(r"[A-Za-z0-9 ._:/-]{1,64}\Z", re.ASCII)
BATCH_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}\Z", re.ASCII)
APPS = {"/ledger": "ledger", "/stock": "stock", "/console": "console", "/": "portal"}

SCHEMA = """
BEGIN IMMEDIATE;
PRAGMA application_id = 1314082627;
PRAGMA user_version = 1;
CREATE TABLE batches (id_hash TEXT PRIMARY KEY, source TEXT NOT NULL, digest TEXT NOT NULL);
CREATE TABLE events (id INTEGER PRIMARY KEY, time_ns INTEGER NOT NULL, source TEXT NOT NULL,
    signal TEXT NOT NULL, decision TEXT, status INTEGER, app TEXT, component_id TEXT, duration_ms INTEGER);
CREATE INDEX events_time ON events(time_ns);
CREATE INDEX events_source_time ON events(source, time_ns);
CREATE TABLE observations (source TEXT PRIMARY KEY, time_ns INTEGER NOT NULL);
CREATE TABLE components (source TEXT NOT NULL, component_id TEXT NOT NULL, time_ns INTEGER NOT NULL,
    state TEXT NOT NULL, PRIMARY KEY (source, component_id));
CREATE TABLE incidents (id INTEGER PRIMARY KEY AUTOINCREMENT, type TEXT NOT NULL, source TEXT NOT NULL,
    component_id TEXT, state TEXT NOT NULL, first_ns INTEGER NOT NULL, last_ns INTEGER NOT NULL,
    occurrences INTEGER NOT NULL, closed_ns INTEGER);
CREATE INDEX active_incidents ON incidents(type, source, component_id, state);
CREATE TABLE actions (id INTEGER PRIMARY KEY, incident_id INTEGER NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
    time_ns INTEGER NOT NULL, action TEXT NOT NULL, analyst TEXT NOT NULL);
COMMIT;
"""


def _nanos(value):
    if not isinstance(value, datetime) or value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("reference time must be timezone-aware")
    delta = value.astimezone(timezone.utc) - EPOCH
    result = (delta.days * 86400 + delta.seconds) * 1_000_000_000 + delta.microseconds * 1000
    if not -(2**63) <= result < 2**63:
        raise ValueError("time outside supported range")
    return result


def _now(value):
    return _nanos(datetime.now(timezone.utc) if value is None else value)


def _timestamp(value):
    if value is None:
        return None
    seconds, fraction = divmod(value, 1_000_000_000)
    base = (EPOCH + timedelta(seconds=seconds)).isoformat(timespec="seconds").removesuffix("+00:00")
    return f"{base}.{fraction:09d}Z"


def _parse_time(value):
    if not isinstance(value, str) or not TIME_RE.fullmatch(value):
        raise ValueError("invalid UTC event time")
    result = _nanos(datetime.fromisoformat(value.replace("Z", "+00:00")))
    fraction = re.search(r"\.(\d+)(?:Z|\+00:00)$", value)
    if fraction:
        result += int(fraction.group(1).ljust(9, "0")) % 1000
    if result >= 2**63:
        raise ValueError("time outside supported range")
    return result


def component_id(source, node, detail):
    """Return an opaque, deterministic label for a trusted topology lookup."""
    value = "\0".join((source, node, detail)).encode("ascii")
    return "cmp-" + hashlib.sha256(value).hexdigest()[:16]


def _database_path(path):
    raw = os.fspath(path)
    if not raw or "\x00" in raw or ".." in Path(raw).parts:
        raise ValueError("unsafe database path")
    path = Path(os.path.abspath(raw))
    if not path.name:
        raise ValueError("unsafe database path")
    owners = (0, os.geteuid())
    for directory in reversed((path.parent, *path.parent.parents)):
        info = directory.lstat()
        sticky_root = info.st_uid == 0 and bool(info.st_mode & stat.S_ISVTX)
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid not in owners
                or (info.st_mode & 0o022 and not sticky_root)):
            raise ValueError("unsafe database directory")
    return path


def _check_file(path, writable):
    info = path.lstat()
    required = 0o600 if writable else 0o400
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_nlink != 1
            or info.st_mode & 0o177 or info.st_mode & required != required):
        raise ValueError("unsafe database file")


def _connect(path, writable=False, create=False):
    path = _database_path(path)
    parent = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    conn = None
    created = False
    try:
        fcntl.flock(parent, fcntl.LOCK_EX if writable else fcntl.LOCK_SH)
        try:
            _check_file(path, writable)
        except FileNotFoundError:
            if not create:
                return None
            fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            try:
                os.fchmod(fd, 0o600)
            finally:
                os.close(fd)
            created = True
        conn = sqlite3.connect(path.as_uri() + ("?mode=rw" if writable else "?mode=ro"),
                               uri=True, isolation_level=None, timeout=5)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        if writable:
            conn.execute("PRAGMA max_page_count = 32768")
        if created:
            conn.executescript(SCHEMA)
        elif (conn.execute("PRAGMA application_id").fetchone()[0] != APP_ID
              or conn.execute("PRAGMA user_version").fetchone()[0] != 1):
            raise ValueError("not a SOC database")
        return conn
    except BaseException:
        if conn is not None:
            conn.close()
        if created:
            path.unlink(missing_ok=True)
        raise
    finally:
        os.close(parent)


def _event(line, source):
    event = json.loads(line, object_pairs_hook=unique,
                       parse_constant=lambda _: (_ for _ in ()).throw(ValueError("invalid JSON")))
    if not isinstance(event, dict):
        raise ValueError("invalid event")
    if source in GATEWAYS:
        if set(event) != {"time", "decision", "status", "reason", "app", "duration_ms"}:
            raise ValueError("invalid audit shape")
        decision, code, duration = event["decision"], event["status"], event["duration_ms"]
        reason, app = event["reason"], event["app"]
        if (not isinstance(decision, str) or type(code) is not int
                or {"allow": 2, "deny": 4, "error": 5}.get(decision) != code // 100
                or type(duration) is not int or not 0 <= duration <= 2**63 - 1
                or not isinstance(reason, str) or not 1 <= len(reason) <= 256
                or not isinstance(app, str) or len(app) > 1024):
            raise ValueError("invalid audit values")
        if reason == "ips_quarantine" and (decision != "deny" or code != 429):
            raise ValueError("invalid quarantine decision")
        if reason in ("path", "posture_or_revocation") and decision != "deny":
            raise ValueError("invalid denial")
        signal = ({"path": "path", "ips_quarantine": "ips_quarantine",
                   "posture_or_revocation": "posture_or_revocation"}.get(reason)
                  or ("service_error" if decision == "error" else decision))
        normalized = (signal, decision, code, APPS.get(app), None, duration)
    else:
        if set(event) != {"time", "node", "signal", "detail"}:
            raise ValueError("invalid observation shape")
        node, signal, detail = event["node"], event["signal"], event["detail"]
        if (not isinstance(node, str) or not NAME_RE.fullmatch(node)
                or not isinstance(detail, str) or not DETAIL_RE.fullmatch(detail) or not detail.strip()
                or not isinstance(signal, str)
                or signal not in (NETWORK_SIGNALS if source == "syslog" else ("up", "down"))):
            raise ValueError("invalid observation values")
        normalized = (signal, None, None, None, component_id(source, node, detail), None)
    return (_parse_time(event["time"]), source, *normalized)


def _batch(stream, source):
    digest = hashlib.sha256()
    events = []
    while True:
        line = stream.readline(4097)
        if not line:
            break
        if not isinstance(line, bytes) or len(line) > 4096 or len(events) >= MAX_BATCH_EVENTS:
            raise ValueError("invalid batch size")
        digest.update(line)
        events.append(_event(line, source))
    if not events:
        raise ValueError("empty batch")
    events.sort(key=lambda event: event[0])
    return digest.hexdigest(), events


def _raise_incident(conn, kind, source, component, when):
    row = conn.execute("SELECT id FROM incidents WHERE type=? AND source=? AND component_id IS ? "
                       "AND state != 'closed'", (kind, source, component)).fetchone()
    if row:
        conn.execute("UPDATE incidents SET first_ns=MIN(first_ns, ?), last_ns=MAX(last_ns, ?), "
                     "occurrences=occurrences+1 WHERE id=?", (when, when, row["id"]))
    else:
        conn.execute("INSERT INTO incidents(type,source,component_id,state,first_ns,last_ns,occurrences) "
                     "VALUES(?,?,?,'open',?,?,1)", (kind, source, component, when, when))


def _threshold(conn, event_id, when, source, count, component=None):
    condition = ("decision='deny'" if component is None else
                 "component_id=? AND signal IN ('ips_alert','ips_drop')")
    params = (source, when - WINDOW * 1_000_000_000, when + WINDOW * 1_000_000_000)
    if component is not None:
        params += (component,)
    query = "SELECT id,time_ns FROM events WHERE source=? AND time_ns BETWEEN ? AND ? AND " + condition
    previous = conn.execute(query + " AND (time_ns < ? OR (time_ns = ? AND id < ?)) "
                            "ORDER BY time_ns DESC,id DESC LIMIT ?",
                            (*params, when, when, event_id, count - 1)).fetchall()
    following = conn.execute(query + " AND (time_ns > ? OR (time_ns = ? AND id > ?)) "
                             "ORDER BY time_ns,id LIMIT ?",
                             (*params, when, when, event_id, count - 1)).fetchall()
    rows = list(reversed(previous)) + [{"id": event_id, "time_ns": when}] + following
    position = len(previous)
    left = 0
    for right, row in enumerate(rows):
        while row["time_ns"] - rows[left]["time_ns"] > WINDOW * 1_000_000_000:
            left += 1
        if right - left + 1 >= count and left <= position <= right:
            return row["time_ns"]
    return None


def _detect(conn, event_id, event):
    when, source, signal, decision, _, _, component, duration = event
    low, high = when - WINDOW * 1_000_000_000, when + WINDOW * 1_000_000_000
    kinds = []
    if source in GATEWAYS:
        if duration >= 2000:
            kinds.append(("slow_request", source, None, when))
        if decision == "deny":
            burst = _threshold(conn, event_id, when, source, 5)
            if burst is not None:
                kinds.append(("deny_burst", source, None, burst))
        if signal in ("path", "ips_quarantine", "posture_or_revocation", "service_error"):
            kinds.append(({"path": "path_detection", "ips_quarantine": "ips_quarantine",
                           "posture_or_revocation": "posture_or_revocation", "service_error": "service_failure"}[signal],
                          source, None, when))
        if decision in ("deny", "error"):
            match = conn.execute("SELECT MAX(time_ns) FROM events WHERE source='syslog' "
                                 "AND signal IN ('configuration','routing_change') "
                                 "AND time_ns BETWEEN ? AND ?", (low, high)).fetchone()[0]
            if match is not None:
                kinds.append(("network_app_correlation", "cross-source", None, max(when, match)))
    elif source == "syslog":
        if signal == "interface_down":
            kinds.append(("network_outage", source, component, when))
        if signal in ("ips_alert", "ips_drop"):
            repeated = _threshold(conn, event_id, when, source, 4, component)
            if repeated is not None:
                kinds.append(("repeated_sensor_alert", source, component, repeated))
        if signal in ("configuration", "routing_change"):
            match = conn.execute("SELECT MAX(time_ns) FROM events WHERE decision IN ('deny','error') "
                                 "AND time_ns BETWEEN ? AND ?", (low, high)).fetchone()[0]
            if match is not None:
                kinds.append(("network_app_correlation", "cross-source", None, max(when, match)))
    elif signal == "down":
        kinds.append(("monitoring_outage", source, component, when))
    for args in kinds:
        _raise_incident(conn, *args)


def ingest(db_path, source, batch, stream, now=None):
    """Atomically ingest one trusted binary NDJSON stream; replay is idempotent."""
    if source not in SOURCES or not isinstance(batch, str) or not BATCH_RE.fullmatch(batch):
        raise ValueError("invalid source or batch")
    now_ns = _now(now)
    digest, events = _batch(stream, source)
    batch_hash = hashlib.sha256(batch.encode("ascii")).hexdigest()
    cutoff = now_ns - RETENTION * 1_000_000_000
    within_retention = all(cutoff <= event[0] <= now_ns for event in events)
    conn = _connect(db_path, writable=True, create=within_retention)
    if conn is None:
        raise ValueError("event outside retention window")
    try:
        conn.execute("BEGIN IMMEDIATE")
        old = conn.execute("SELECT source,digest FROM batches WHERE id_hash=?", (batch_hash,)).fetchone()
        if old:
            if old["source"] != source or old["digest"] != digest:
                raise ValueError("batch ID already used for different input")
            conn.execute("COMMIT")
            return {"source": source, "accepted": 0, "duplicate": True}
        if not within_retention:
            raise ValueError("event outside retention window")
        conn.execute("DELETE FROM events WHERE time_ns < ?", (cutoff,))
        conn.execute("DELETE FROM incidents WHERE state='closed' AND closed_ns < ?", (cutoff,))
        if (conn.execute("SELECT COUNT(*) FROM batches").fetchone()[0] >= MAX_BATCHES
                or conn.execute("SELECT COUNT(*) FROM events").fetchone()[0] + len(events) > MAX_EVENTS):
            raise ValueError("storage capacity reached")
        conn.execute("INSERT INTO batches(id_hash,source,digest) VALUES(?,?,?)", (batch_hash, source, digest))
        for event in events:
            when, event_source, signal, _, _, _, component, _ = event
            event_id = conn.execute("INSERT INTO events(time_ns,source,signal,decision,status,app,component_id,duration_ms) "
                                    "VALUES(?,?,?,?,?,?,?,?)", event).lastrowid
            conn.execute("INSERT INTO observations(source,time_ns) VALUES(?,?) ON CONFLICT(source) "
                         "DO UPDATE SET time_ns=MAX(time_ns,excluded.time_ns)", (event_source, when))
            state = ({"up": "up", "down": "down"}.get(signal) if event_source == "monitor" else
                     {"interface_up": "up", "interface_down": "down"}.get(signal))
            if state:
                conn.execute("INSERT INTO components(source,component_id,time_ns,state) VALUES(?,?,?,?) "
                             "ON CONFLICT(source,component_id) DO UPDATE SET time_ns=excluded.time_ns, "
                             "state=excluded.state WHERE excluded.time_ns >= components.time_ns",
                             (event_source, component, when, state))
            _detect(conn, event_id, event)
        if (conn.execute("SELECT COUNT(*) FROM components").fetchone()[0] > MAX_COMPONENTS
                or conn.execute("SELECT COUNT(*) FROM incidents").fetchone()[0] > MAX_INCIDENTS):
            raise ValueError("storage capacity reached")
        conn.execute("COMMIT")
        return {"source": source, "accepted": len(events), "duplicate": False}
    except BaseException:
        if conn.in_transaction:
            conn.execute("ROLLBACK")
        raise
    finally:
        conn.close()


def transition(db_path, incident_id, action, analyst, now=None):
    """Acknowledge an open incident or close an acknowledged one."""
    if (type(incident_id) is not int or incident_id <= 0 or action not in ("ack", "close")
            or not isinstance(analyst, str) or not NAME_RE.fullmatch(analyst)):
        raise ValueError("invalid transition")
    now_ns = _now(now)
    conn = _connect(db_path, writable=True)
    if conn is None:
        raise ValueError("incident not found")
    try:
        conn.execute("BEGIN IMMEDIATE")
        previous, target = (("open", "acknowledged") if action == "ack" else ("acknowledged", "closed"))
        result = conn.execute("UPDATE incidents SET state=?, closed_ns=? WHERE id=? AND state=? AND last_ns <= ? "
                              "AND NOT EXISTS (SELECT 1 FROM actions WHERE incident_id=incidents.id AND time_ns > ?)",
                              (target, now_ns if action == "close" else None, incident_id, previous, now_ns, now_ns))
        if result.rowcount != 1:
            raise ValueError("invalid incident state")
        conn.execute("INSERT INTO actions(incident_id,time_ns,action,analyst) VALUES(?,?,?,?)",
                     (incident_id, now_ns, action, analyst))
        conn.execute("COMMIT")
        return {"id": incident_id, "state": target, "action": action, "time": _timestamp(now_ns)}
    except BaseException:
        if conn.in_transaction:
            conn.execute("ROLLBACK")
        raise
    finally:
        conn.close()


def status(db_path, now=None):
    """Read a bounded snapshot without creating or modifying the database."""
    now_ns = _now(now)
    cutoff = now_ns - RETENTION * 1_000_000_000
    counts = {"events": 0, "sources": {source: 0 for source in SOURCES},
              "incidents": {state: 0 for state in ("open", "acknowledged", "closed")}}
    observations, components, incidents, timeline, actions, services = {}, [], [], [], [], []
    conn = _connect(db_path)
    if conn is not None:
        try:
            conn.execute("BEGIN")
            for row in conn.execute("SELECT source,COUNT(*) AS n FROM events WHERE time_ns BETWEEN ? AND ? "
                                    "GROUP BY source", (cutoff, now_ns)):
                counts["sources"][row["source"]] = row["n"]
                counts["events"] += row["n"]
            for row in conn.execute("SELECT source,COUNT(*) AS requests,SUM(decision='allow') AS allowed,"
                                    "SUM(decision='deny') AS denied,SUM(decision='error') AS errors,"
                                    "MAX(duration_ms) AS max_duration_ms FROM events WHERE duration_ms IS NOT NULL "
                                    "AND time_ns BETWEEN ? AND ? GROUP BY source ORDER BY source",
                                    (now_ns - WINDOW * 1_000_000_000, now_ns)):
                services.append(dict(row))
            for row in conn.execute("SELECT state,COUNT(*) AS n FROM incidents GROUP BY state"):
                counts["incidents"][row["state"]] = row["n"]
            observations = {row["source"]: row["time_ns"] for row in
                            conn.execute("SELECT source,time_ns FROM observations WHERE time_ns <= ?", (now_ns,))}
            for row in conn.execute("SELECT * FROM components WHERE time_ns <= ? ORDER BY source,component_id",
                                    (now_ns,)):
                age = (now_ns - row["time_ns"]) // 1_000_000_000
                components.append({"source": row["source"], "component_id": row["component_id"],
                                   "state": "stale" if now_ns - row["time_ns"] > WINDOW * 1_000_000_000 else row["state"],
                                   "last_observed": _timestamp(row["time_ns"]), "age_seconds": age})
            for row in conn.execute("SELECT * FROM incidents ORDER BY CASE state WHEN 'open' THEN 0 "
                                    "WHEN 'acknowledged' THEN 1 ELSE 2 END,last_ns DESC,id DESC LIMIT ?", (RECENT,)):
                incidents.append({"id": row["id"], "type": row["type"], "source": row["source"],
                                  "component_id": row["component_id"], "state": row["state"],
                                  "first_seen": _timestamp(row["first_ns"]), "last_seen": _timestamp(row["last_ns"]),
                                  "occurrences": row["occurrences"]})
            for row in conn.execute("SELECT * FROM events WHERE time_ns BETWEEN ? AND ? "
                                    "ORDER BY time_ns DESC,id DESC LIMIT ?", (cutoff, now_ns, RECENT)):
                timeline.append((row["time_ns"], row["id"], {"kind": "event", "time": _timestamp(row["time_ns"]),
                                 "source": row["source"], "signal": row["signal"], "decision": row["decision"],
                                 "status": row["status"], "app": row["app"], "component_id": row["component_id"],
                                 "duration_ms": row["duration_ms"]}))
            for row in conn.execute("SELECT * FROM actions WHERE time_ns <= ? ORDER BY time_ns DESC,id DESC LIMIT ?",
                                    (now_ns, RECENT)):
                action = {"kind": "action", "time": _timestamp(row["time_ns"]), "incident_id": row["incident_id"],
                          "action": row["action"], "analyst": row["analyst"]}
                actions.append(action)
                timeline.append((row["time_ns"], row["id"], action))
            conn.execute("COMMIT")
        finally:
            conn.close()
    collection = []
    for source in SOURCES:
        last = observations.get(source)
        age = None if last is None else (now_ns - last) // 1_000_000_000
        collection.append({"source": source, "state": "missing" if age is None else
                           "stale" if now_ns - last > WINDOW * 1_000_000_000 else "receiving",
                           "last_observed": _timestamp(last), "age_seconds": age})
    component_states = {(item["source"], item["component_id"]): item["state"] for item in components}
    alerts = []
    for incident in incidents:
        if (incident["state"] != "closed" and _parse_time(incident["last_seen"]) >= now_ns - WINDOW * 1_000_000_000
                and (incident["type"] not in ("monitoring_outage", "network_outage") or
                     component_states.get((incident["source"], incident["component_id"])) == "down")):
            alerts.append({key: incident[key] for key in ("type", "source", "component_id", "last_seen")})
    for item in collection:
        if item["state"] == "stale" or (item["source"] in ("syslog", "monitor") and item["state"] == "missing"):
            alerts.append({"type": "collection_" + item["state"], "source": item["source"],
                           "component_id": None, "last_seen": item["last_observed"]})
    timeline.sort(key=lambda item: (item[0], item[1]), reverse=True)
    return {"as_of": _timestamp(now_ns), "window_seconds": WINDOW, "retention_seconds": RETENTION,
            "counts": counts, "collection": collection, "components": components, "alerts": alerts,
            "services": services, "actions": actions, "incidents": incidents,
            "timeline": [item[2] for item in timeline[:RECENT]]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", type=Path, required=True)
    commands = parser.add_subparsers(dest="command", required=True)
    collect = commands.add_parser("ingest")
    collect.add_argument("--source", required=True)
    collect.add_argument("--batch", required=True)
    commands.add_parser("status")
    for action in ("ack", "close"):
        command = commands.add_parser(action)
        command.add_argument("id", type=int)
        command.add_argument("--analyst", required=True)
    args = parser.parse_args()
    try:
        if args.command == "ingest":
            result = ingest(args.db, args.source, args.batch, sys.stdin.buffer)
        elif args.command == "status":
            result = status(args.db)
        else:
            result = transition(args.db, args.id, args.command, args.analyst)
    except (OSError, ValueError, TypeError, OverflowError, RecursionError, sqlite3.Error):
        parser.exit(2, "soc: operation failed; check input, state, storage and permissions\n")
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
