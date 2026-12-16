"""Operator controls. Input is local and trusted; output never includes identity fields."""

import argparse
import base64
import fcntl
import json
import os
import re
import stat
import sys
import tempfile
import time
from collections import Counter
from datetime import datetime
from pathlib import Path


def unique(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate field")
    return result


def quarantine(path, thumbprint, apply=False):
    """Remove authorization, never renew evidence or enroll a device. Writers lock the directory."""
    if not re.fullmatch(r"[A-Za-z0-9_-]{43}", thumbprint) or base64.urlsafe_b64encode(
            base64.urlsafe_b64decode(thumbprint + "=")).decode().rstrip("=") != thumbprint:
        raise ValueError("invalid certificate thumbprint")
    parent = os.open(path.parent, os.O_DIRECTORY | os.O_RDONLY)
    try:
        fcntl.flock(parent, fcntl.LOCK_EX)
        info = path.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o037 or info.st_size > 1 << 20:
            raise ValueError("need a private, bounded device snapshot")
        state = json.loads(path.read_bytes(), object_pairs_hook=unique)
        if not isinstance(state, dict) or set(state) != {"updated_at", "devices", "revoked"}:
            raise ValueError("invalid snapshot")
        rows = [d for d in state["devices"] if d["thumbprint"] == thumbprint]
        if len(rows) != 1 or type(rows[0]["compliant"]) is not bool:
            raise ValueError("need one unambiguous device")
        changed = rows[0]["compliant"]
        if apply and changed:
            rows[0]["compliant"] = False
            data = json.dumps(state, separators=(",", ":"), allow_nan=False).encode()
            if len(data) > 1 << 20:
                raise ValueError("snapshot too large")
            with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as tmp:
                stage = Path(tmp.name)
                try:
                    tmp.write(data)
                    tmp.flush()
                    os.fchown(tmp.fileno(), info.st_uid, info.st_gid)
                    os.fchmod(tmp.fileno(), info.st_mode & 0o640)
                    os.fsync(tmp.fileno())
                    os.replace(stage, path)
                    os.fsync(parent)
                finally:
                    stage.unlink(missing_ok=True)
        return {"action": "quarantine", "applied": apply and changed,
                "previously_compliant": changed, "updated_at": state["updated_at"]}
    finally:
        os.close(parent)


def summarize(stream, now):
    """Reduce a five-minute audit window to counts; do not echo arbitrary log values."""
    counts = Counter()
    while line := stream.readline(4097):
        if len(line) > 4096:
            raise ValueError("oversized log event")
        event = json.loads(line, object_pairs_hook=unique)
        if not isinstance(event, dict) or set(event) != {
                "time", "decision", "status", "reason", "app", "duration_ms"}:
            raise ValueError("invalid audit shape")
        when = datetime.fromisoformat(event["time"].replace("Z", "+00:00"))
        if when.tzinfo is None or when.timestamp() > now:
            raise ValueError("invalid event time")
        decision, status, duration = event["decision"], event["status"], event["duration_ms"]
        if (type(status) is not int or {"allow": 2, "deny": 4, "error": 5}.get(decision) != status // 100
                or type(duration) is not int or duration < 0 or not isinstance(event["reason"], str)
                or not event["reason"] or not isinstance(event["app"], str)):
            raise ValueError("invalid decision")
        if now - when.timestamp() > 300:
            continue
        counts[decision] += 1
        counts["posture_or_revocation"] += event["reason"] == "posture_or_revocation"
        counts["slow"] += duration >= 2000
    alerts = [name for name, raised in (
        ("no_recent_decisions", not counts), ("deny_burst", counts["deny"] >= 5),
        ("posture_denial", counts["posture_or_revocation"] > 0),
        ("service_failure", counts["error"] > 0), ("slow_request", counts["slow"] > 0)) if raised]
    return {"window_seconds": 300, "counts": dict(counts), "alerts": alerts}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="action", required=True)
    commands.add_parser("summarize", help="read newline-delimited access decisions on stdin")
    isolate = commands.add_parser("quarantine", help="preview a single device removal by default")
    isolate.add_argument("snapshot", type=Path)
    isolate.add_argument("thumbprint")
    isolate.add_argument("--apply", action="store_true")
    args = parser.parse_args()
    try:
        if args.action == "summarize":
            result = summarize(sys.stdin.buffer, time.time())
        else:
            result = quarantine(args.snapshot, args.thumbprint, args.apply)
    except (ValueError, KeyError, TypeError, OSError, OverflowError, RecursionError, AttributeError):
        parser.error("operation failed; check the input format, freshness, permissions and target")
    print(json.dumps(result, sort_keys=True))
    return 1 if result.get("alerts") else 0


if __name__ == "__main__":
    sys.exit(main())
