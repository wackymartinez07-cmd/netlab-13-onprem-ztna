"""Summarize the live loopback test run. Fail the release if security signals disappear."""

import io
import json
from datetime import datetime
from pathlib import Path

from ops import summarize


def collect(rows):
    suites, decisions, sites = [], [], []
    sessions, prevention = [], []
    sources = {}
    children = 0
    passed = False
    for row in rows:
        event = json.loads(row)
        name = event.get("Test", "")
        if event["Action"] in ("fail", "skip", "build-fail"):
            raise ValueError("access tests incomplete: " + name)
        if event["Action"] == "pass":
            if not name:
                passed = True
            elif "/" in name:
                children += 1
            else:
                suites.append(name)
        if name == "TestSameConnectionReauthorization" and "session-evidence " in event.get("Output", ""):
            sessions.append(json.loads(event["Output"].split("session-evidence ", 1)[1]))
        if "site-evidence " in event.get("Output", ""):
            observation = json.loads(event["Output"].split("site-evidence ", 1)[1])
            if set(observation) != {"site", "app", "status"} or observation["status"] != 200:
                raise ValueError("bad site evidence")
            sites.append(observation)
        if name == "TestClassifiedReleaseAndContainment" and "decision-evidence " in event.get("Output", ""):
            decisions.append(json.loads(event["Output"].split("decision-evidence ", 1)[1]))
        if name == "TestInlineIntrusionPrevention" and "ips-evidence " in event.get("Output", ""):
            prevention.append(json.loads(event["Output"].split("ips-evidence ", 1)[1]))
        if "source-evidence " in event.get("Output", ""):
            source, line = event["Output"].split("source-evidence ", 1)[1].split(" ", 1)
            sources.setdefault(source, []).append(json.loads(line))
    expected = {(site, app) for site in ("hq", "chicago", "dallas", "remote") for app in ("/ledger", "/stock")}
    expected.add(("hq", "/console"))
    if {(s["site"], s["app"]) for s in sites} != expected:
        raise ValueError("site coverage incomplete or unauthorized grant")
    if sessions != [{"statuses": [200, 401, 403, 200, 200], "reused": [False, True, True, True, False]}]:
        raise ValueError("missing reauthorization and reconnect proof")
    controls = {"TestSameConnectionReauthorization", "TestSiteAssuranceAgeBoundaries", "TestProofClientTLSBoundaries",
                "TestClassifiedReleaseAndContainment", "TestLabelBindingAndWorkloadIdentity", "TestSiteEvidenceAndBoundaries",
                "TestProofRoleResourceNetworkAndHeaders", "TestProofLiveDeviceRegistry", "TestMalformedInputDoesNotCreateReport"}
    controls.update({"TestInlineIntrusionPrevention", "TestIPSIndependentEdges", "TestIPSRequiresCurrentlyVerifiedCertificate",
                     "TestIPSCapacityFailsClosedAndRecovers", "TestPortalLoopbackTLS"})
    if [d["status"] for d in prevention] != [200, 404, 404, 404, 404, 404, 429, 200, 429, 200]:
        raise ValueError("missing detection, isolation or expiry proof")
    if set(sources) != {"edge-b", "portal", "origin-ledger", "origin-stock", "origin-console"} or not all(
            any(r["decision"] == "allow" for r in rows) for rows in sources.values()):
        raise ValueError("missing service telemetry")
    if not controls.issubset(suites):
        raise ValueError(f"missing session, presentation or application controls: {sorted(controls.difference(suites))}")
    if not passed or not decisions:
        raise ValueError("no verified access exercise")
    # Replay at collection time, not at some later operator wall clock.
    end = max(datetime.fromisoformat(d["time"].replace("Z", "+00:00")).timestamp() for d in decisions)
    log = io.BytesIO(b"".join((json.dumps(d) + "\n").encode() for d in decisions))
    analysis = summarize(log, end)
    if not {"deny_burst", "posture_denial", "service_failure"}.issubset(analysis["alerts"]):
        raise ValueError("missing incident detection")
    if decisions[-1]["decision"] != "allow" or not all(
            any(d["app"] == path and d["decision"] == "allow" for d in decisions)
            for path in ("/ledger", "/stock", "/console")):
        raise ValueError("missing application or recovery proof")
    return {
        "scope": "Local TLS clients, gateways and origins with disposable trust roots and signed synthetic access tokens. No external IdP or managed fleet.",
        "passedTests": sorted(suites), "passedSubtests": children,
        "authenticatedSites": sites,
        "sessionExercise": sessions[0],
        "incidentExercise": decisions, "observedAlerts": analysis,
        "ipsExercise": prevention, "serviceAudits": sources,
    }


if __name__ == "__main__":
    with Path("build/gateway-tests.jsonl").open() as stream:
        evidence = collect(stream)
    Path("build/access.json").write_text(json.dumps(evidence, indent=2) + "\n")
    print(f"Passed: {len(evidence['passedTests'])} Go tests, {evidence['passedSubtests']} subtests. "
          f"Observed: {', '.join(evidence['observedAlerts']['alerts'])}.")
