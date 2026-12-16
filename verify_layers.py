"""Cross-check saved Packet Tracer observations against this build and current TLS exercise."""

import hashlib
import json
from pathlib import Path

from monitor import SENDERS, SENSORS, inventory


def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def require(ok, message):
    if not ok:
        raise ValueError(message)


def verify(network, access, plan):
    checks = network["checks"]
    require(checks and all(c["pass"] is True for c in checks), "incomplete network exercise")

    def observations(phase, name):
        return [c for c in checks if c["phase"] == phase and c["name"] == name]

    def reopened(name):
        return observations("reopened", name)

    physical = reopened("unused physical ports")
    # Both router models have three data ports, each switch 24+2, each ASA 8+management.
    capacities = {"router": 3, "switch": 26, "firewall": 9}
    equipment = {d["name"]: capacities[d["category"]] for d in plan["devices"] if d["category"] in capacities}
    connected = {(link[f"device_{s}"], link[f"port_{s}"]): (link[f"device_{t}"], link[f"port_{t}"])
                 for link in plan["links"] for s, t in (("a", "b"), ("b", "a"))}
    spares = sum(equipment.values()) - sum(d in equipment for d, _ in connected)
    require(len(physical) == 1 and physical[0]["actual"]["openSpares"] == [] and
            physical[0]["actual"]["closed"] == spares and observations("isp-a-down", "circuit isolation"),
            "L1: missing port lockdown or physical isolation")
    expected = {(p["switch"], p["port"], p["vlan_id"], *connected[p["switch"], p["port"]])
                for p in plan["access_ports"]}
    learned = {(c["source"], *row) for c in reopened("enrolled access ports")
               if not c["actual"]["mismatches"] and c["actual"]["violationAction"] == "Shutdown"
               for row in c["actual"]["verifiedPeers"]}
    require(learned == expected and {c["source"] for c in reopened("switch boundary")} ==
            {d["name"] for d in plan["devices"] if d["model"] == "2960-24TT"},
            "L2: missing sticky peer, BPDU protection or VLAN boundary")
    peers = {"R3", "R4", "HUB-CHI", "HUB-DAL"}
    for phase, provider in (("reopened", "ISP-A"), ("isp-a-down", "ISP-B"), ("isp-b-down", "ISP-A")):
        traffic = observations(phase, "encrypted site traffic")
        require({c["source"] for c in traffic} == peers and observations(phase, "provider forwarding"),
                f"L3: missing {phase} route or peer")
        for c in traffic:
            data = c["actual"]
            require(data["provider"] == provider and data["ike"] == "QM_IDLE" and data["activeSelectorsMatch"] and
                    data["senderEncrypted"] == data["providerESP"] == data["peerDecrypted"] > 0 and
                    len(data["deltas"]) == 4 and all(count > 0 for _, _, count in data["deltas"]),
                    f"L3: unconfirmed ESP delivery at {c['source']} during {phase}")
    for site in ("chicago", "dallas"):
        retained = observations(site + "-primary-cut", "existing ESP associations retained")
        require(len(retained) == 1 and set(retained[0]["actual"]["sameAssociations"]) == peers,
                f"L3: missing established-tunnel continuity for {site}")
    require({c["source"] for c in observations("both-isps-down", "outage")} >= {"PC5", "PC7", "LT1"} and
            observations("both-isps-down", "no WAN bypass") and observations("carriers-restored", "live ESP forwarding"),
            "L3: missing loss-of-both-carriers or recovery proof")

    def paths(phase):
        return {(c["source"], c["destination"], c["actual"]["url"]) for c in observations(phase, "HTTPS marker")}

    # HSRP can elect the standby while the firewall still forwards to a dead neighbor.
    required = paths("reopened")
    require(len(required) == 27 and observations("core-fault", "gateway takeover") and
            required == paths("baseline") == paths("core-fault") == paths("restored"),
            "L3: not all application paths survived gateway takeover and recovery")
    blocked = reopened("HTTP denied") + reopened("HTTPS denied") + reopened("ICMP denied")
    require(len({(c["name"], c["source"], c["actual"]["addr"]) for c in blocked}) == 56 and
            len({c["source"] for c in reopened("HTTPS only")}) == 6 and
            {c["actual"].get("firewall") for c in blocked} >= {"FW-HQ", "FW-CHI", "FW-DAL"} and
            all(c["actual"]["deniedAfter"] > c["actual"]["deniedBefore"] for c in blocked) and
            {c["source"] for c in reopened("HTTP denied")} >= {"PC5", "PC8", "LT1"},
            "L4: missing permitted TLS path, ASA deny or cleartext rejection")
    components = set(inventory(plan).values())
    for phase, node, restored in (("core-fault", "R1", "restored"),
                                  ("isp-a-down", "ISP-A", "isp-a-down-restored"),
                                  ("isp-b-down", "ISP-B", "isp-b-down-restored")):
        expected_loss = {(d, detail) for d, detail in components if " to " in detail and
                         (d == node or detail.endswith(" to " + node))}
        if node != "R1":
            expected_loss |= {(device, "OSPF 13") for device in {node, "CE-CHI", "CE-DAL", "CE-HQ", "R6"}}
        fault, recovery = (observations(p, "central fault visibility") for p in (phase, restored))
        require(len(fault) == len(recovery) == 1 and
                fault[0]["actual"]["observed"] == recovery[0]["actual"]["observed"] == len(components) and
                {(d, detail) for d, detail, state in fault[0]["actual"]["affected"] if state == "down"} == expected_loss
                and not recovery[0]["actual"]["affected"], f"{phase}: monitoring missed the fault or its recovery")
    require(observations("soc-baseline", "collection gap") and
            observations("soc-reopened", "collector after restart"), "missing SIEM outage or restart evidence")
    for stage in ("soc-baseline", "soc-reopened"):
        denied = observations(stage, "HTTPS denied") + observations(stage, "HTTP denied")
        require({(c["source"], c["destination"]) for c in observations(stage, "HTTPS marker")} ==
                {("SOC", "SIEM"), ("SOC", "NMS")} and
                {c["destination"] for c in observations(stage, "network probe") if c["source"] == "NMS"} ==
                {"SIEM", "SRV1", "SRV2", "SRV3", "SRV4", "SRV5", "SRV6"} and
                {c["source"] for c in observations(stage, "SOC service isolation")} == {"NMS", "SIEM"},
                f"{stage}: incomplete analyst or monitor scope")
        require({(c["source"], c["destination"]) for c in denied if c["name"] == "HTTPS denied"} ==
                {("SOC", "SRV3"), ("SOC", "SRV1"), ("NMS", "SRV3"), ("SIEM", "SRV3"),
                 ("PC1", "SIEM"), ("PC4", "NMS"), ("PC5", "SIEM"), ("PC8", "NMS")} and
                {c["destination"] for c in denied if c["name"] == "HTTP denied" and c["source"] == "SOC"} ==
                {"NMS", "SIEM"} and all(c["actual"]["deniedAfter"] > c["actual"]["deniedBefore"] for c in denied),
                f"{stage}: incomplete SOC isolation proof")
        require({c["source"] for c in observations(stage, "SYSLOG delivery")} == SENDERS,
                f"{stage}: missing central logging source")
        trials = observations(stage, "signature 2004")
        require({c["source"] for c in trials} == SENSORS, f"{stage}: missing IDS or IPS")
        for c in trials:
            block = c["source"] == "IPS-HQ"
            result = c["actual"]
            require(result["action"] == ("AD" if block else "A") and result["freshAlerts"] == result["sent"] == 5
                    and result["received"] == (0 if block else 5), f"{stage}: unverified alert or drop")
    tests = set(access["passedTests"])
    require({"TestSameConnectionReauthorization", "TestSiteAssuranceAgeBoundaries"} <= tests and
            access["sessionExercise"] == {"statuses": [200, 401, 403, 200, 200],
                                           "reused": [False, True, True, True, False]},
            "L5: session authorization or expiry unproven")
    require({"TestProofClientTLSBoundaries", "TestClassifiedReleaseAndContainment",
             "TestLabelBindingAndWorkloadIdentity", "TestMalformedInputDoesNotCreateReport"} <= tests,
            "L6: certificate, data authenticity or schema check missing")
    require({"TestProofRoleResourceNetworkAndHeaders", "TestSiteEvidenceAndBoundaries",
             "TestSiteClaimAndRemoteAssurance", "TestProofLiveDeviceRegistry"} <= tests and
            len(access["authenticatedSites"]) == 9, "L7: missing authorization or device checks")
    require("TestInlineIntrusionPrevention" in tests and
            [r["status"] for r in access["ipsExercise"]] == [200, 404, 404, 404, 404, 404, 429, 200, 429, 200],
            "L7: certificate-scoped prevention and recovery unproven")


if __name__ == "__main__":
    network = json.loads(Path("evidence/results.json").read_text())
    for name in ("lab.pkt", "presentation.json", "services.json", "build/plan.json", "build/provisioning.json",
                 "sensors.js", "collect.js", "evidence/topology.png", "evidence/access.json",
                 "evidence/telemetry.json", "evidence/soc.svg"):
        require(network["sha256"][name] == digest(name), f"saved PT evidence does not match {name}")
    require(digest("build/soc.svg") == digest("evidence/soc.svg"), "published SOC desk does not match replay")
    verify(network, json.loads(Path("build/access.json").read_text()), json.loads(Path("build/plan.json").read_text()))
    print("OSI 1–7: saved Packet Tracer evidence matches this release; current TLS and authorization tests passed.")
