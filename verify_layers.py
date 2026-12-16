"""Cross-check saved Packet Tracer observations against this build and current TLS exercise."""

import hashlib
import json
from pathlib import Path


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
    require(learned == expected and len(reopened("switch boundary")) == 6,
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


if __name__ == "__main__":
    network = json.loads(Path("evidence/results.json").read_text())
    for name in ("lab.pkt", "presentation.json", "services.json", "build/plan.json", "build/provisioning.json",
                 "evidence/topology.png", "evidence/access.json"):
        require(network["sha256"][name] == digest(name), f"saved PT evidence does not match {name}")
    verify(network, json.loads(Path("build/access.json").read_text()), json.loads(Path("build/plan.json").read_text()))
    print("OSI 1–7: saved Packet Tracer evidence matches this release; current TLS and authorization tests passed.")
