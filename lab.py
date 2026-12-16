"""Render and check this lab offline. No simulator or cloud access."""

import argparse
import json
import os
import re
import subprocess
from ipaddress import IPv4Address, IPv4Interface, IPv4Network
from itertools import combinations
from pathlib import Path

from fabric import fabric, policies
from firewalls import commission
from wan import CARRIERS

BUILD = Path("build")
PLAN = BUILD / "plan.json"
PORTS = {
    "2911": r"GigabitEthernet0/[0-2]",
    "ISR4331": r"GigabitEthernet0/0/[0-2]",
    "5506-X": r"GigabitEthernet1/[1-8]",
    "3560-24PS": r"(?:FastEthernet0/(?:[1-9]|1[0-9]|2[0-4])|GigabitEthernet0/[12])",
    "2960-24TT": r"(?:FastEthernet0/(?:[1-9]|1[0-9]|2[0-4])|GigabitEthernet0/[12])",
    "PC-PT": "FastEthernet0",
    "Laptop-PT": "FastEthernet0",
    "Server-PT": "FastEthernet0",
}


def require(condition, field):
    if not condition:
        raise ValueError(field)


def check_intent(intent):
    site = IPv4Network(intent["site_cidr"])
    private = ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
    require(site.prefixlen == 16 and any(site.subnet_of(IPv4Network(p)) for p in private),
            "site_cidr must be a private /16")
    offices = intent["branches"]
    external = intent["external"]
    require([b["site"] for b in offices] == ["chicago", "dallas"] and
            all(len(b["vlans"]) == 2 for b in offices), "branches: two named sites with two roles each")
    require(len(intent["lan_ids"]) == 9 and len(external["vlans"]) == 3, "lan_ids: bad segment count")
    require(set(intent["soc"]) == {"analyst", "siem", "monitor"}, "soc: need three separate security networks")
    allocation = allocation_for(intent)
    ids = allocation["lan_ids"] + allocation["handoffs"] + allocation["external_vlans"]
    require(all(type(v) is int and 2 <= v <= 99 for v in ids) and
            len(set(ids)) == len(ids), "lan_ids: use distinct VLANs in the range 2-99")
    require(not {71, 72}.intersection(intent["soc"].values()), "soc: reserved inspection ACL number")
    require(IPv4Network(external["workers_cidr"]) == IPv4Network("192.0.2.0/24") and
            IPv4Network(external["published_cidr"]) == IPv4Network("198.51.100.0/24") and
            IPv4Network(external["isp_cidr"]) == IPv4Network("203.0.113.0/24"),
            "external: use only the reserved client, publication and transit ranges")
    carriers = intent["providers"]
    require(tuple(p["name"] for p in carriers) == CARRIERS and
            all(type(p["cost"]) is int for p in carriers) and
            1 <= carriers[0]["cost"] < carriers[1]["cost"] <= 65535,
            "providers: two distinct paths, ISP-A must have lower OSPF cost")
    priority = intent["priorities"]
    require(set(priority) == {"R1", "R2"} and all(type(n) is int for n in priority.values())
            and 1 <= priority["R2"] < priority["R1"] <= 255, "priorities: R1 must be preferred")
    grants = intent["grants"]
    require(len(grants) == 3, "grants: expected one application per trusted network")
    labels = [g[k] for g in grants for k in ("role", "service")] + ["guest", "edge-a", "edge-b", "portal"]
    require(all(isinstance(s, str) and re.fullmatch("[a-z][a-z0-9-]{0,23}", s) for s in labels)
            and len(set(labels)) == len(labels), "grants: ambiguous or invalid role/service")
    require([(g["role"], g["service"]) for g in grants] ==
            [("finance", "ledger"), ("operations", "stock"), ("it-admin", "console")],
            "grants: only the first two named roles may be extended outside HQ")
    require(all(re.fullmatch("[a-z][a-z0-9-]{0,47}", g["classification"]) for g in grants),
            "classification: use a distinct handling label for each service")
    require(len({g["classification"] for g in grants}) == len(grants), "classification: duplicate")
    connectors = intent["connector_uris"]
    require(len(connectors) == len(set(connectors)) == 2 and
            all(re.fullmatch(r"spiffe://[a-z0-9.-]+/edge/[a-z0-9-]+", u) for u in connectors),
            "connector_uris: expected two distinct workload identities")
    identity = intent["identity"]
    require(set(identity) == {"issuer", "audience", "client_id"} and
            all(isinstance(s, str) and s.strip() == s and s for s in identity.values()) and
            identity["issuer"].startswith("https://"), "identity: expected HTTPS issuer, audience and client_id")


def allocation_for(intent):
    external = intent["external"]
    return dict(site_cidr=intent["site_cidr"],
                lan_ids=intent["lan_ids"] + [intent["portal_vlan"]] +
                [v for b in intent["branches"] for v in b["vlans"]] + list(intent["soc"].values()),
                handoffs=[b["handoff"] for b in intent["branches"]] + [external["handoff"]],
                external_vlans=external["vlans"], workers_cidr=external["workers_cidr"],
                isp_cidr=external["isp_cidr"], published_cidr=external["published_cidr"])


def prefixes_for(intent):
    check_intent(intent)
    terraform = ["terraform", "-chdir=ipam"]
    subprocess.run([*terraform, "init", "-backend=false", "-input=false"], check=True)
    allocation = allocation_for(intent)
    result = subprocess.run([*terraform, "console", "-var=intent=" + json.dumps(allocation)],
                            input="jsonencode(local.prefixes)\n",
                            text=True, stdout=subprocess.PIPE, check=True)
    prefixes = json.loads(json.loads(result.stdout))
    sizes = {str(v): size for key, size in (("lan_ids", 24), ("handoffs", 29), ("external_vlans", 26))
             for v in allocation[key]}
    lans = {v: IPv4Network(c) for v, c in prefixes["lan"].items()}
    wan = {k: IPv4Network(c) for k, c in prefixes["wan"].items()}
    require({v: n.prefixlen for v, n in lans.items()} == sizes and len(wan) == 17 and
            prefixes["published"] == allocation["published_cidr"], "prefix inventory or segment size")
    for name, net in wan.items():
        pool = allocation["site_cidr" if name.endswith("_inside") else "isp_cidr"]
        require(net.prefixlen == 30 and net.subnet_of(IPv4Network(pool)), f"wan: invalid circuit {name}")
    nets = [*lans.values(), *wan.values(), IPv4Network(prefixes["published"])]
    for a, b in combinations(nets, 2):
        require(not a.overlaps(b), f"overlapping segments: {a} and {b}")
    return prefixes


def validate_plan(plan, prefixes, intent):
    for key in ("devices", "links", "extra_cli"):
        require(plan.get(key), f"{key}: missing or empty")
    require(not plan.get("errors"), "planner errors")
    devices = {}
    for d in plan["devices"]:
        name = d["name"]
        require(name and name not in devices, f"device name: {name}")
        require(d["model"] in PORTS, f"{name}.model")
        devices[name] = d

    peers = {}
    for link in plan["links"]:
        a, b = [(link[f"device_{s}"], link[f"port_{s}"]) for s in "ab"]
        require(a[0] != b[0], f"self link at {a}")
        for end, peer in ((a, b), (b, a)):
            name, port = end
            require(name in devices, f"link device: {name}")
            require(re.fullmatch(PORTS[devices[name]["model"]], port), f"{name}.port: {port}")
            require(end not in peers, f"{name}.port: {port} reused")
            peers[end] = peer
    require({name for name, _ in peers} == set(devices), "links: unconnected device")

    networks = {IPv4Network(c) for c in [*prefixes["lan"].values(), *prefixes["wan"].values()]}
    addresses = {}
    assigned = {}
    gateways = set()
    for name, d in devices.items():
        if d["model"] != "2960-24TT":
            require(d["interfaces"], f"{name}.interfaces: empty")
        for port, value in d["interfaces"].items():
            require((name, port.split(".")[0]) in peers, f"{name}.interfaces: {port} unlinked")
            addr = IPv4Interface(value)
            require(addr.ip not in addresses, f"{name}.interfaces: duplicate IP {addr.ip}")
            require(addr.network in networks and addr.ip not in
                    (addr.network.network_address, addr.network.broadcast_address),
                    f"{name}.interfaces: bad network or host {addr}")
            addresses[addr.ip] = name
            assigned[name, port] = addr
            if d["model"] in ("2911", "ISR4331", "3560-24PS", "5506-X"):
                gateways.add(addr.ip)
    require({a.network for a in assigned.values()} == networks, "interfaces: missing segment")

    for name, lines in plan["extra_cli"].items():
        require(name in devices and devices[name]["model"] in ("2911", "ISR4331", "3560-24PS", "2960-24TT"),
                f"extra_cli: unknown target {name}")
        require(isinstance(lines, list) and lines, f"{name}.extra_cli: empty")
        for line in lines:
            require(isinstance(line, str) and line.strip() and line.splitlines() == [line],
                    f"{name}.extra_cli: expected one IOS command per item")
    expected = fabric(intent, prefixes)
    zones = expected["zones"]
    require(devices.keys() == expected["nodes"].keys(), "inventory: unexpected devices")
    require(plan["extra_cli"] == expected["commands"], "policy: ACL, IPsec, OSPF, HSRP, NAT or hardening drift")
    require(plan["vlans"] == [dict(vlan_id=z["id"], name=z["label"], subnet=z["cidr"]) for z in zones],
            "vlans: inconsistent segmentation")
    require(len(plan["access_ports"]) == len(expected["access"]), "access ports: unexpected number")
    require(plan["trunks"] == expected["trunks"], "trunks: unexpected network or attachment")
    require(plan["subinterfaces"] == expected["subs"], "subinterfaces: wrong VLAN, address or router")
    for name, node in expected["nodes"].items():
        require(devices[name]["model"] == node["model"] and devices[name]["interfaces"] == node["interfaces"],
                f"{name}.interfaces: invalid assignment")
    for z in zones:
        name = z["device"]
        d = devices[name]
        gateway = IPv4Address(z["gateway"])
        if z["switch"] in ("SW1", "SW2", "SW3"):
            require(gateway not in addresses, f"HSRP gateway: {gateway}")
            gateways.add(gateway)
        require(peers.get((z["switch"], z["port"])) == (name, z["peer"]) and
                dict(switch=z["switch"], port=z["port"], vlan_id=z["id"]) in plan["access_ports"],
                f"{name}.vlan: wrong access port")
        if z["kind"] == "handoff":
            continue
        host = assigned[name, "FastEthernet0"]
        require(d.get("gateway") and IPv4Address(d["gateway"]) in host.network and
                IPv4Address(d["gateway"]) in gateways, f"{name}.gateway: wrong segment")
        model = {"worker": "Laptop-PT", "edge": "Server-PT", "portal": "Server-PT",
                 "origin": "Server-PT", "siem": "Server-PT", "monitor": "Server-PT"}.get(z["kind"], "PC-PT")
        require(d["model"] == model and d["vlan"] == z["id"] and d["gateway"] == z["gateway"] and
                str(host.ip) == z["host"] and str(host.network) == z["cidr"],
                f"{name}.vlan: wrong address, model or VIP")
    require(plan["access_ports"] == expected["access"], "access ports: incorrect firewall attachment")
    require(plan["links"] == expected["links"], "links: incorrect WAN or trunk")
    for route in plan["static_routes"]:
        router = route["router"]
        hop = IPv4Address(route["next_hop"])
        require(hop in gateways and any(hop in addr.network and addr.ip != hop
                                        for (r, _), addr in assigned.items() if r == router),
                f"{router}.next_hop: not directly reachable")
    require(plan["static_routes"] == expected["routes"], "static_routes: unauthorized destination or hop")
    for key in ("dhcp_pools", "ospf_configs", "eigrp_configs", "rip_configs", "modules"):
        require(not plan[key], f"{key}: unexpected service or route")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("build")
    commands.add_parser("commission", help="create fresh PT-only appliance commands for one clean deployment")
    commands.add_parser("check").add_argument("plan", type=Path)
    args = parser.parse_args()
    building = args.command == "build"
    try:
        intent = json.loads(Path("intent.json").read_text())
        prefixes = prefixes_for(intent)
        path = args.plan if args.command == "check" else PLAN
        values = fabric(intent, prefixes)
        provisioning = values.pop("provisioning")
        policy = policies(intent, {z["device"]: z for z in values["zones"]})
        policy["provisioning"] = provisioning
        if building:
            BUILD.mkdir(exist_ok=True)
            (BUILD / "vars.json").write_text(json.dumps(values, indent=2))
            subprocess.run([
                "uvx", "--python", "3.13", "--from", "ansible-core==2.19.5",
                "ansible-playbook", "-i", "localhost,", "-c", "local", "render.yml",
                "-e", "@build/vars.json",
            ], check=True)
        plan = json.loads(path.read_text())
        validate_plan(plan, prefixes, intent)
        for name, data in policy.items():
            target = BUILD / f"{name}.json"
            if building:
                target.write_text(json.dumps(data, indent=2) + "\n")
            require(json.loads(target.read_text()) == data, f"{name}: policy drift")
        if args.command == "commission":
            secret = BUILD / "commission.json"
            with os.fdopen(os.open(secret, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "w") as output:
                json.dump(commission(provisioning), output)
            print(f"One deployment only: {secret}. Delete it after use. Never commit or log it.")
    except (ValueError, TypeError, KeyError, OSError, subprocess.CalledProcessError) as exc:
        if building:
            for name in (PLAN, BUILD / "provisioning.json", BUILD / "edge-a.json", BUILD / "edge-b.json", BUILD / "portal.json",
                         *BUILD.glob("origin-*.json")):
                name.unlink(missing_ok=True)
        parser.error(str(exc))
    print(f"Validated {path}: {len(plan['devices'])} devices, {len(plan['links'])} links")


if __name__ == "__main__":
    main()
