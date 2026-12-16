"""Render and check this lab offline. No simulator or cloud access."""

import argparse
import json
import re
import subprocess
from ipaddress import IPv4Address, IPv4Interface, IPv4Network
from itertools import combinations
from pathlib import Path

BUILD = Path("build")
PLAN = BUILD / "plan.json"
PORTS = {
    "2911": r"GigabitEthernet0/[0-2]",
    "2960-24TT": r"(?:FastEthernet0/(?:[1-9]|1[0-9]|2[0-4])|GigabitEthernet0/[12])",
    "PC-PT": "FastEthernet0",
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
    ids = intent["lan_ids"]
    require(isinstance(ids, list) and len(ids) == 9 and
            all(type(v) is int and 2 <= v <= 99 for v in ids) and
            len(set(ids)) == len(ids), "lan_ids: expected nine distinct VLANs, 2 through 99")
    require(type(intent["wan_count"]) is int and intent["wan_count"] == 0, "wan_count: no WAN")
    priority = intent["priorities"]
    require(set(priority) == {"R1", "R2"} and all(type(n) is int for n in priority.values())
            and 1 <= priority["R2"] < priority["R1"] <= 255, "priorities: R1 must be preferred")
    grants = intent["grants"]
    require(len(grants) == 3, "grants: expected one application per trusted network")
    labels = [g[k] for g in grants for k in ("role", "service")] + ["guest", "edge-a", "edge-b"]
    require(all(isinstance(s, str) and re.fullmatch("[a-z][a-z0-9-]{0,23}", s) for s in labels)
            and len(set(labels)) == len(labels), "grants: ambiguous or invalid role/service")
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


def prefixes_for(intent):
    check_intent(intent)
    terraform = ["terraform", "-chdir=ipam"]
    subprocess.run([*terraform, "init", "-backend=false", "-input=false"], check=True)
    allocation = {k: intent[k] for k in ("site_cidr", "lan_ids", "wan_count")}
    result = subprocess.run([*terraform, "console", "-var=intent=" + json.dumps(allocation)],
                            input="jsonencode(local.prefixes)\n",
                            text=True, stdout=subprocess.PIPE, check=True)
    prefixes = json.loads(json.loads(result.stdout))
    require(set(prefixes["lan"]) == {str(v) for v in intent["lan_ids"]} and
            len(prefixes["wan"]) == intent["wan_count"], "prefix inventory")
    lans = [IPv4Network(c) for c in prefixes["lan"].values()]
    wans = [IPv4Network(c) for c in prefixes["wan"]]
    require(all(net.prefixlen == 24 for net in lans) and
            all(net.prefixlen == 30 for net in wans), "segment size")
    for a, b in combinations(lans + wans, 2):
        require(not a.overlaps(b), f"overlapping segments: {a} and {b}")
    return prefixes


def variables(intent, prefixes):
    grants = intent["grants"]
    labels = ([g["role"] for g in grants] + ["guest", "edge-a", "edge-b"] +
              [g["service"] for g in grants])
    ids = intent["lan_ids"]
    sides = [
        dict(switch="SW1", parent="GigabitEthernet0/0", x=448, vlans=ids[:4]),
        dict(switch="SW2", parent="GigabitEthernet0/1", x=1422, vlans=ids[4:]),
    ]
    zones = []
    for index, (vid, label) in enumerate(zip(ids, labels, strict=True)):
        user = index < 4
        side = sides[0 if user else 1]
        port = index + 1 if user else index - 3
        net = IPv4Network(prefixes["lan"][str(vid)])
        zones.append(dict(id=vid, label=label, device=("PC" if user else "SRV") + str(port),
                          user=user, parent=side["parent"], switch=side["switch"],
                          port=f"FastEthernet0/{port}", x=(125 + 215 * index if user else 998 + 212 * (index - 4)),
                          cidr=str(net), vip=str(net[1]), R1=str(net[2]), R2=str(net[3]),
                          host=str(net[11 if user else 10])))
    commands = {r: router_config(zones, r, p) for r, p in intent["priorities"].items()}
    for side in sides:
        commands[side["switch"]] = switch_config(len(side["vlans"]))
    return dict(zones=zones, sides=sides, commands=commands)


def rules(zones, zone, peer):
    # Permit the peer's HSRPv1 hellos, and a local VIP probe for troubleshooting.
    addr = zone["host"]
    yield f"udp host {zone[peer]} host 224.0.0.2 eq 1985"
    yield f"icmp host {addr} host {zone['vip']} echo"
    clients, edges, origins = zones[:3], zones[4:6], zones[6:]
    if zone in clients or zone in edges:
        for target in (edges if zone in clients else origins):
            yield f"tcp host {addr} host {target['host']} eq 443"
    if zone in edges or zone in origins:
        for source in (clients if zone in edges else edges):
            yield f"tcp host {addr} eq 443 host {source['host']} established"


def router_config(zones, router, priority):
    result = []
    peer = "R2" if router == "R1" else "R1"
    for z in zones:
        vid = z["id"]
        acl = 100 + vid
        result.extend(f"access-list {acl} permit {rule}" for rule in rules(zones, z, peer))
        result.extend([f"access-list {acl} deny ip any any", f"interface {z['parent']}.{vid}",
                       f"standby {vid} ip {z['vip']}", f"standby {vid} priority {priority}",
                       f"standby {vid} preempt", f"ip access-group {acl} in", "exit"])
    return result + ["interface GigabitEthernet0/2", "shutdown", "exit",
                     "line vty 0 4", "transport input none", "exit"]


def switch_config(count):
    result = []
    for i in range(1, count + 1):
        result.extend([f"interface FastEthernet0/{i}", "spanning-tree portfast",
                       "spanning-tree bpduguard enable", "switchport port-security",
                       "switchport port-security maximum 1", "switchport port-security violation shutdown",
                       "no cdp enable", "exit"])
    return result + [f"interface range FastEthernet0/{count + 1} - 24", "shutdown", "exit",
                     "line vty 0 15", "transport input none", "exit"]


def policies(intent, zones):
    apps = []
    for grant, client, origin in zip(intent["grants"], zones[:3], zones[6:], strict=True):
        apps.append(dict(path="/" + grant["service"], role=grant["role"], source=client["cidr"],
                         scope=grant["service"] + ":read", origin="https://" + origin["host"]))
    return {z["label"]: dict(intent["identity"], listen=z["host"] + ":443", apps=apps)
            for z in zones[4:6]}


def origin_policies(intent, zones):
    return {
        f"origin-{g['service']}": dict(listen=z["host"] + ":443", path="/" + g["service"],
                                      role=g["role"], classification=g["classification"],
                                      connectors=intent["connector_uris"])
        for g, z in zip(intent["grants"], zones[6:], strict=True)
    }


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

    networks = {IPv4Network(c) for c in [*prefixes["lan"].values(), *prefixes["wan"]]}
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
            if d["model"] == "2911":
                gateways.add(addr.ip)
    require({a.network for a in assigned.values()} == networks, "interfaces: missing segment")

    for name, lines in plan["extra_cli"].items():
        require(name in devices and devices[name]["model"] in ("2911", "2960-24TT"),
                f"extra_cli: unknown target {name}")
        require(isinstance(lines, list) and lines, f"{name}.extra_cli: empty")
        for line in lines:
            require(isinstance(line, str) and line.strip() and line.splitlines() == [line],
                    f"{name}.extra_cli: expected one IOS command per item")
    for cidr in prefixes["lan"].values():
        vip = IPv4Network(cidr)[1]
        require(vip not in addresses and all(any(line.startswith("standby ") and
                line.endswith(f" ip {vip}") for line in plan["extra_cli"][r])
                for r in ("R1", "R2")), f"HSRP gateway: {vip}")
        gateways.add(vip)
    for name, d in devices.items():
        if d["model"] in ("PC-PT", "Server-PT"):
            host = assigned[name, "FastEthernet0"]
            require(d.get("gateway"), f"{name}.gateway: missing")
            gateway = IPv4Address(d["gateway"])
            require(gateway in host.network and gateway in gateways, f"{name}.gateway: {gateway}")


    expected = variables(intent, prefixes)
    zones = expected["zones"]
    require(len(devices) == 4 + len(zones) and len(peers) == 2 * (4 + len(zones)),
            "inventory: unexpected devices or links")
    require(plan["extra_cli"] == expected["commands"], "policy: ACL, HSRP or hardening drift")
    require(plan["vlans"] == [dict(vlan_id=z["id"], name=z["label"], subnet=z["cidr"]) for z in zones],
            "vlans: inconsistent segmentation")
    require(len(plan["access_ports"]) == len(zones) and len(plan["trunks"]) == 4 and
            len(plan["subinterfaces"]) == 2 * len(zones), "unexpected port assignments")
    for z in zones:
        device = devices[z["device"]]
        port = (z["switch"], z["port"])
        require(peers[port] == (z["device"], "FastEthernet0") and
                dict(switch=port[0], port=port[1], vlan_id=z["id"]) in plan["access_ports"] and
                device["vlan"] == z["id"] and device["gateway"] == z["vip"] and
                device["interfaces"] == {"FastEthernet0": z["host"] + "/24"},
                f"{z['device']}.vlan: wrong address, VIP or access port")
        for r in ("R1", "R2"):
            cidr = z[r] + "/24"
            require(dict(router=r, parent_port=z["parent"], vlan_id=z["id"], ip_cidr=cidr,
                         encapsulation="dot1Q") in plan["subinterfaces"] and
                    devices[r]["interfaces"][f"{z['parent']}.{z['id']}"] == cidr,
                    f"{r}.subinterfaces: VLAN {z['id']}")
    for side in expected["sides"]:
        for port, router in enumerate(("R1", "R2"), 1):
            uplink = f"GigabitEthernet0/{port}"
            require(peers[side["switch"], uplink] == (router, side["parent"]) and
                    dict(switch=side["switch"], port=uplink, allowed_vlans=side["vlans"],
                         native_vlan=1, encapsulation="dot1q") in plan["trunks"],
                    f"{side['switch']}.trunks: unexpected network or attachment")
    for key in ("static_routes", "dhcp_pools", "ospf_configs", "eigrp_configs", "rip_configs", "modules"):
        require(not plan[key], f"{key}: unexpected service or route")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("build")
    commands.add_parser("check").add_argument("plan", type=Path)
    args = parser.parse_args()
    building = args.command == "build"
    try:
        intent = json.loads(Path("intent.json").read_text())
        prefixes = prefixes_for(intent)
        path = PLAN if building else args.plan
        values = variables(intent, prefixes)
        policy = policies(intent, values["zones"]) | origin_policies(intent, values["zones"])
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
    except (ValueError, TypeError, KeyError, OSError, subprocess.CalledProcessError) as exc:
        if building:
            for name in (PLAN, BUILD / "edge-a.json", BUILD / "edge-b.json", *BUILD.glob("origin-*.json")):
                name.unlink(missing_ok=True)
        parser.error(str(exc))
    print(f"Validated {path}: {len(plan['devices'])} devices, {len(plan['links'])} links")


if __name__ == "__main__":
    main()
