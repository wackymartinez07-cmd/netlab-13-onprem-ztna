"""Two routed underlays. Public crypto endpoints stay fixed when the active ISP changes."""

from ipaddress import IPv4Network

import firewalls

G = [f"GigabitEthernet0/{i}" for i in range(3)]
ISR = [f"GigabitEthernet0/0/{i}" for i in range(3)]
F = [f"FastEthernet0/{i}" for i in range(25)]
SITES = (("chicago", "CHI", "R3", "SW4"), ("dallas", "DAL", "R4", "SW5"))
CARRIERS = ("ISP-A", "ISP-B")
EDGES = ("CE-HQ", "CE-CHI", "CE-DAL", "R6")


def route(router, destination, via):
    net = IPv4Network(destination)
    return dict(router=router, destination=str(net.network_address), mask=str(net.netmask),
                next_hop=str(via), admin_distance=1)


def cable(a, pa, b, pb, kind="straight"):
    return dict(device_a=a, port_a=pa, device_b=b, port_b=pb, cable=kind)


def ingress(lines, port, number, permits):
    lines.extend(f"access-list {number} permit {rule}" for rule in permits)
    lines.extend([f"access-list {number} deny ip any any", f"interface {port}",
                  f"ip access-group {number} in", "exit"])


def ipsec(peer, selectors):
    # PT 9.0.1 ISR4331: IKEv1, SHA-1 and DH5 are simulator-only, not a production crypto profile.
    lines = [f"access-list 160 permit ip host {a} host {b}" for a, b in selectors]
    return lines + ["crypto isakmp policy 10", "encryption aes 256", "hash sha", "authentication pre-share",
                    "group 5", "lifetime 3600", "exit", "crypto ipsec transform-set NORTH esp-aes 256 esp-sha-hmac",
                    "crypto map NORTHSTAR 10 ipsec-isakmp", f"set peer {peer}", "set transform-set NORTH",
                    "set pfs group5", "match address 160", "exit", f"interface {ISR[1]}",
                    "crypto map NORTHSTAR", "exit"]


def ospf(index, uplinks, advertised, publish=False):
    lines = []
    for port, cost in uplinks.items():
        lines.extend([f"interface {port}", "ip ospf network point-to-point", f"ip ospf cost {cost}", "exit"])
    lines.extend(["router ospf 13", f"router-id 10.255.13.{index}", "passive-interface default"])
    lines.extend(f"no passive-interface {port}" for port in uplinks)
    for net in advertised:
        lines.append(f"network {net.network_address} {net.hostmask} area 0")
    if publish:
        lines.append("redistribute static subnets")
    lines.append("exit")
    return lines


def transport(intent, prefixes, zones):
    nets = {k: IPv4Network(v) for k, v in prefixes["wan"].items()}
    nodes, cli, links, routes, access = {}, {}, [], [], []
    appliances, tunnels = {}, []
    advertised = {name: [] for name in (*EDGES, *CARRIERS)}
    uplinks = {name: {} for name in advertised}
    peers = {}
    edges = [zones["SRV1"], zones["SRV2"]]
    outside = [zones["LT1"], zones["LT2"], zones["PC9"]]
    dmz = edges + [zones["SRV6"]]
    siem, monitor = zones["SIEM"]["host"], zones["NMS"]["host"]
    monitored = dmz + [z for z in zones.values() if z["kind"] == "origin"]

    def node(name, model, ports):
        nodes[name] = dict(model=model, interfaces=ports)
        if model != "5506-X":
            cli[name] = []

    def announce(name, net):
        advertised[name].append(net)

    # The ISP-facing layer transports only published HTTPS and stable public tunnel endpoints.
    node("CE-HQ", "3560-24PS", {})
    node("R6", "2911", {})
    for c in outside:
        announce("R6", IPv4Network(c["cidr"]))
    for index, (site, suffix, router, switch) in enumerate(SITES):
        fw, hub, ce = "FW-" + suffix, "HUB-" + suffix, "CE-" + suffix
        people = [c for c in zones.values() if c["site"] == site and c["kind"] == "client"]
        inside, tail, head = nets[site + "_inside"], nets[site], nets[site + "_hq"]
        fw_ports, appliances[fw] = firewalls.branch(fw, people, edges, inside)
        node(fw, "5506-X", fw_ports)
        for i, c in enumerate(people, 1):
            links.append(cable(switch, F[22+i], fw, firewalls.port(i)))
            access.append(dict(switch=switch, port=F[22+i], vlan_id=c["id"]))
        node(router, "ISR4331", {ISR[0]: f"{inside[2]}/30", ISR[1]: f"{tail[2]}/30"})
        node(ce, "2911", {G[0]: f"{tail[1]}/30"})
        node(hub, "ISR4331", {ISR[0]: zones[hub]["host"] + "/29", ISR[1]: f"{head[2]}/30"})
        nodes["CE-HQ"]["interfaces"][F[index+2]] = f"{head[1]}/30"
        links.extend([cable(fw, firewalls.port(3), router, ISR[0], "cross"),
                      cable(router, ISR[1], ce, G[0], "cross"),
                      cable(hub, ISR[1], "CE-HQ", F[index+2])])
        announce(ce, tail)
        announce("CE-HQ", head)
        pairs = [(c["host"], e["host"]) for c in people for e in edges]
        cli[router] = ipsec(head[2], pairs)
        cli[hub] = ipsec(tail[2], [(b, a) for a, b in pairs])
        tunnels.append({router: str(head[2]), hub: str(tail[2])})
        peers[ce] = (tail[2], head[2])
        routes.extend([route(router, head[2], tail[1]), route(hub, tail[2], head[1]),
                       route(hub, siem, zones[hub]["gateway"])])
        for c in people:
            routes.extend([route(router, c["cidr"], inside[1]), route(hub, c["host"], head[1])])
        for e in edges:
            routes.extend([route(router, e["host"], tail[1]), route(hub, e["host"], zones[hub]["gateway"])])

    # Screen public aliases before NAT. IOS, not the simulated ASA, resolves the HSRP gateway.
    inside, public, handoff = nets["public_inside"], nets["public"], zones["IPS-HQ"]
    inspection = nets["sensor_inside"]
    fw_ports, appliances["FW-HQ"] = firewalls.perimeter(outside, dmz, inside, public)
    node("FW-HQ", "5506-X", fw_ports)
    node("R5", "2911", {G[0]: f"{inspection[1]}/30", G[1]: f"{inside[2]}/30"})
    node("IPS-HQ", "ISR4331", {ISR[0]: f"{inspection[2]}/30", ISR[1]: handoff["host"] + "/29"})
    links.append(cable("R5", G[0], "IPS-HQ", ISR[0], "cross"))
    nodes["CE-HQ"]["interfaces"][F[1]] = f"{public[2]}/30"
    links.extend([cable("FW-HQ", firewalls.port(1), "R5", G[1], "cross"),
                  cable("FW-HQ", firewalls.port(2), "CE-HQ", F[1])])
    announce("CE-HQ", public)
    routes.append(route("CE-HQ", prefixes["published"], public[1]))
    routes.append(route("R5", intent["external"]["workers_cidr"], inside[1]))
    cli["R5"] = [f"interface {G[0]}", "ip nat inside", "exit", f"interface {G[1]}", "ip nat outside", "exit"]
    routes.extend([route("R5", siem, inspection[2]), route("IPS-HQ", intent["external"]["workers_cidr"], inspection[1])])
    for z in monitored:
        routes.append(route("IPS-HQ", z["host"], handoff["gateway"]))
    for z in dmz:
        routes.append(route("R5", z["host"], inspection[2]))
        cli["R5"].append(f"ip nat inside source static {z['host']} {z['published']}")
    publications = [(c, d) for c in outside for d in dmz if c["kind"] != "visitor" or d["kind"] == "portal"]
    ingress(cli["R5"], G[1], 199, [f"tcp host {c['host']} host {d['published']} eq 443" for c, d in publications])
    replies = [f"tcp host {d['host']} eq 443 host {c['host']} established" for c, d in publications]
    ingress(cli["R5"], G[0], 101, [*replies, f"icmp host {inspection[2]} host {inspection[1]} echo-reply"])

    # Inspect the translated flow. Only the adjacent NAT router may originate the diagnostic echo.
    sensor = cli["IPS-HQ"]
    ingress(sensor, ISR[0], 171, [f"tcp host {c['host']} host {d['host']} eq 443" for c, d in publications] +
            [f"udp host {inspection[1]} host {siem} eq 514", f"icmp host {inspection[1]} host {inspection[2]} echo"])
    core = IPv4Network(handoff["cidr"])
    sensor.extend(f"access-list 172 deny udp host {core[i]} host 224.0.0.2 eq 1985" for i in (2, 3))
    senders = (core[2], core[3], zones["HUB-CHI"]["host"], zones["HUB-DAL"]["host"])
    ingress(sensor, ISR[1], 172, replies + [f"udp host {src} host {siem} eq 514" for src in senders] +
            [f"icmp host {z['host']} host {monitor} echo-reply" for z in monitored])
    for name in ("R5", "IPS-HQ", "HUB-CHI", "HUB-DAL"):
        cli[name].extend(["service timestamps log datetime msec", f"logging host {siem}", "logging on"])
        if name != "R5":
            cli[name].extend(["ip ips name NORTHSTAR", "ip ips notify log"])

    # Each provider is a separate routed switch. No private LAN is advertised into OSPF.
    workers = IPv4Network(intent["external"]["workers_cidr"])
    published = IPv4Network(prefixes["published"])
    public_out = f"tcp {workers.network_address} {workers.hostmask} {published.network_address} {published.hostmask}"
    public_in = f"tcp {published.network_address} {published.hostmask} eq 443 {workers.network_address} {workers.hostmask} established"
    # On the 3560, the bridge can silently lose commands after an interface range.
    # Apply range shutdown and dynamic routing via verified pt_cli after links come up.
    stage = {"CE-HQ": ["interface range FastEthernet0/4 - 24", "shutdown", "exit"]}
    for number, provider in enumerate(CARRIERS):
        node(provider, "3560-24PS", {})
        cost = intent["providers"][number]["cost"]
        for i, edge in enumerate(EDGES):
            uplink = (G[0] if edge == "R6" else G[1]) if number == 0 else G[2]
            network = nets[f"isp{number+1}_{i+1}"]
            provider_port = F[i+1]
            nodes[edge]["interfaces"][uplink] = f"{network[1]}/30"
            nodes[provider]["interfaces"][provider_port] = f"{network[2]}/30"
            links.append(cable(edge, uplink, provider, provider_port, "cross" if edge == "CE-HQ" else "straight"))
            for name, port in ((edge, uplink), (provider, provider_port)):
                uplinks[name][port] = cost
                announce(name, network)
            allowed = [f"ospf host {network[1]} any"]
            if edge == "R6":
                allowed.append(public_out)
            else:
                pairs = [(hub, branch) for branch, hub in peers.values()] if edge == "CE-HQ" else [peers[edge]]
                for src, dst in pairs:
                    allowed.extend([f"udp host {src} host {dst} eq 500", f"esp host {src} host {dst}"])
                if edge == "CE-HQ":
                    allowed.append(public_in)
            ingress(cli[provider], provider_port, 150+i, allowed)
        stage[provider] = ["interface range FastEthernet0/5 - 24", "shutdown", "exit",
                           "interface range GigabitEthernet0/1 - 2", "shutdown", "exit"]
    inbound = [f"tcp host {d['published']} eq 443 host {c['host']} established"
               for c in outside for d in dmz if c["kind"] != "visitor" or d["kind"] == "portal"]
    for i, port in enumerate((G[0], G[2]), 1):
        subnet = nets[f"isp{i}_4"]
        ingress(cli["R6"], port, 100+i, [f"ospf host {subnet[2]} any",
                                         f"icmp host {subnet[2]} host {subnet[1]}", *inbound])
    for index, name in enumerate(advertised, 1):
        target = stage[name] if name in stage else cli[name]
        target.extend(ospf(index, uplinks[name], advertised[name], name == "CE-HQ"))
    switches = {name: ["enable", "configure terminal", *lines, "end", "write memory"]
                for name, lines in stage.items()}
    return dict(nodes=nodes, cli=cli, links=links, routes=routes, access=access,
                provisioning=dict(firewalls=appliances, tunnels=tunnels, switches=switches))
