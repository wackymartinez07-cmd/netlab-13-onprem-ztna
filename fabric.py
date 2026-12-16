"""Derive native PTBuilder fields and the separate Linux policies from the same assignments."""

from ipaddress import IPv4Network

G0, G1, G2 = (f"GigabitEthernet0/{i}" for i in range(3))
CORE = ("R1", "R2")


def segments(intent, prefixes):
    """One access port per endpoint or routed handoff. Only the HQ side uses virtual gateways."""
    zones = {}
    grants = intent["grants"]
    hq = intent["lan_ids"]
    external = intent["external"]

    def add(vid, name, label, side, port, kind, site="hq"):
        net = IPv4Network(prefixes["lan"][str(vid)])
        offset = {"handoff": 4, "edge": 10, "portal": 10, "origin": 10}.get(kind, 11)
        zones[name] = dict(id=vid, label=label, cidr=str(net), gateway=str(net[1]),
                           host=str(net[offset]), device=name, kind=kind, site=site,
                           switch=f"SW{side}", port=f"FastEthernet0/{port}",
                           peer=G0 if kind == "handoff" else "FastEthernet0")

    for i, grant in enumerate(grants):
        add(hq[i], f"PC{i+1}", grant["role"], 1, i+1, "client")
    add(hq[3], "PC4", "guest", 1, 4, "guest")
    for i, grant in enumerate(grants):
        add(hq[i+6], f"SRV{i+3}", grant["service"], 2, i+1, "origin")
    public = IPv4Network(external["published_cidr"])
    for i, (vid, server, label) in enumerate(((hq[4], "SRV1", "edge-a"), (hq[5], "SRV2", "edge-b"),
                                              (intent["portal_vlan"], "SRV6", "portal"))):
        add(vid, server, label, 3, i+1, "portal" if server == "SRV6" else "edge")
        zones[server]["published"] = str(public[10 + i])
    for i, branch in enumerate(intent["branches"]):
        site = branch["site"]
        add(branch["handoff"], f"R{i+3}", f"to-{site}", 3, 21+i, "handoff", site)
        for j, vid in enumerate(branch["vlans"]):
            label = f"{site}-{grants[j]['role']}"
            add(vid, f"PC{5+i*2+j}", label, i+4, j+1, "client", site)
    add(external["handoff"], "R5", "perimeter", 3, 23, "handoff", "remote")
    for i, name in enumerate(("LT1", "LT2", "PC9")):
        add(external["vlans"][i], name, ("remote-fin", "remote-ops", "visitor")[i], 6, i+1,
            "visitor" if i == 2 else "worker", "remote")
    return zones


def policies(intent, zones):
    apps, files = [], {}
    for i, grant in enumerate(intent["grants"]):
        origin = zones[f"SRV{i+3}"]
        path = "/" + grant["service"]
        clients = [zones[f"PC{i+1}"]]
        if i < 2:
            clients.extend([zones[f"PC{i+5}"], zones[f"PC{i+7}"], zones[f"LT{i+1}"]])
        sources = [dict(site=c["site"], prefix=c["host"] + "/32" if c["kind"] == "worker" else c["cidr"])
                   for c in clients]
        apps.append(dict(path=path, role=grant["role"], sources=sources,
                         scope=grant["service"] + ":read", origin="https://" + origin["host"]))
        files["origin-" + grant["service"]] = dict(listen=origin["host"] + ":443", path=path,
                                                  role=grant["role"], classification=grant["classification"],
                                                  connectors=intent["connector_uris"])
    for edge in (zones["SRV1"], zones["SRV2"]):
        files[edge["label"]] = dict(intent["identity"], listen=edge["host"] + ":443",
                                    published_ip=edge["published"], apps=apps)
    files["portal"] = dict(listen=zones["SRV6"]["host"] + ":443", published_ip=zones["SRV6"]["published"])
    return files


def switch_commands(used, trunks):
    lines = []
    for port in sorted(used):
        lines.extend([f"interface FastEthernet0/{port}", "spanning-tree portfast",
                      "spanning-tree bpduguard enable", "switchport port-security",
                      "switchport port-security maximum 1", "switchport port-security violation shutdown",
                      "no cdp enable", "exit"])
    for left, right in zip([0] + sorted(used), sorted(used) + [25]):
        if right - left > 1:
            port = f"FastEthernet0/{left+1}"
            lines.extend([f"interface range {port} - {right-1}" if right-left > 2 else f"interface {port}",
                          "shutdown", "exit"])
    if trunks == 1:
        lines.extend([f"interface {G2}", "shutdown", "exit"])
    return lines + ["line vty 0 15", "transport input none", "exit"]


def ingress(lines, port, number, permits):
    lines.extend(f"access-list {number} permit {rule}" for rule in permits)
    lines.extend([f"access-list {number} deny ip any any", f"interface {port}",
                  f"ip access-group {number} in", "exit"])


def https(src, dest):
    return f"tcp host {src} host {dest} eq 443"


def response(src, dest):
    return f"tcp host {src} eq 443 host {dest} established"


def peer_control(src, local):
    # PT answers denied ICMP errors with another error, and its type-3 filter misses them.
    # Only an adjacent router may send ICMP to this router's own physical interface.
    return f"icmp host {src} host {local}"


def fabric(intent, prefixes):
    zones = segments(intent, prefixes)
    workers = [z for z in zones.values() if z["kind"] == "worker"]
    outside = workers + [zones["PC9"]]
    edges = [zones["SRV1"], zones["SRV2"]]
    dmz = edges + [zones["SRV6"]]
    clients = [z for z in zones.values() if z["kind"] == "client"]
    branches = {r: [c for c in clients if c["site"] == zones[r]["site"]] for r in ("R3", "R4")}
    isp = IPv4Network(intent["external"]["isp_cidr"])
    public = IPv4Network(prefixes["published"])
    routers = {f"R{i}": {} for i in range(1, 7)}
    commands = {name: [] for name in routers}
    trunks, subs, uplinks, routes = [], [], [], []

    def route(router, destination, via):
        net = IPv4Network(destination)
        routes.append(dict(router=router, destination=str(net.network_address), mask=str(net.netmask),
                           next_hop=via, admin_distance=1))

    def permits(zone):
        host = zone["host"]
        yield f"icmp host {host} host {zone['gateway']} echo"
        match zone["kind"]:
            case "client":
                for edge in edges:
                    yield https(host, edge["host"])
            case "guest":
                return
            case "edge":
                for target in zones.values():
                    if target["kind"] == "origin":
                        yield https(host, target["host"])
                for client in clients + workers:
                    yield response(host, client["host"])
            case "origin":
                for edge in edges:
                    yield response(host, edge["host"])
            case "portal":
                for client in outside:
                    yield response(host, client["host"])
            case "handoff":
                # Repeat branch filtering on the core. A remote visitor gets only the help page.
                for client in branches.get(zone["device"], outside):
                    targets = dmz if client in outside else edges
                    for target in targets:
                        if client["kind"] != "visitor" or target["kind"] == "portal":
                            yield https(client["host"], target["host"])
            case "worker" | "visitor":
                # The simulated ISP only routes the publication prefix; R5 screens individual services.
                yield f"tcp host {host} {public.network_address} {public.hostmask}"

    for side, (parents, port) in enumerate(((CORE, G0), (CORE, G1), (CORE, G2),
                                               (("R3",), G1), (("R4",), G1), (("R6",), G1)), 1):
        switch = f"SW{side}"
        local = [z for z in zones.values() if z["switch"] == switch]
        allowed = [z["id"] for z in local]
        commands[switch] = switch_commands({int(z["port"].split("/")[-1]) for z in local}, len(parents))
        for index, router in enumerate(parents, 1):
            switchport = f"GigabitEthernet0/{index}"
            trunks.append(dict(switch=switch, port=switchport, allowed_vlans=allowed,
                               native_vlan=1, encapsulation="dot1q"))
            uplinks.append(dict(device_a=router, port_a=port, device_b=switch, port_b=switchport, cable="straight"))
            for z in local:
                net = IPv4Network(z["cidr"])
                vid = z["id"]
                subif = f"{port}.{vid}"
                ip = net[index+1] if router in CORE else net[1]
                addr = f"{ip}/{net.prefixlen}"
                routers[router][subif] = addr
                subs.append(dict(router=router, parent_port=port, vlan_id=vid, ip_cidr=addr, encapsulation="dot1Q"))
                rules = list(permits(z))
                if router in CORE:
                    rules.insert(0, f"udp host {net[4-index]} host 224.0.0.2 eq 1985")
                    if z["kind"] == "handoff":
                        rules.append(peer_control(z["host"], ip))
                    commands[router].extend([f"interface {subif}", f"standby {vid} ip {net[1]}",
                                             f"standby {vid} priority {intent['priorities'][router]}",
                                             f"standby {vid} preempt", "exit"])
                ingress(commands[router], subif, 100+vid, rules)

    for router in ("R3", "R4", "R5"):
        link = zones[router]
        routers[router][G0] = f"{link['host']}/29"
        people = branches.get(router, outside)
        targets = dmz if router == "R5" else edges
        for target in targets:
            route(router, target["host"], link["gateway"])
        transit = IPv4Network(link["cidr"])
        returning = [response(t["host"], c["host"]) for t in targets for c in people
                     if c["kind"] != "visitor" or t["kind"] == "portal"]
        for i in (2, 3):
            returning.extend([peer_control(transit[i], link["host"]),
                              f"udp host {transit[i]} host 224.0.0.2 eq 1985"])
        ingress(commands[router], G0, 101, returning)
        for core in CORE:
            for client in people:
                route(core, client["cidr"], link["host"])

    routers["R5"][G1] = f"{isp[1]}/30"
    routers["R6"][G0] = f"{isp[2]}/30"
    route("R5", intent["external"]["workers_cidr"], str(isp[2]))
    route("R6", str(public), str(isp[1]))
    commands["R5"].extend([f"interface {G0}", "ip nat inside", "exit", f"interface {G1}", "ip nat outside", "exit"])
    commands["R5"].extend(f"ip nat inside source static {z['host']} {z['published']}" for z in dmz)
    published = [(c["host"], t["published"]) for c in outside for t in dmz
                 if c["kind"] != "visitor" or t["kind"] == "portal"]
    ingress(commands["R5"], G1, 199, [https(c, t) for c, t in published] + [peer_control(isp[2], isp[1])])
    ingress(commands["R6"], G0, 101, [response(t, c) for c, t in published] + [peer_control(isp[1], isp[2])])
    for router in routers:
        if router not in CORE:
            commands[router].extend([f"interface {G2}", "shutdown", "exit"])
        commands[router].extend(["line vty 0 4", "transport input none", "exit"])

    return dict(routers=routers, switches=[f"SW{i}" for i in range(1, 7)], zones=list(zones.values()),
                uplinks=uplinks, commands=commands, trunks=trunks, subs=subs, routes=routes)
