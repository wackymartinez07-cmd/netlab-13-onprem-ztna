"""Derive native PTBuilder fields and the separate Linux policies from the same assignments."""

from ipaddress import IPv4Network

from wan import G, ISR, SITES, cable, ingress, route, transport

G0, G1, G2 = G
CORE = ("R1", "R2")


def segments(intent, prefixes):
    """One access port per endpoint or routed handoff. Only the HQ side uses virtual gateways."""
    zones = {}
    grants = intent["grants"]
    hq = intent["lan_ids"]
    external = intent["external"]

    def add(vid, name, label, side, port, kind, site="hq"):
        net = IPv4Network(prefixes["lan"][str(vid)])
        offset = {"handoff": 4, "edge": 10, "portal": 10, "origin": 10, "siem": 10, "monitor": 10}.get(kind, 11)
        zones[name] = dict(id=vid, label=label, cidr=str(net), gateway=str(net[1]),
                           host=str(net[offset]), device=name, kind=kind, site=site,
                           switch=f"SW{side}", port=f"FastEthernet0/{port}",
                           peer=ISR[0] if kind == "handoff" else "FastEthernet0")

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
        add(branch["handoff"], "HUB-" + SITES[i][1], f"to-{site}", 3, 21+i, "handoff", site)
        for j, vid in enumerate(branch["vlans"]):
            label = f"{site}-{grants[j]['role']}"
            add(vid, f"PC{5+i*2+j}", label, i+4, j+1, "client", site)
    add(external["handoff"], "IPS-HQ", "perimeter", 3, 23, "handoff", "remote")
    zones["IPS-HQ"]["peer"] = ISR[1]
    for i, (kind, name) in enumerate((("analyst", "SOC"), ("siem", "SIEM"), ("monitor", "NMS")), 1):
        add(intent["soc"][kind], name, kind, 7, i, kind, "soc")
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
    for port in (G1, G2)[trunks:]:
        lines.extend([f"interface {port}", "shutdown", "exit"])
    return lines + ["line vty 0 15", "transport input none", "exit"]


def port_lockdown(nodes, links, access):
    """Run after cabling: PT can re-enable spare router interfaces during live deployment."""
    used = {(link["device_" + side], link["port_" + side]) for link in links for side in "ab"}
    batches = {}
    for name, node in nodes.items():
        lines = []
        for port in {"2911": G, "ISR4331": ISR}.get(node["model"], ()):
            if (name, port) not in used:
                lines.extend([f"interface {port}", "shutdown", "exit"])
        if node["model"] == "2960-24TT":
            for entry in access:
                if entry["switch"] == name:
                    lines.extend([f"interface {entry['port']}", "switchport port-security mac-address sticky", "exit"])
        if lines:
            batches[name] = ["enable", "configure terminal", *lines, "end", "write memory"]
    return batches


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
    public = IPv4Network(prefixes["published"])
    analyst, siem, nms = (zones[name]["host"] for name in ("SOC", "SIEM", "NMS"))
    monitored = [z for z in zones.values() if z["kind"] in ("edge", "portal", "origin")]
    wan = transport(intent, prefixes, zones)
    nodes = wan["nodes"]
    commands, routes, links, access = wan["cli"], wan["routes"], wan["links"], wan["access"]
    for name in CORE:
        nodes[name] = dict(model="2911", interfaces={})
        commands[name] = []
    trunks, subs = [], []
    for z in zones.values():
        links.append(cable(z["switch"], z["port"], z["device"], z["peer"]))
        access.append(dict(switch=z["switch"], port=z["port"], vlan_id=z["id"]))
        if z["kind"] == "handoff":
            people = outside if z["site"] == "remote" else [c for c in clients if c["site"] == z["site"]]
            for r in CORE:
                routes.extend(route(r, c["cidr"], z["host"]) for c in people)
        else:
            model = "Server-PT" if z["kind"] in ("edge", "origin", "portal", "siem", "monitor") else (
                "Laptop-PT" if z["kind"] == "worker" else "PC-PT")
            nodes[z["device"]] = dict(model=model, interfaces={"FastEthernet0": z["host"] + "/" + z["cidr"].split("/")[1]},
                                      gateway=z["gateway"], vlan=z["id"])

    for name in CORE:
        routes.extend(route(name, target, zones["IPS-HQ"]["host"]) for target in (siem, nms))
        commands[name].extend(["service timestamps log datetime msec", f"logging host {siem}", "logging on"])

    def permits(zone):
        host = zone["host"]
        yield f"icmp host {host} host {zone['gateway']} echo"
        if zone["kind"] in ("edge", "portal", "origin", "siem"):
            yield f"icmp host {host} host {nms} echo-reply"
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
            case "analyst":
                yield https(host, siem)
                yield https(host, nms)
            case "siem":
                yield response(host, analyst)
            case "monitor":
                yield response(host, analyst)
                for target in [siem, *(server["host"] for server in monitored)]:
                    yield f"icmp host {host} host {target} echo"
            case "handoff":
                if zone["site"] == "remote":
                    for server in monitored:
                        yield f"icmp host {nms} host {server['host']} echo"
                else:
                    yield f"udp host {host} host {siem} eq 514"
                # Repeat branch filtering on the core. A remote visitor gets only the help page.
                people = outside if zone["site"] == "remote" else [c for c in clients if c["site"] == zone["site"]]
                for client in people:
                    for target in (dmz if zone["site"] == "remote" else edges):
                        if client["kind"] != "visitor" or target["kind"] == "portal":
                            yield https(client["host"], target["host"])
            case "worker" | "visitor":
                # The simulated ISP only routes the publication prefix; FW-HQ screens individual services.
                yield f"tcp host {host} {public.network_address} {public.hostmask}"

    for side, (parents, port) in enumerate(((CORE, G0), (CORE, G1), (CORE, G2),
                                           ((), None), ((), None), (("R6",), G1), (("IPS-HQ",), ISR[2])), 1):
        switch = f"SW{side}"
        nodes[switch] = dict(model="2960-24TT", interfaces={})
        local = [z for z in zones.values() if z["switch"] == switch]
        allowed = [z["id"] for z in local]
        used = {int(a["port"].split("/")[-1]) for a in access if a["switch"] == switch}
        commands[switch] = switch_commands(used, len(parents))
        for index, router in enumerate(parents, 1):
            switchport = f"GigabitEthernet0/{index}"
            trunks.append(dict(switch=switch, port=switchport, allowed_vlans=allowed,
                               native_vlan=1, encapsulation="dot1q"))
            links.append(cable(router, port, switch, switchport))
            for z in local:
                net = IPv4Network(z["cidr"])
                vid = z["id"]
                subif = f"{port}.{vid}"
                ip = net[index+1] if router in CORE else net[1]
                addr = f"{ip}/{net.prefixlen}"
                nodes[router]["interfaces"][subif] = addr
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

    for name, lines in commands.items():
        if nodes[name]["model"] != "2960-24TT":
            last = 15 if nodes[name]["model"] == "3560-24PS" else 4
            lines.extend([f"line vty 0 {last}", "transport input none", "exit"])
    wan["provisioning"]["lockdown"] = port_lockdown(nodes, links, access)
    return dict(nodes=nodes, zones=list(zones.values()), links=links, access=access, commands=commands,
                trunks=trunks, subs=subs, routes=routes, provisioning=wan["provisioning"])
