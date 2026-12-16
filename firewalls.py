"""Appliance commands for the Packet Tracer 5506-X console, not IOS extra_cli."""

import json
import secrets
from ipaddress import IPv4Interface


def port(n):
    return f"GigabitEthernet1/{n}"


def appliance(name, interfaces, routes, rules):
    commands = ["configure terminal", f"hostname {name}"]
    for index, (label, level, address) in enumerate(interfaces, 1):
        ip = IPv4Interface(address)
        commands.extend([f"interface {port(index)}", f"nameif {label}", f"security-level {level}",
                         f"ip address {ip.ip} {ip.netmask}", "no shutdown", "exit"])
    for label, target, hop in routes:
        net = IPv4Interface(target).network
        commands.append(f"route {label} {net.network_address} {net.netmask} {hop}")
    for label, permits in rules.items():
        acl = label.upper()
        commands.extend(f"access-list {acl} extended permit tcp {rule}" for rule in permits)
        commands.extend([f"access-list {acl} extended deny ip any any",
                         f"access-group {acl} in interface {label}"])
    commands.extend(["end", "write memory"])
    return {port(i): entry[2] for i, entry in enumerate(interfaces, 1)}, commands


def request(src, dst):
    return f"host {src['host']} host {dst['host']} eq 443"


def reply(src, dst):
    # The simulated ASA needs a reverse ACE even for a valid TLS session.
    return f"host {src['host']} eq 443 host {dst['host']} gt 1023"


def branch(name, people, edges, link):
    inside = [(role, level, client["gateway"] + "/24")
              for role, level, client in zip(("finance", "operations"), (100, 90), people, strict=True)]
    rules = {role: [request(c, e) for e in edges] for (role, _, _), c in zip(inside, people, strict=True)}
    rules["vpn"] = [reply(e, c) for e in edges for c in people]
    return appliance(name, inside + [("vpn", 0, f"{link[1]}/30")],
                     [("vpn", e["host"], link[2]) for e in edges], rules)


def perimeter(clients, dmz, inside, outside):
    pairs = [(c, {"host": d["published"]}) for c in clients for d in dmz
             if c["kind"] != "visitor" or d["kind"] == "portal"]
    routes = [("core", d["published"], inside[2]) for d in dmz]
    routes.extend(("public", c["cidr"], outside[2]) for c in clients)
    return appliance("FW-HQ", [("core", 100, f"{inside[1]}/30"), ("public", 0, f"{outside[1]}/30")],
                     routes, {"public": [request(c, d) for c, d in pairs],
                              "core": [reply(d, c) for c, d in pairs]})


def commission(provisioning):
    """Return a sensitive, one-deployment PT script; never persist the PSKs in the rendered plan."""
    batches = {name: ["enable", "", *lines] for name, lines in provisioning["firewalls"].items()}
    isr = {}
    for pair in provisioning["tunnels"]:
        key = secrets.token_hex(16)
        for name, peer in pair.items():
            isr[name] = ["enable", "configure terminal", f"crypto isakmp key {key} address {peer}",
                         "end", "write memory"]
    # The ASA exposes getConsoleLine but not the getCommandLine used by pt_cli.
    asa = "var batches=" + json.dumps(batches) + ";\n" + r"""
(function () {
  var status = {}, lines = {};
  for (var name in batches) {
    var device = ipc.network().getDevice(name);
    if (!device || !(lines[name] = device.getConsoleLine())) {
      reportResult(JSON.stringify({ok:false, device:name, error:'missing console'})); return;
    }
    if (String(lines[name].getPrompt()) !== 'ciscoasa>') {
      reportResult(JSON.stringify({ok:false, device:name, error:'expected a ready factory console'})); return;
    }
  }
  for (var id in batches) {
    var cl = lines[id], cmds = batches[id];
    for (var i = 0; i < cmds.length; i++) {
      var before = String(cl.getOutput());
      cl.enterCommand(cmds[i]);
      var output = String(cl.getOutput());
      var reply = output.indexOf(before) === 0 ? output.slice(before.length) : output.slice(-256);
      if (/Invalid input|Incomplete command|Ambiguous command|ERROR:|failed|More ---/i.test(reply) ||
          (i === cmds.length - 1 && reply.indexOf('[OK]') < 0)) {
        reportResult(JSON.stringify({ok:false, device:id, line:i+1})); return;
      }
    }
    status[id] = cmds.length;
  }
  reportResult(JSON.stringify({ok:true, saved:status}));
})();
"""
    return {"asa": asa, "isr": isr, "switches": provisioning["switches"], "lockdown": provisioning["lockdown"]}
