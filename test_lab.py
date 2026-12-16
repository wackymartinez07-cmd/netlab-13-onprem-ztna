"""Negative controls against copies of the rendered artifact; run build first."""

import json
import unittest
from copy import deepcopy
from pathlib import Path

from fabric import fabric, policies, segments
from firewalls import commission
from lab import PLAN, check_intent, prefixes_for, validate_plan


class PlanTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.intent = json.loads(Path("intent.json").read_text())
        cls.prefixes = prefixes_for(cls.intent)
        cls.original = json.loads(PLAN.read_text())

    def setUp(self):
        self.plan = deepcopy(self.original)
        self.hosts = [d for d in self.plan["devices"] if d["model"] in ("PC-PT", "Server-PT")]

    def reject(self, field):
        with self.assertRaisesRegex(ValueError, field):
            validate_plan(self.plan, self.prefixes, self.intent)

    def test_switch_port_already_used(self):
        ends = [(link, side) for link in self.plan["links"] for side in "ab"
                if link["device_" + side] == "SW1"]
        (a, x), (b, y) = ends[:2]
        b["port_" + y] = a["port_" + x]
        self.reject("SW1.port.*reused")

    def test_duplicate_endpoint(self):
        self.hosts[1]["interfaces"].update(self.hosts[0]["interfaces"])
        self.reject(self.hosts[1]["name"] + ".interfaces: duplicate IP")

    def test_unreachable_gateway(self):
        self.hosts[0]["gateway"] = "192.0.2.254"
        self.reject(self.hosts[0]["name"] + ".gateway")

    def test_unknown_command_target(self):
        self.plan["extra_cli"]["missing"] = ["exit"]
        self.reject("extra_cli.*missing")

    def test_multiline_command(self):
        self.plan["extra_cli"]["R1"] = ["exit\nreload"]
        self.reject("R1.extra_cli")

    def test_bad_site_size(self):
        with self.assertRaisesRegex(ValueError, "site_cidr"):
            check_intent(dict(self.intent, site_cidr="10.0.0.0/24"))

    def test_repeated_lan(self):
        with self.assertRaisesRegex(ValueError, "lan_ids"):
            check_intent(dict(self.intent, lan_ids=[10] * len(self.intent["lan_ids"])))

    def test_direct_origin_permit(self):
        self.plan["extra_cli"]["R2"].insert(0, "access-list 110 permit ip any any")
        self.reject("policy")

    def test_widened_trunk(self):
        self.plan["trunks"][0]["allowed_vlans"].append(80)
        self.reject("trunks")

    def test_guest_on_trusted_port(self):
        next(p for p in self.plan["access_ports"] if p["switch"] == "SW1" and p["vlan_id"] == 40)["vlan_id"] = 10
        self.reject("PC4.vlan")

    def test_gateway_must_be_virtual(self):
        next(d for d in self.hosts if d["name"] == "PC1")["gateway"] = "10.13.10.2"
        self.reject("PC1.vlan")

    def test_duplicate_or_unsafe_role(self):
        for value in ("operations", "guest", "read\nend"):
            change = deepcopy(self.intent)
            change["grants"][0]["role"] = value
            with self.assertRaisesRegex(ValueError, "grants"):
                check_intent(change)

    def test_workload_boundaries(self):
        files = policies(self.intent, segments(self.intent, self.prefixes))
        for app in files["edge-b"]["apps"]:
            origin = files["origin-" + app["path"][1:]]
            self.assertEqual("https://" + origin["listen"], app["origin"] + ":443")
            self.assertEqual((origin["path"], origin["role"]), (app["path"], app["role"]))
        duplicated = dict(self.intent, connector_uris=[self.intent["connector_uris"][0]] * 2)
        with self.assertRaisesRegex(ValueError, "connector_uris"):
            check_intent(duplicated)

    def test_app_scope_and_origin_follow_renumbering(self):
        moved = dict(self.intent, site_cidr="172.18.0.0/16")
        files = policies(moved, segments(moved, prefixes_for(moved)))
        edges = {k: files[k] for k in ("edge-a", "edge-b")}
        self.assertEqual(files["portal"], {"listen": "172.18.52.10:443", "published_ip": "198.51.100.12"})
        self.assertEqual({e["listen"] for e in edges.values()}, {"172.18.50.10:443", "172.18.51.10:443"})
        for edge in edges.values():
            self.assertEqual({(app["role"], app["path"], app["scope"], app["sources"][0]["prefix"], app["origin"])
                              for app in edge["apps"]}, {
                ("finance", "/ledger", "ledger:read", "172.18.10.0/24", "https://172.18.60.10"),
                ("operations", "/stock", "stock:read", "172.18.20.0/24", "https://172.18.70.10"),
                ("it-admin", "/console", "console:read", "172.18.30.0/24", "https://172.18.80.10"),
            })
            self.assertEqual({a["path"]: {s["site"]: s["prefix"] for s in a["sources"][1:]}
                              for a in edge["apps"]}, {
                "/ledger": {"chicago": "172.18.11.0/24", "dallas": "172.18.12.0/24", "remote": "192.0.2.11/32"},
                "/stock": {"chicago": "172.18.21.0/24", "dallas": "172.18.22.0/24", "remote": "192.0.2.75/32"},
                "/console": {},
            })

    def test_branch_cannot_take_admin_grant(self):
        swapped = deepcopy(self.intent)
        swapped["grants"].reverse()
        with self.assertRaisesRegex(ValueError, "grants"):
            check_intent(swapped)

    def test_transit_must_not_reuse_private_vlan(self):
        change = deepcopy(self.intent)
        change["branches"][0]["handoff"] = change["lan_ids"][6]
        with self.assertRaisesRegex(ValueError, "lan_ids"):
            check_intent(change)

    def test_forbid_real_public_space(self):
        change = deepcopy(self.intent)
        change["external"]["published_cidr"] = "100.64.0.0/24"
        with self.assertRaisesRegex(ValueError, "external"):
            check_intent(change)

    def test_branch_cannot_route_direct_to_origin(self):
        route = next(r for r in self.plan["static_routes"] if r["router"] == "R3")
        route["destination"] = "10.13.60.10"
        self.reject("static_routes")

    def test_isp_next_hop_must_be_reachable(self):
        next(r for r in self.plan["static_routes"] if r["router"] == "R5")["next_hop"] = "10.13.50.1"
        self.reject("R5.next_hop")

    def test_equal_path_cost_is_not_primary_backup(self):
        change = deepcopy(self.intent)
        change["providers"][1]["cost"] = change["providers"][0]["cost"]
        with self.assertRaisesRegex(ValueError, "providers"):
            check_intent(change)

    def test_branch_crypto_cannot_be_unbound(self):
        self.plan["extra_cli"]["R4"].remove("crypto map NORTHSTAR")
        self.reject("policy")

    def test_provider_cannot_forward_cleartext_branch_payloads(self):
        for name in ("ISP-A", "ISP-B"):
            rules = [line for line in self.plan["extra_cli"][name] if " permit " in line]
            self.assertFalse(any("permit ip " in line or "10.13." in line for line in rules))
            for port, src, dst in ((151, 18, 6), (152, 22, 10)):
                expected = f"access-list {port} permit esp host 203.0.113.{src} host 203.0.113.{dst}"
                self.assertIn(expected, rules)
                self.assertIn(f"access-list 150 permit esp host 203.0.113.{dst} host 203.0.113.{src}", rules)

    def test_firewall_gateways_cannot_be_bridged(self):
        next(p for p in self.plan["access_ports"] if p["switch"] == "SW4" and p["port"] == "FastEthernet0/24")["vlan_id"] = 11
        self.reject("firewall attachment")

    def test_lockdown_does_not_close_a_live_router_port(self):
        spec = fabric(self.intent, self.prefixes)["provisioning"]
        locks = spec["lockdown"]
        used = {(l["device_" + end], l["port_" + end]) for l in self.plan["links"] for end in "ab"}
        closed = {(name, lines[i-1].split()[1]) for name, lines in locks.items()
                  for i, command in enumerate(lines) if command == "shutdown"}
        self.assertFalse(used.intersection(closed))
        self.assertEqual(closed, {("R5", "GigabitEthernet0/2"),
                                  *((name, "GigabitEthernet0/0/2") for name in ("R3", "R4", "HUB-CHI", "HUB-DAL"))})
        pinned = {(name, lines[i-1].split()[1]) for name, lines in locks.items()
                  for i, command in enumerate(lines) if command == "switchport port-security mac-address sticky"}
        self.assertEqual(pinned, {(a["switch"], a["port"]) for a in self.plan["access_ports"]})

    def test_commission_is_pairwise_and_fresh(self):
        spec = fabric(self.intent, self.prefixes)["provisioning"]
        first, second = (commission(spec)["isr"] for _ in range(2))
        def keys(batch):
            return {name: next(c.split()[3] for c in lines if c.startswith("crypto isakmp key "))
                    for name, lines in batch.items()}
        a, b = keys(first), keys(second)
        self.assertTrue(a["R3"] == a["HUB-CHI"] != a["R4"] == a["HUB-DAL"])
        self.assertTrue(set(a.values()).isdisjoint(b.values()))
        self.assertFalse(any("crypto isakmp key" in c for lines in self.plan["extra_cli"].values() for c in lines))

    def test_vpn_selectors_are_mirrored_and_exclude_origins(self):
        def pairs(name):
            return {(line.split()[5], line.split()[7]) for line in self.plan["extra_cli"][name]
                    if line.startswith("access-list 160 permit ip host ")}
        for branch, hub, clients in (("R3", "HUB-CHI", (11, 21)), ("R4", "HUB-DAL", (12, 22))):
            approved = {(f"10.13.{vlan}.11", f"10.13.{edge}.10") for vlan in clients for edge in (50, 51)}
            self.assertEqual(pairs(branch), approved)
            self.assertEqual(pairs(hub), {(b, a) for a, b in approved})

    def test_public_firewall_filters_before_nat_and_does_not_resolve_the_virtual_gateway(self):
        rules = fabric(self.intent, self.prefixes)["provisioning"]["firewalls"]["FW-HQ"]
        visitor = [line for line in rules if line.startswith("access-list PUBLIC extended permit tcp host 192.0.2.139 ")]
        self.assertEqual(visitor, ["access-list PUBLIC extended permit tcp host 192.0.2.139 host 198.51.100.12 eq 443"])
        self.assertFalse(any(line.startswith("route core ") and line.endswith(" 10.13.93.1") for line in rules))
        screened = {r["destination"] for r in self.plan["static_routes"]
                    if r["router"] == "R5" and r["next_hop"] == "10.13.250.14"}
        self.assertEqual(screened, {"10.13.50.10", "10.13.51.10", "10.13.52.10", "10.13.95.10"})
        self.assertFalse(any(r["router"] == "R5" and r["next_hop"] == "10.13.93.1"
                             for r in self.plan["static_routes"]))

    def test_soc_must_be_isolated_from_users_and_itself(self):
        for target in (10, 91, 95):
            change = deepcopy(self.intent)
            change["soc"]["analyst"] = target
            with self.assertRaisesRegex(ValueError, "lan_ids"):
                check_intent(change)

    def test_security_vlan_cannot_replace_perimeter_acl(self):
        change = deepcopy(self.intent)
        change["soc"]["monitor"] = 72
        with self.assertRaisesRegex(ValueError, "reserved inspection"):
            check_intent(change)

    def test_monitoring_cannot_become_an_application_tunnel(self):
        self.plan["extra_cli"]["IPS-HQ"].insert(0, "access-list 196 permit tcp host 10.13.96.10 host 10.13.60.10 eq 443")
        self.reject("policy")

    def test_sensor_cannot_be_physically_bypassed(self):
        link = next(l for l in self.plan["links"] if l["device_a"] == "R5")
        link.update(device_b="SW3", port_b="FastEthernet0/24")
        self.reject("IPS-HQ.interfaces: GigabitEthernet0/0/0 unlinked")

    def test_log_sink_and_probes_follow_renumbering(self):
        moved = dict(self.intent, site_cidr="172.18.0.0/16", soc={"analyst": 87, "siem": 88, "monitor": 89})
        cfg = fabric(moved, prefixes_for(moved))
        for router in ("R1", "R2", "R5", "HUB-CHI", "HUB-DAL", "IPS-HQ"):
            self.assertIn("logging host 172.18.88.10", cfg["commands"][router])
        monitor = [s for s in cfg["commands"]["IPS-HQ"] if s.startswith("access-list 189 permit ")]
        self.assertTrue(any("icmp host 172.18.89.10 host 172.18.60.10 echo" in s for s in monitor))
        self.assertEqual([s for s in monitor if " permit tcp " in s],
                         ["access-list 189 permit tcp host 172.18.89.10 eq 443 host 172.18.87.11 established"])

    def test_nat_cannot_publish_origin(self):
        lines = self.plan["extra_cli"]["R5"]
        index = next(i for i, line in enumerate(lines) if "inside source static" in line)
        lines[index] = lines[index].replace("10.13.50.10", "10.13.60.10")
        self.reject("policy")

    def test_public_help_has_no_path_to_ledger(self):
        self.plan["extra_cli"]["R1"].insert(0, "access-list 152 permit tcp host 10.13.52.10 host 10.13.60.10 eq 443")
        self.reject("policy")
