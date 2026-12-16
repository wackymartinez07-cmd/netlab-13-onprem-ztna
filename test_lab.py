"""Negative controls against copies of the rendered artifact; run build first."""

import json
import unittest
from copy import deepcopy
from pathlib import Path

from fabric import policies, segments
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
        self.plan["access_ports"][3]["vlan_id"] = 10
        self.reject("PC4.vlan")

    def test_gateway_must_be_virtual(self):
        self.hosts[0]["gateway"] = "10.13.10.2"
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
        self.plan["static_routes"][-1]["next_hop"] = "10.13.50.1"
        self.reject("R6.next_hop")

    def test_nat_cannot_publish_origin(self):
        lines = self.plan["extra_cli"]["R5"]
        index = next(i for i, line in enumerate(lines) if "inside source static" in line)
        lines[index] = lines[index].replace("10.13.50.10", "10.13.60.10")
        self.reject("policy")

    def test_public_help_has_no_path_to_ledger(self):
        self.plan["extra_cli"]["R1"].insert(0, "access-list 152 permit tcp host 10.13.52.10 host 10.13.60.10 eq 443")
        self.reject("policy")
