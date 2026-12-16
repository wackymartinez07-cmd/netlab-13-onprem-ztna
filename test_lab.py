"""Negative controls against copies of the rendered artifact; run build first."""

import json
import unittest
from copy import deepcopy
from pathlib import Path

from lab import PLAN, check_intent, origin_policies, policies, prefixes_for, validate_plan, variables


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
        values = variables(self.intent, self.prefixes)
        origins = origin_policies(self.intent, values["zones"])
        for app in policies(self.intent, values["zones"])["edge-b"]["apps"]:
            origin = origins["origin-" + app["path"][1:]]
            self.assertEqual("https://" + origin["listen"], app["origin"] + ":443")
            self.assertEqual((origin["path"], origin["role"]), (app["path"], app["role"]))
        duplicated = dict(self.intent, connector_uris=[self.intent["connector_uris"][0]] * 2)
        with self.assertRaisesRegex(ValueError, "connector_uris"):
            check_intent(duplicated)

    def test_app_scope_and_origin_follow_renumbering(self):
        moved = dict(self.intent, site_cidr="172.18.0.0/16")
        zones = variables(moved, prefixes_for(moved))["zones"]
        edges = policies(moved, zones)
        self.assertEqual({e["listen"] for e in edges.values()}, {"172.18.50.10:443", "172.18.51.10:443"})
        for edge in edges.values():
            self.assertEqual({(app["role"], app["path"], app["scope"], app["source"], app["origin"])
                              for app in edge["apps"]}, {
                ("finance", "/ledger", "ledger:read", "172.18.10.0/24", "https://172.18.60.10"),
                ("operations", "/stock", "stock:read", "172.18.20.0/24", "https://172.18.70.10"),
                ("it-admin", "/console", "console:read", "172.18.30.0/24", "https://172.18.80.10"),
            })
