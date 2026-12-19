# SPDX-License-Identifier: GPL-3.0-only
import copy
import json
import re
import sys
import tomllib
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from hmos import dashboard

EXAMPLE = tomllib.loads((ROOT / "examples/site.example.toml").read_text())
PRIVATE = ("10.77.", "lab0", "workstation", "builder", "machine-", "gateway")


def site(count=2, **collection):
    doc = copy.deepcopy(EXAMPLE)
    a = doc["subjects"][0]
    for k in range(2, count):
        doc["subjects"].append(
            a | {"label": f"node-{k}", "local_port": 19100 + k, "ssh_alias": f"pc-{k}"}
        )
    doc["subjects"] = doc["subjects"][:count]
    doc["collection"] |= collection
    return doc


def board(doc):
    return json.loads(dashboard.files(doc)[dashboard.BOARD])


def hosts(doc):
    """Map each host label to its panels."""
    found = {}
    for panel in board(doc)["panels"]:
        if panel["type"] != "row":
            found.setdefault(panel["title"].split(":")[0], []).append(panel)
    return found


def exprs(panels):
    return [target["expr"] for panel in panels for target in panel["targets"]]


class Dashboard(unittest.TestCase):
    def test_provisioning_files_and_interval(self):
        files = dashboard.files(site())
        self.assertEqual(
            set(files),
            {"datasources/hmos.yaml", "dashboards/hmos.yaml", "boards/hosts.json"},
        )
        (source,) = json.loads(files["datasources/hmos.yaml"])["datasources"]
        self.assertEqual(
            (source["uid"], source["type"], source["access"], source["url"]),
            ("hmos-prom", "prometheus", "proxy", "http://127.0.0.1:19090"),
        )
        self.assertEqual(source["jsonData"], {"timeInterval": "30s"})
        (provider,) = json.loads(files["dashboards/hmos.yaml"])["providers"]
        self.assertEqual(provider["type"], "file")
        self.assertEqual(provider["options"]["path"] + "/hosts.json", dashboard.HOME)
        self.assertEqual(dashboard.HOME, "/etc/grafana/provisioning/boards/hosts.json")
        doc = json.loads(files["boards/hosts.json"])
        self.assertEqual((doc["uid"], doc["schemaVersion"]), ("host-metrics", 41))
        for interval, expected in ((15, "15s"), (11, "11s")):
            text = dashboard.files(site(scrape_interval_seconds=interval))
            self.assertIn(
                f'"timeInterval": "{expected}"', text["datasources/hmos.yaml"]
            )
        omitted = site()
        del omitted["collection"]["scrape_interval_seconds"]
        self.assertEqual(dashboard.files(omitted), files)

    def test_one_two_and_five_hosts_sorted_stable_and_literal(self):
        first = {p["id"]: p["title"] for p in hosts(site(1))["node-a"]}
        for count in (1, 2, 5):
            with self.subTest(count=count):
                doc = site(count)
                reordered = copy.deepcopy(doc)
                reordered["subjects"].reverse()
                self.assertEqual(dashboard.files(reordered), dashboard.files(doc))
                found = hosts(doc)
                labels = sorted(node["label"] for node in doc["subjects"])
                self.assertEqual(sorted(found), labels)
                self.assertEqual({p["id"]: p["title"] for p in found["node-a"]}, first)
                for label, panels in found.items():
                    self.assertEqual(len(panels), 13)
                    for expr in exprs(panels):
                        matchers = re.findall(
                            r"instance\s*(=~|!=|!~|=)\s*\"([^\"]*)\"", expr
                        )
                        self.assertEqual(set(matchers), {("=", label)}, expr)
                panels = board(doc)["panels"]
                self.assertEqual(len({p["id"] for p in panels}), len(panels))
                for slot in {p["id"] % 100 for p in panels if p["type"] != "row"}:
                    line = [
                        p
                        for p in panels
                        if p["id"] % 100 == slot and p["type"] != "row"
                    ]
                    order = sorted(
                        line, key=lambda p: (p["gridPos"]["y"], p["gridPos"]["x"])
                    )
                    self.assertEqual([p["title"].split(":")[0] for p in order], labels)

    def test_layout_fits_and_never_overlaps(self):
        for count in (1, 2, 3, 5, 9):
            cells = set()
            for panel in board(site(count))["panels"]:
                grid = panel["gridPos"]
                self.assertLessEqual(grid["x"] + grid["w"], 24)
                area = {
                    (x, y)
                    for x in range(grid["x"], grid["x"] + grid["w"])
                    for y in range(grid["y"], grid["y"] + grid["h"])
                }
                self.assertFalse(cells & area, panel["title"])
                cells |= area

    def test_required_health_and_resource_queries(self):
        panels = hosts(site())["node-b"]
        text = "\n".join(exprs(panels))
        for metric in (
            'up{job="node",instance="node-b"}',
            "timestamp(up{",
            "node_scrape_collector_success",
            "node_load1{",
            "node_load5{",
            "node_load15{",
            'mode="idle"',
            "node_processes_state",
            "node_procs_running",
            "node_procs_blocked",
            "node_memory_MemAvailable_bytes",
            "node_memory_SwapFree_bytes",
            "node_filesystem_avail_bytes",
            "node_network_receive_bytes_total",
            "node_network_transmit_drop_total",
            "node_network_receive_errs_total",
        ):
            self.assertIn(metric, text)
        for expr in exprs(panels):
            if "rate(" in expr:
                self.assertIn("[$__rate_interval]", expr)
            self.assertNotIn("vector(", expr)
            self.assertNotRegex(expr, r"\bor\b")
        for panel in panels:
            self.assertTrue(panel["fieldConfig"]["defaults"]["noValue"])
            if panel["type"] == "timeseries":
                self.assertIs(
                    panel["fieldConfig"]["defaults"]["custom"]["spanNulls"], False
                )
        (up,) = [p for p in panels if p["targets"][0]["expr"].startswith("up{")]
        (mapping,) = up["fieldConfig"]["defaults"]["mappings"]
        self.assertEqual(mapping["options"]["0"]["text"], "Scrape failed")
        self.assertEqual(up["fieldConfig"]["defaults"]["noValue"], "No target")

    def test_network_and_disk_exclude_transient_and_duplicate_devices(self):
        exclude = re.compile(dashboard.TRANSIENT)
        for device in ("lo", "veth1a2b", "docker0", "br-0f1e", "podman0", "enP30832s1"):
            self.assertTrue(exclude.fullmatch(device), device)
        for device in ("eth0", "eno1", "enp3s0", "wlp2s0", "lab0", "bond0"):
            self.assertFalse(exclude.fullmatch(device), device)
        for expr in exprs(hosts(site())["node-a"]):
            if "node_network_" in expr:
                self.assertIn(f'device!~"{dashboard.TRANSIENT}"', expr)
                self.assertNotRegex(expr, r"\b(sum|avg|max)\b")
            if "node_filesystem_" in expr:
                self.assertIn('fstype!~"tmpfs|', expr)
                self.assertIn("max by (device, fstype)", expr)

    def test_no_plugins_urls_or_private_inventory_details(self):
        doc = site(5)
        files = dashboard.files(doc)
        text = "\n".join(files.values())
        for private in PRIVATE:
            self.assertNotIn(private, text)
        self.assertEqual(re.findall(r"\w+://[^\"]*", text), ["http://127.0.0.1:19090"])
        model = json.loads(files[dashboard.BOARD])
        self.assertEqual(model["links"], [])
        self.assertEqual(model["templating"], {"list": []})
        for panel in model["panels"]:
            self.assertIn(panel["type"], {"row", "stat", "timeseries"})
            if panel["type"] != "row":
                self.assertEqual(panel["datasource"], dashboard.SOURCE)
                for target in panel["targets"]:
                    self.assertEqual(target["datasource"], dashboard.SOURCE)

    def test_unsafe_or_ambiguous_input_is_refused(self):
        for label in ('node-a"} or up{x="', "node.*", "node|b", "$host", "", 7, "a\n"):
            with self.subTest(label=label):
                doc = site()
                doc["subjects"][0]["label"] = label
                with self.assertRaises(ValueError):
                    dashboard.files(doc)
        for change in (
            {"label": "NODE-B"},
            {"local_port": 19101},
            {"local_port": True},
            {"local_port": 80},
        ):
            with self.subTest(change=change):
                doc = site()
                doc["subjects"][0] |= change
                with self.assertRaises(ValueError):
                    dashboard.files(doc)
        for interval in (0, -1, True, "30", 1.5):
            with self.subTest(interval=interval), self.assertRaises(ValueError):
                dashboard.files(site(scrape_interval_seconds=interval))
        with self.assertRaises(ValueError):
            dashboard.files(site(0))


if __name__ == "__main__":
    unittest.main()
