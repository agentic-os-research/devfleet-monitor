# SPDX-License-Identifier: GPL-3.0-only
"""Offline controller tests: fake host commands, fake HTTPS, temporary home.

Nothing here contacts a host, opens a network listener, changes a service,
uses sudo or touches the real home directory.
"""

import argparse
import contextlib
import http.client
import io
import json
import os
import shutil
import ssl
import subprocess
import sys
import tempfile
import tomllib
import types
import unittest
import urllib.error
from importlib.machinery import SourceFileLoader
from importlib.util import module_from_spec, spec_from_loader
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
LOADER = SourceFileLoader("monitor_cli", str(ROOT / "monitor"))
monitor = module_from_spec(spec_from_loader("monitor_cli", LOADER))
LOADER.exec_module(monitor)

import hmos
from hmos import controller, exporter, units
from hmos import subjects as real_subjects
from tests.test_subjects import UPGRADE, FakeHost

EXAMPLE = (ROOT / "examples/site.example.toml").read_text()
REAL_SH, REAL_FETCH = controller.sh, controller.fetch
OURS = (
    'rule family="ipv4" source address="10.77.0.0/24" destination '
    'address="10.77.0.10" port port="3000" protocol="tcp" accept'
)
IPV6_POLICY = (
    "  target: CONTINUE\n  ingress-zones: ANY\n  egress-zones: HOST\n  rich rules: \n"
    '\trule family="ipv6" icmp-type name="neighbour-advertisement" accept\n'
)
QUADLET = Path("/usr/libexec/podman/quadlet")


def site_from(text=EXAMPLE):
    site = tomllib.loads(text)
    monitor.validate(site)
    return site


class Subjects(types.ModuleType):
    """Stand-in for hmos.subjects with the agreed contract."""

    class HandoffRequired(RuntimeError):
        pass

    def __init__(self, host):
        super().__init__("hmos.subjects")
        self.host, self.fail, self.handoff, self.extra = host, {}, set(), ""

    def ssh_config(self, site, source):
        assert source.is_absolute()
        hosts = "".join(f"Host {n['ssh_alias']}\n" for n in site["subjects"])
        return hosts + self.extra

    def manage(self, node, config, instance, action):
        assert config.is_absolute() and oct(config.stat().st_mode)[-3:] == "600"
        self.host.calls.append(["manage", node["label"], action, instance])
        if node["label"] in self.fail:
            raise self.fail.pop(node["label"])
        if node["label"] in self.handoff:
            raise self.HandoffRequired(f"run the helper on {node['label']}")


def dashboard_files(site):
    interval = site["collection"]["scrape_interval_seconds"]
    return {"boards/hosts.json": "{}\n", "datasources/hmos.yaml": f"{interval}s\n"}


class Host:
    """Fake command runner: Podman objects, user units, firewalld and linger."""

    def __init__(self, test):
        self.test, self.calls, self.objects, self.active = test, [], {}, set()
        self.rules = {"runtime": set(), "permanent": set()}
        self.zone = {"target": "default", "interfaces": "lab0", "services": "ssh"}
        self.other_zones = {}
        self.extra_rules, self.foreign_units, self.images = [], set(), True
        self.metrics, self.direct, self.services = {}, "", {"grafana": "3000/tcp"}
        self.inspect_errors = set()
        self.stop_failure = False
        self.policies, self.no_zone = (
            {"allow-host-ipv6": IPV6_POLICY},
            ("", 2, "no zone"),
        )

    def __call__(self, *argv, check=True):
        argv = [str(a) for a in argv]
        self.calls.append(argv)
        if argv[0] == "openssl":
            return REAL_SH(*argv, check=check)
        command = argv[2:] if argv[:2] == ["sudo", "-A"] else argv
        out, code, err = self.respond(command)
        if check and code:
            raise controller.Refused(f"{' '.join(argv[:4])} failed: {err}")
        return subprocess.CompletedProcess(argv, code, out, err)

    def respond(self, argv):
        tool, rest = argv[0], argv[1:]
        if tool == "podman":
            return self.podman(rest)
        if tool == "systemctl":
            return self.systemctl(rest[1:])
        if tool == "loginctl":
            linger = self.test.linger / self.test.user
            linger.touch() if rest == ["enable-linger"] else linger.unlink()
            return "", 0, ""
        if tool == "ip":
            return f"2: {rest[-1]}    inet 10.77.0.10/24 brd 10.77.0.255\n", 0, ""
        if tool == "firewall-cmd":
            return self.firewall(rest)
        raise AssertionError(f"unexpected command {argv}")

    def podman(self, rest):
        kind, verb = rest[0], rest[1]
        if (kind, verb) == ("image", "exists"):
            return "", 0 if self.images else 1, ""
        if verb == "inspect":
            if (kind, rest[2]) in self.inspect_errors:
                return "", 125, "simulated inspect failure"
            labels = self.objects.get((kind, rest[2]))
            if labels is None:
                return "", 125, "no such object"
            key = {"container": "Config", "secret": "Spec"}.get(kind)
            item = {key: {"Labels": labels}} if key else {"Labels": labels}
            return json.dumps([item]), 0, ""
        if verb == "exists":
            return "", int((kind, rest[2]) not in self.objects), ""
        if verb == "create":
            label = rest[rest.index("--label") + 1].split("=", 1)
            self.objects[(kind, rest[rest.index("--label") + 2])] = dict([label])
            return "", 0, ""
        raise AssertionError(rest)

    def systemctl(self, rest):
        verb, names = rest[0], rest[1:]
        if verb == "show":
            names = [n for n in names if not n.startswith("-p") and "Path" not in n]
            names = [n for n in names if n not in ("LoadState", "DropInPaths")]
            blocks = []
            for name in names:
                path = self.test.unit_path(name)
                found = name in self.foreign_units or (path and path.exists())
                where = "/etc/elsewhere" if name in self.foreign_units else str(path)
                source = where if where.endswith((".pod", ".container")) else ""
                blocks.append(
                    f"LoadState={'loaded' if found else 'not-found'}\n"
                    f"FragmentPath={'' if source or not found else where}\n"
                    f"SourcePath={source if found else ''}\nDropInPaths=\n"
                )
            return "\n".join(blocks), 0, ""
        if verb == "is-active":
            state = "active" if names[0] in self.active else "inactive"
            return state + "\n", 0 if state == "active" else 3, ""
        if verb in ("start", "restart"):
            self.active |= set(names)
        if verb == "stop":
            if self.stop_failure:
                return "", 1, "simulated stop failure"
            self.active -= set(names)
        return "", 0, ""

    def firewall(self, rest):
        where = "permanent" if "--permanent" in rest else "runtime"
        last = rest[-1]
        if last == "--state":
            return "running\n", 0, ""
        if last.startswith("--get-zone-of-interface="):
            return self.no_zone if where == "permanent" else ("home\n", 0, "")
        if last == "--get-zones":
            return " ".join(["home", *sorted(self.other_zones)]) + "\n", 0, ""
        if last == "--get-policies":
            return " ".join(self.policies) + "\n", 0, ""
        if last.startswith("--info-policy="):
            name = last.split("=")[1]
            return f"{name}\n{self.policies[name]}", 0, ""
        if last.startswith("--get-all-"):
            return (self.direct if last.endswith("rules") else ""), 0, ""
        if last == "--list-all":
            zone = next(x.split("=", 1)[1] for x in rest if x.startswith("--zone="))
            if zone == "home":
                values = self.zone
                listed = [*self.rules[where], *self.extra_rules]
            else:
                configured = self.other_zones[zone]
                values = configured.get(where, configured).get("fields", {})
                listed = configured.get(where, configured).get("rules", [])
            rules = "\n".join(f"\t{rule}" for rule in listed)
            fields = "".join(f"  {key}: {value}\n" for key, value in values.items())
            return f"{zone} (active)\n{fields}  rich rules: \n{rules}\n", 0, ""
        if last.startswith("--info-service="):
            name = last.split("=")[1]
            return f"{name}\n  ports: {self.services.get(name, '22/tcp')}\n", 0, ""
        verb, _, rule = last.partition("=")
        rule = rule.replace('/32"', '"')  # firewalld prints a single address bare
        if verb == "--add-rich-rule":
            self.rules[where].add(rule)
        elif verb == "--remove-rich-rule":
            self.rules[where].discard(rule)
        elif verb == "--query-rich-rule":
            return "", 0 if rule in self.rules[where] else 1, ""
        return "", 0, ""

    def fetch(self, url, cafile, password=None, data=None):
        path = url.split("/", 3)[3]
        self.calls.append(["fetch", url.split("/")[2], path.split("?")[0]])
        self.test.assertTrue(Path(cafile).exists())
        headers = http.client.HTTPMessage()
        if path == "api/health":
            return 200, headers, b'{"database": "ok"}'
        if "api/v1/query" in path and self.metrics.get("broken"):
            return 503, headers, b""
        if path == "login":
            headers["Set-Cookie"] = "grafana_session=x; Path=/; HttpOnly; Secure"
            return 200, headers, b"{}"
        if not password:
            return 401, headers, b""
        if "api/v1/query" not in path:
            return 200, headers, b"{}"
        return 200, headers, json.dumps(self.query(path)).encode()

    def query(self, path):
        expr = path.split("query=", 1)[1]
        rows = []
        for node in self.test.site["subjects"]:
            label = node["label"]
            metrics = {"up": "1", "age": "0", "nodename": node["expected_host"]}
            metrics.update(self.metrics.get(label, {}))
            metric = {"instance": label}
            if expr.startswith("up"):
                rows.append({"metric": metric, "value": [0, metrics["up"]]})
            elif expr.startswith("timestamp"):
                stamp = controller.time.time() - float(metrics["age"])
                rows.append({"metric": metric, "value": [0, str(stamp)]})
            elif expr.startswith("node_uname_info"):
                rows.append({"metric": {**metric, "nodename": metrics["nodename"]}})
            elif expr.startswith("count"):
                for name in controller.REQUIRED:
                    rows.append({"metric": {**metric, "__name__": name}})
        return {"data": {"result": rows}}

    def index(self, *prefix):
        return next(
            i for i, c in enumerate(self.calls) if c[: len(prefix)] == list(prefix)
        )

    def privileged(self):
        return [c for c in self.calls if c[0] == "sudo"]


class Controller(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.tmp = Path(temporary.name)
        self.home, self.linger = self.tmp / "home", self.tmp / "linger"
        self.home.mkdir()
        self.linger.mkdir()
        release = self.tmp / "os-release"
        release.write_text("ID=fedora\nVERSION_ID=44\n")
        self.aliases = self.tmp / "aliases"
        self.aliases.write_text("Host workstation\n")
        self.user = controller.pwd.getpwuid(os.getuid()).pw_name
        self.site = site_from()
        self.host = Host(self)
        self.subjects = Subjects(self.host)
        dashboard = types.ModuleType("hmos.dashboard")
        dashboard.files = dashboard_files
        umask = os.umask(0o022)
        self.addCleanup(os.umask, umask)
        for target in (
            mock.patch.object(Path, "home", lambda: self.home),
            mock.patch.object(controller, "OS_RELEASE", release),
            mock.patch.object(controller, "LINGER", self.linger),
            mock.patch.object(controller, "sh", self.host),
            mock.patch.object(controller, "fetch", self.host.fetch),
            mock.patch.object(controller, "bindable", lambda host, port: None),
            mock.patch.object(controller.shutil, "which", lambda tool: tool),
            mock.patch.object(controller.time, "sleep", lambda seconds: None),
            mock.patch.object(controller.platform, "machine", lambda: "x86_64"),
            mock.patch.dict(controller.WAIT, {"grafana": 0, "subjects": 0}),
            mock.patch.object(hmos, "subjects", self.subjects, create=True),
            mock.patch.object(hmos, "dashboard", dashboard, create=True),
            mock.patch.dict(
                sys.modules,
                {"hmos.subjects": self.subjects, "hmos.dashboard": dashboard},
            ),
        ):
            target.start()
            self.addCleanup(target.stop)
        self.layout = units.Layout("lab", self.home)

    def unit_path(self, name):
        L = self.layout
        if name == L.pod_unit:
            return L.quadlets / "hmos-lab.pod"
        if name in L.services.values():
            return L.quadlets / name.replace(".service", ".container")
        return L.units / name

    def run_action(self, action, site=None, **options):
        site = site or self.site
        labels = [n["label"] for n in site["subjects"]]
        values = {"instance": "lab", "ssh_config": self.aliases, "approve_host": labels}
        values |= {"publish": False, "allow_linger": False, "cert_file": None}
        values |= {"keep_exporters": False, "verify": False, "cancel": False}
        values |= {"key_file": None, "approve_server": True} | options
        out, err = io.StringIO(), io.StringIO()
        start = len(self.host.calls)
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = controller.main(
                action, site, monitor.render(site), argparse.Namespace(**values)
            )
        self.new_calls = self.host.calls[start:]
        return code, out.getvalue() + err.getvalue()

    def manifest(self):
        return json.loads(self.layout.manifest.read_text())

    def mutations(self):
        changing = ("create", "start", "restart", "stop", "daemon-reload", "manage")
        rule = ("--add-rich-rule=", "--remove-rich-rule=")
        return [
            c
            for c in self.new_calls
            if set(c) & set(changing) or c[-1].startswith(rule)
        ]

    def managed_fleet(self):
        """Use the real subject and exporter state machines, with no SSH or services."""
        self.enterContext(contextlib.redirect_stderr(io.StringIO()))
        guests = {}
        for node, mode in zip(
            self.site["subjects"], ("manual", "assisted"), strict=True
        ):
            node["mode"] = mode
            label, name = node["label"], node["expected_host"]
            guests[label] = FakeHost(self.tmp / label, name)
            exporter.run(guests[label], "apply", name, "lab")

        def check(node, config, instance, action):
            self.assertEqual(action, "check")
            self.assertEqual(config, self.layout.ssh_config)
            self.host.calls.append(["check", node["label"]])
            return exporter.run(
                guests[node["label"]], action, node["expected_host"], instance
            )

        self.enterContext(mock.patch.object(real_subjects, "_call", check))
        self.enterContext(
            mock.patch.object(real_subjects, "ssh_config", self.subjects.ssh_config)
        )
        self.enterContext(mock.patch.object(hmos, "subjects", real_subjects))
        self.enterContext(
            mock.patch.dict(sys.modules, {"hmos.subjects": real_subjects})
        )
        return guests

    def test_apply_private_then_noop_reapply(self):
        code, output = self.run_action("apply")
        self.assertEqual(code, 0, output)
        L, m = self.layout, self.manifest()
        self.assertEqual(m["phase"], "applied")
        modes = {
            L.state: 0o700,
            L.secrets: 0o700,
            L.ssh_config: 0o600,
            L.password: 0o600,
            L.key: 0o600,
            L.cert: 0o644,
            L.cert.parent: 0o755,
            L.prometheus: 0o755,
            L.prometheus / "prometheus.yml": 0o644,
            L.provisioning / "boards": 0o755,
            L.quadlets / "hmos-lab.pod": 0o600,
            L.units / L.tunnel("node-b"): 0o600,
        }
        for path, mode in modes.items():
            self.assertEqual(path.stat().st_mode & 0o777, mode, path)
        self.assertEqual(self.host.privileged(), [], "private apply needs no sudo")
        self.assertLess(
            self.host.index("manage", "node-b"),
            self.host.index("systemctl", "--user", "start"),
        )
        self.assertNotIn("10.77.0.10:3000", (L.quadlets / "hmos-lab.pod").read_text())
        self.assertIn(("secret", "hmos-lab-admin"), self.host.objects)
        self.assertEqual(
            self.host.objects[("volume", "hmos-lab-grafana")], {units.LABEL: "lab"}
        )
        self.assertIn("https://127.0.0.1:3000/\n", output)
        self.assertNotIn(L.password.read_text(), output)
        password, files = L.password.read_text(), m["files"]

        code, output = self.run_action("apply")
        self.assertEqual(code, 0, output)
        self.assertIn("0 file(s) changed; restarted: none", output)
        verbs = [c[2] for c in self.new_calls if c[0] == "systemctl"]
        self.assertNotIn("restart", verbs)
        self.assertNotIn("daemon-reload", verbs)
        self.assertFalse([c for c in self.new_calls if "create" in c])
        self.assertEqual(
            (L.password.read_text(), self.manifest()["files"]), (password, files)
        )

    def test_changed_interval_restarts_only_the_affected_containers(self):
        self.run_action("apply")
        code, output = self.run_action(
            "apply", site_from(EXAMPLE.replace("= 30\n", "= 15\n"))
        )
        self.assertEqual(code, 0, output)
        restarts = [
            c[3:] for c in self.new_calls if c[:3] == ["systemctl", "--user", "restart"]
        ]
        self.assertEqual(
            restarts, [["hmos-lab-grafana.service", "hmos-lab-prometheus.service"]]
        )
        config = json.loads((self.layout.prometheus / "prometheus.yml").read_text())
        self.assertEqual(config["global"]["scrape_interval"], "15s")

    def test_publish_verifies_first_and_private_reapply_withdraws_first(self):
        code, output = self.run_action("apply", publish=True)
        self.assertEqual(code, 0, output)
        rule = (
            'rule family="ipv4" source address="10.77.0.0/24" destination '
            'address="10.77.0.10" port port="3000" protocol="tcp" accept'
        )
        self.assertEqual(self.host.rules, {"runtime": {rule}, "permanent": {rule}})
        first_change = next(
            i for i, c in enumerate(self.host.calls) if c[-1].startswith("--add-rich")
        )
        for where in ("127.0.0.1:3000", "10.77.0.10:3000"):
            self.assertLess(self.host.index("fetch", where, "api/user"), first_change)
        self.assertIn(
            "PublishPort=10.77.0.10:3000:3000",
            (self.layout.quadlets / "hmos-lab.pod").read_text(),
        )
        self.assertEqual({c[2] for c in self.host.privileged()}, {"firewall-cmd"})
        self.assertIn("https://10.77.0.10:3000/\n", output)

        code, output = self.run_action("apply")
        self.assertEqual(code, 0, output)
        self.assertEqual(self.host.rules, {"runtime": set(), "permanent": set()})
        mutations = self.mutations()
        self.assertEqual(mutations[0][:3], ["sudo", "-A", "firewall-cmd"])
        self.assertIn("--remove-rich-rule=" + rule, mutations[0])

    def test_firewall_conflicts_refuse_before_any_change(self):
        cases = {
            "other interface": {"zone": {"interfaces": "lab0 wlan0"}},
            "accept target": {"zone": {"target": "ACCEPT"}},
            "open range": {"zone": {"ports": "2000-4000/tcp"}},
            "tcp source ports": {"zone": {"source-ports": "1024-65535/tcp"}},
            "source binding": {"zone": {"sources": "10.0.0.0/8"}},
            "forward": {"zone": {"forward-ports": "port=443:proto=tcp:toport=3000"}},
            "blanket rich": {
                "rules": ['rule family="ipv4" source address="10.9.0.0/16" accept']
            },
            "service rich": {
                "rules": ['rule family="ipv4" service name="grafana" accept']
            },
            "unowned copy": {"rules": [OURS]},
            "policy": {
                "policies": {
                    "open": "  target: ACCEPT\n  ingress-zones: home\n  egress-zones: HOST\n"
                }
            },
            "direct rule": {"direct": "ipv4 filter INPUT 0 -p tcp -j ACCEPT\n"},
            "permanent zone": {"no_zone": ("public\n", 0, "")},
        }
        for name, case in cases.items():
            with self.subTest(name):
                self.host.zone = {
                    "target": "default",
                    "interfaces": "lab0",
                    **case.get("zone", {}),
                }
                self.host.extra_rules = case.get("rules", [])
                self.host.policies = {
                    "allow-host-ipv6": IPV6_POLICY,
                    **case.get("policies", {}),
                }
                self.host.direct = case.get("direct", "")
                self.host.no_zone = case.get("no_zone", ("", 2, "no zone"))
                code, output = self.run_action("apply", publish=True)
                self.assertEqual(code, 1, output)
                self.assertRegex(output, "conflicts|permanent zone is not home")
                self.assertEqual(self.mutations(), [])
                self.assertFalse(self.layout.state.exists())

    def test_publish_on_transient_bridge_for_one_client(self):
        site = site_from(EXAMPLE.replace('"10.77.0.0/24"', '"10.77.0.5/32"'))
        self.host.no_zone = ("no zone\n", 2, "")
        self.host.extra_rules = [
            'rule family="ipv4" source address="10.77.0.9" port port="22" protocol="tcp" accept',
            'rule family="ipv4" icmp-type name="echo-request" accept',
            'rule family="ipv6" source address="fd00::/8" accept',
        ]
        for attempt in ("first", "owned rule recognized on reapply"):
            with self.subTest(attempt):
                code, output = self.run_action("apply", site, publish=True)
                self.assertEqual(code, 0, output)
        (rule,) = self.host.rules["runtime"]
        self.assertIn('source address="10.77.0.5" destination', rule)
        self.assertFalse([c for c in self.host.calls if c[0] == "firewall-cmd"])

    def test_source_bound_zone_bypass_and_status_drift_are_refused(self):
        bypass = {
            "fields": {"target": "ACCEPT", "sources": "10.88.0.0/16"},
            "rules": [],
        }
        self.host.other_zones["trusted"] = bypass
        code, output = self.run_action("apply", publish=True)
        self.assertEqual(code, 1, output)
        self.assertIn("source zone trusted", output)
        self.assertEqual(self.mutations(), [])
        self.assertFalse(self.layout.state.exists())

        self.host.other_zones["trusted"] = {
            "fields": {"target": "default", "sources": "10.88.0.0/16"},
            "rules": [],
        }
        self.host.policies["trusted-host"] = (
            "  target: ACCEPT\n  ingress-zones: trusted\n  egress-zones: HOST\n"
        )
        code, output = self.run_action("apply", publish=True)
        self.assertEqual(code, 1, output)
        self.assertIn("source zone trusted", output)
        self.assertIn("policy trusted-host", output)
        self.assertEqual(self.mutations(), [])

        self.host.policies = {"allow-host-ipv6": IPV6_POLICY}
        self.host.other_zones["trusted"] = {
            "runtime": {"fields": {"target": "default"}, "rules": []},
            "permanent": bypass,
        }
        code, output = self.run_action("apply", publish=True)
        self.assertEqual(code, 1, output)
        self.assertIn("source zone trusted", output)
        self.assertIn("permanent", output)
        self.assertEqual(self.mutations(), [])

        self.host.other_zones.clear()
        self.assertEqual(self.run_action("apply", publish=True)[0], 0)
        recorded = set(self.host.rules["runtime"])
        self.host.rules["runtime"].clear()
        code, output = self.run_action("status")
        self.assertEqual(code, 1, output)
        self.assertIn("recorded rich rule is missing", output)
        self.host.rules["runtime"] = recorded
        self.host.extra_rules = [
            'rule family="ipv4" source address="10.88.0.0/16" accept'
        ]
        code, output = self.run_action("status")
        self.assertEqual(code, 1, output)
        self.assertIn("rich rule", output)
        self.host.extra_rules.clear()
        self.host.other_zones["trusted"] = bypass
        code, output = self.run_action("status")
        self.assertEqual(code, 1, output)
        self.assertIn("source zone trusted", output)

    def test_credentials_never_follow_redirects(self):
        self.run_action("apply")
        seen = {}

        class Opener:
            def open(self, request, timeout):
                seen["auth"] = request.get_header("Authorization")
                raise urllib.error.HTTPError(request.full_url, 302, "Found", {}, None)

        def build(*handlers):
            seen["handlers"] = handlers
            return Opener()

        with mock.patch.object(controller.urllib.request, "build_opener", build):
            status = REAL_FETCH(
                "https://127.0.0.1:3000/api/user", self.layout.cert, "pw"
            )[0]
        self.assertEqual((status, seen["auth"][:6]), (302, "Basic "))
        self.assertTrue(
            any(isinstance(h, controller.NoRedirect) for h in seen["handlers"])
        )
        self.assertIsNone(
            controller.NoRedirect().redirect_request(None, None, 302, "", {}, "/")
        )

    def test_unmanaged_files_objects_and_units_are_refused(self):
        self.layout.quadlets.mkdir(parents=True)
        (self.layout.quadlets / "hmos-lab.pod").write_text("[Pod]\n")
        code, output = self.run_action("apply")
        self.assertIn("unmanaged or locally edited", output)
        (self.layout.quadlets / "hmos-lab.pod").unlink()
        for setup, expected in (
            (
                lambda: self.host.objects.update({("volume", "hmos-lab-grafana"): {}}),
                "podman volume",
            ),
            (
                lambda: self.host.foreign_units.add("hmos-lab-tunnel-node-a.service"),
                "already exists",
            ),
        ):
            self.host.objects.clear()
            self.host.foreign_units.clear()
            setup()
            code, output = self.run_action("apply")
            self.assertEqual(code, 1)
            self.assertIn(expected, output)
            self.assertEqual(self.mutations(), [])
        self.host.images = False
        self.host.foreign_units.clear()
        self.assertIn("never pulls", self.run_action("apply")[1])

    def test_drift_refuses_apply_and_remove_until_restored(self):
        self.run_action("apply")
        config = self.layout.prometheus / "prometheus.yml"
        original = config.read_text()
        config.write_text(original + "# edited\n")
        for action in ("apply", "remove"):
            code, output = self.run_action(action)
            self.assertEqual(code, 1)
            self.assertIn(str(config), output)
            self.assertEqual(self.mutations(), [])
        code, output = self.run_action("status")
        self.assertIn("changed outside this tool", output)
        config.write_text(original)
        self.assertEqual(self.run_action("apply")[0], 0)

    def test_topology_change_requires_remove_but_keeps_history(self):
        self.run_action("apply")
        moved = site_from(EXAMPLE.replace("19101", "19102"))
        code, output = self.run_action("apply", moved)
        self.assertIn("topology changed", output)
        self.assertEqual(self.run_action("remove")[0], 0)
        code, output = self.run_action("apply", moved)
        self.assertEqual(code, 0, output)
        creates = [c for c in self.new_calls if "create" in c]
        self.assertEqual(creates, [], "credentials and volumes are reused")

    def test_alias_change_requires_remove_before_contact_or_mutation(self):
        self.site = site_from(EXAMPLE.replace('"manual"', '"assisted"'))
        self.assertEqual(self.run_action("apply")[0], 0)
        original = self.layout.ssh_config.read_text()
        self.subjects.extra = "Host gateway2\n"

        code, output = self.run_action("apply")
        self.assertEqual(code, 1, output)
        self.assertIn("SSH settings or routes changed", output)
        self.assertEqual(self.mutations(), [])
        self.assertEqual(self.layout.ssh_config.read_text(), original)

        code, output = self.run_action("status")
        self.assertEqual(code, 1, output)
        self.assertIn("remove it before applying the new route", output)
        self.assertNotIn("pending change (run apply)", output)

        code, output = self.run_action("update-exporter", approve_host=["node-b"])
        self.assertEqual(code, 1, output)
        self.assertIn("remove --keep-exporters", output)
        self.assertEqual(self.mutations(), [])

        self.subjects.extra = ""
        self.assertEqual(self.run_action("remove", keep_exporters=True)[0], 0)
        self.subjects.extra = "Host gateway2\n"
        code, output = self.run_action("apply")
        self.assertEqual(code, 0, output)
        self.assertIn("Host gateway2", self.layout.ssh_config.read_text())

    def test_route_change_keeps_managed_exporters_and_full_removal_still_releases(self):
        guests = self.managed_fleet()
        self.assertEqual(self.run_action("apply", publish=True)[0], 0)
        before = [guest.mutations() for guest in guests.values()]
        code, out = self.run_action("remove", keep_exporters=True)
        self.assertEqual(code, 0, out)
        self.assertIn("Kept exporters", out)
        self.assertFalse(self.host.active)
        self.assertFalse(any(self.host.rules.values()))
        self.assertFalse(any(c[0] == "check" for c in self.new_calls))
        self.assertFalse(self.layout.ssh_config.exists())
        self.assertNotIn("ssh", self.manifest())
        self.assertEqual(self.run_action("remove", keep_exporters=True)[0], 0)

        self.site["subjects"][1]["expected_host"] = "another-host"
        code, out = self.run_action("apply")
        self.assertEqual(code, 1, out)
        self.assertIn("retained", out)
        self.assertFalse(self.new_calls)
        self.site["subjects"][1]["expected_host"] = "machine-b"
        self.subjects.extra = "Host gateway2\n"
        code, out = self.run_action("apply", publish=True)
        self.assertEqual(code, 0, out)
        self.assertEqual([g.mutations() for g in guests.values()], before)
        self.assertTrue(all(g.active == "active" for g in guests.values()))
        self.assertTrue(all(self.host.rules.values()))

        for label, guest in guests.items():
            code, out = self.run_action("remove")
            self.assertEqual(code, 1, out)
            self.assertIn(f"Waiting for the handoff on {label}", out)
            exporter.run(guest, "remove", guest.nodename, "lab")
        self.assertEqual(self.run_action("remove")[0], 0)
        self.assertTrue(all(exporter.load_state(g) is None for g in guests.values()))
        self.assertTrue(
            all(g.nevra and g.active == "inactive" for g in guests.values())
        )

    def test_interrupted_removal_cannot_switch_exporter_policy(self):
        self.assertEqual(self.run_action("apply")[0], 0)
        self.host.stop_failure = True
        self.assertEqual(self.run_action("remove", keep_exporters=True)[0], 1)
        self.host.stop_failure = False
        code, out = self.run_action("remove")
        self.assertEqual(code, 1, out)
        self.assertIn("--keep-exporters", out)
        self.assertFalse(self.new_calls)
        self.assertEqual(self.run_action("remove", keep_exporters=True)[0], 0)
        self.assertFalse([c for c in self.new_calls if c[0] == "manage"])

    def test_interrupted_replacement_pins_new_route_before_first_write(self):
        self.assertEqual(self.run_action("apply")[0], 0)
        old = self.manifest()["ssh"]
        self.assertEqual(self.run_action("remove", keep_exporters=True)[0], 0)
        self.subjects.extra = "Host replacement\n"
        write = controller.write

        def interrupt(path, data, mode):
            if path == self.layout.ssh_config:
                raise OSError("interrupted SSH write")
            write(path, data, mode)

        with mock.patch.object(controller, "write", interrupt):
            code, out = self.run_action("apply")
        self.assertEqual(code, 1, out)
        self.assertIn("interrupted SSH write", out)
        journal = self.manifest()
        self.assertNotEqual(journal["ssh"], old)
        # A controller upgraded mid-replacement may still have the removed hash.
        journal["ssh"] = old
        self.layout.manifest.write_text(json.dumps(journal))
        self.subjects.extra = "Host different\n"
        self.assertEqual(self.run_action("apply")[0], 1)
        self.assertFalse(self.new_calls)
        self.subjects.extra = "Host replacement\n"
        code, out = self.run_action("apply")
        self.assertEqual(code, 0, out)
        self.assertEqual(
            self.manifest()["ssh"], controller.digest(self.layout.ssh_config)
        )

    def test_missing_ssh_hash_recovers_from_managed_file_journal(self):
        self.assertEqual(self.run_action("apply")[0], 0)
        manifest = self.manifest()
        manifest.pop("ssh")
        self.layout.manifest.write_text(json.dumps(manifest))

        self.assertEqual(self.run_action("status")[0], 0)
        self.subjects.extra = "Host gateway2\n"
        code, output = self.run_action("apply")
        self.assertEqual(code, 1, output)
        self.assertIn("SSH settings or routes changed", output)
        self.assertEqual(self.mutations(), [])

        self.subjects.extra = ""
        code, output = self.run_action("apply")
        self.assertEqual(code, 0, output)
        self.assertEqual(
            self.manifest()["ssh"], controller.digest(self.layout.ssh_config)
        )

    def test_missing_all_ssh_records_requires_manual_recovery(self):
        self.assertEqual(self.run_action("apply")[0], 0)
        manifest = self.manifest()
        manifest.pop("ssh")
        manifest["files"].pop(str(self.layout.ssh_config))
        self.layout.manifest.write_text(json.dumps(manifest))

        code, output = self.run_action("status")
        self.assertEqual(code, 1, output)
        self.assertIn("restore it from backup or remove the instance by hand", output)
        for action in ("apply", "remove"):
            code, output = self.run_action(action)
            self.assertEqual(code, 1, output)
            self.assertIn("restore", output)

    def test_interrupted_apply_resumes(self):
        self.subjects.fail["node-b"] = RuntimeError("route to builder failed")
        code, output = self.run_action("apply")
        self.assertEqual(code, 1)
        self.assertIn("route to builder failed", output)
        self.assertEqual(self.manifest()["phase"], "applying")
        code, output = self.run_action("apply")
        self.assertEqual(code, 0, output)
        self.assertEqual(self.manifest()["phase"], "applied")

    def test_handoff_stops_before_the_stack_and_later_subjects(self):
        self.subjects.handoff.add("node-a")
        code, output = self.run_action("apply", publish=True)
        self.assertEqual(code, 1)
        self.assertIn("run the helper on node-a", output)
        self.assertEqual(
            [c[1] for c in self.host.calls if c[0] == "manage"], ["node-a"]
        )
        self.assertFalse([c for c in self.host.calls if "start" in c or "create" in c])
        self.assertFalse((self.layout.quadlets / "hmos-lab.pod").exists())
        self.assertEqual(self.host.rules["runtime"], set())
        self.assertEqual(self.manifest()["phase"], "applying")
        self.subjects.handoff.clear()
        self.assertEqual(self.run_action("apply", publish=True)[0], 0)

    def test_remove_waits_for_a_handoff_then_resumes(self):
        self.run_action("apply", publish=True)
        self.subjects.handoff.add("node-a")
        code, output = self.run_action("remove")
        self.assertEqual(code, 1)
        self.assertEqual([c[1] for c in self.new_calls if c[0] == "manage"], ["node-a"])
        self.assertEqual(self.manifest()["phase"], "removing")
        self.assertEqual(self.host.rules["permanent"], set())
        self.assertTrue(self.layout.ssh_config.exists())
        self.assertFalse((self.layout.quadlets / "hmos-lab.pod").exists())
        self.assertIn("must finish", self.run_action("apply")[1])
        self.subjects.handoff.clear()
        code, output = self.run_action("remove")
        self.assertEqual(code, 0, output)
        self.assertEqual(self.manifest()["phase"], "removed")
        self.assertEqual(self.manifest()["files"], {})
        self.assertFalse(self.layout.prometheus.exists())
        for kept in (self.layout.password, self.layout.key, self.layout.cert):
            self.assertTrue(kept.exists(), kept)
        self.assertNotIn("rm", {c[1] for c in self.host.calls if c[0] == "podman"})

    def test_remove_keeps_recovery_files_until_services_stop(self):
        self.assertEqual(self.run_action("apply")[0], 0)
        self.host.stop_failure = True
        code, output = self.run_action("remove")
        self.assertEqual(code, 1, output)
        self.assertIn("owned services did not stop", output)
        self.assertEqual(self.manifest()["phase"], "removing")
        self.assertTrue((self.layout.quadlets / "hmos-lab.pod").exists())
        self.assertTrue(self.host.active)

        self.host.stop_failure = False
        code, output = self.run_action("remove")
        self.assertEqual(code, 0, output)
        self.assertEqual(self.manifest()["phase"], "removed")
        self.assertFalse(self.host.active)

    def test_remove_fails_closed_on_podman_inspection_and_orphaned_workload(self):
        self.assertEqual(self.run_action("apply")[0], 0)
        pod = ("pod", self.layout.prefix)
        self.host.objects[pod] = {units.LABEL: "lab"}
        self.host.inspect_errors.add(pod)
        code, output = self.run_action("remove")
        self.assertEqual(code, 1, output)
        self.assertIn("podman pod", output)
        self.assertIn("inspect failed", output)
        self.assertTrue((self.layout.quadlets / "hmos-lab.pod").exists())

        self.host.inspect_errors.clear()
        code, output = self.run_action("remove")
        self.assertEqual(code, 1, output)
        self.assertIn("owned workloads did not stop", output)
        self.assertTrue((self.layout.quadlets / "hmos-lab.pod").exists())

        del self.host.objects[pod]
        code, output = self.run_action("remove")
        self.assertEqual(code, 0, output)

    def test_remove_checks_orphaned_workloads_after_unit_files_are_gone(self):
        self.assertEqual(self.run_action("apply")[0], 0)
        manifest = self.manifest()
        for path in self.ctl().unit_files().values():
            if str(path) in manifest["files"]:
                path.unlink()
                manifest["files"].pop(str(path))
        manifest["phase"] = "removing"
        self.layout.manifest.write_text(json.dumps(manifest))
        self.host.active.clear()
        pod = ("pod", self.layout.prefix)
        self.host.objects[pod] = {units.LABEL: "lab"}

        code, output = self.run_action("remove")
        self.assertEqual(code, 1, output)
        self.assertIn("owned workloads did not stop", output)
        del self.host.objects[pod]
        self.assertEqual(self.run_action("remove")[0], 0)

    def test_remove_refuses_changed_routes_and_spares_unrecorded_units(self):
        self.subjects.handoff.add("node-a")
        self.run_action("apply")
        foreign = self.layout.units / "hmos-lab-tunnel-node-b.service"
        foreign.parent.mkdir(parents=True)
        foreign.write_text("[Service]\nExecStart=/usr/bin/true\n")
        self.subjects.handoff.clear()
        self.subjects.extra = "Host gateway2\n"
        code, output = self.run_action("remove")
        self.assertEqual(code, 1)
        self.assertIn("differ from the applied instance", output)
        self.assertEqual(self.mutations(), [])
        self.subjects.extra = ""
        code, output = self.run_action("remove")
        self.assertEqual(code, 0, output)
        self.assertTrue(foreign.exists())
        self.assertFalse([c for c in self.new_calls if "stop" in c])

    def test_publication_needs_every_subject_healthy(self):
        for metrics in (
            {"node-a": {"nodename": "impostor"}},
            {"node-b": {"up": "0"}},
            {"broken": True},
        ):
            with self.subTest(metrics):
                self.host.metrics = metrics
                code, output = self.run_action("apply", publish=True)
                self.assertEqual(code, 1)
                self.assertIn("not publishing", output)
                self.assertEqual(self.host.rules["runtime"], set())

    def test_preview_is_one_assisted_host_and_changes_nothing(self):
        assisted = site_from(EXAMPLE.replace('"manual"', '"assisted"'))
        code, output = self.run_action(
            "preview", assisted, approve_host=["node-b"], approve_server=False
        )
        self.assertEqual(code, 0, output)
        calls = [c for c in self.new_calls if c[0] == "manage"]
        self.assertEqual(calls, [["manage", "node-b", "preview", "lab"]])
        self.assertFalse(self.layout.state.exists())
        self.assertEqual(list(self.layout.root.iterdir()), [self.layout.root / ".lock"])
        code, output = self.run_action("preview", approve_host=["node-b"])
        self.assertIn("previews need an assisted subject", output)

    def test_startup_delay_is_retried_but_a_wrong_certificate_is_final(self):
        answers = [ConnectionRefusedError("starting"), None]
        real = self.host.fetch

        def flaky(url, *args, **kwargs):
            error = answers.pop(0) if url.endswith("api/health") and answers else None
            if error:
                raise urllib.error.URLError(error)
            return real(url, *args, **kwargs)

        with mock.patch.dict(controller.WAIT, {"grafana": 60, "poll": 0}):
            with mock.patch.object(controller, "fetch", flaky):
                self.assertEqual(self.run_action("apply", publish=True)[0], 0)
            answers[:] = [ssl.SSLCertVerificationError("mismatch")] * 9
            self.layout.cert.write_text(self.layout.cert.read_text())
            with mock.patch.object(controller, "fetch", flaky):
                code, output = self.run_action("apply", publish=True)
        self.assertEqual(code, 1)
        self.assertIn("TLS identity check failed", output)
        self.assertEqual(len(answers), 8, "not retried")

    def test_health_reports_each_failure_separately(self):
        self.run_action("apply")
        self.host.metrics = {"node-a": {"age": "999"}, "node-b": {"up": "0"}}
        code, output = self.run_action("status")
        self.assertEqual(code, 1)
        self.assertIn("FAIL node-a\n  - stale samples", output)
        self.assertIn("FAIL node-b\n  - not scraped", output)

    def test_interval_change_waits_for_each_subject_after_restart(self):
        self.assertEqual(self.run_action("apply")[0], 0)
        self.host.metrics = {"node-b": {"age": "5"}}
        self.assertEqual(self.run_action("status")[0], 0)
        changed = site_from(
            EXAMPLE.replace("interval_seconds = 30", "interval_seconds = 15")
        )
        code, output = self.run_action("apply", changed)
        self.assertEqual(code, 1)
        self.assertIn("ok node-a", output)
        self.assertIn("FAIL node-b\n  - stale samples", output)

    def test_serialized_by_lock(self):
        with controller.locked(self.layout.root):
            code, output = self.run_action("apply")
        self.assertEqual(code, 1)
        self.assertIn("in progress", output)

    def test_boot_startup_needs_explicit_linger_and_restores_it(self):
        boot = site_from(EXAMPLE.replace('"login"', '"boot"'))
        _, output = self.run_action("apply", boot)
        self.assertIn("--allow-linger", output)
        self.assertFalse((self.linger / self.user).exists())
        self.assertEqual(self.run_action("apply", boot, allow_linger=True)[0], 0)
        self.assertTrue((self.linger / self.user).exists())
        self.assertIn(
            "WantedBy=default.target",
            (self.layout.quadlets / "hmos-lab.pod").read_text(),
        )
        self.assertIn("lingering stays enabled", self.run_action("remove", boot)[1])
        self.assertTrue((self.linger / self.user).exists())
        self.assertEqual(self.run_action("remove", boot, allow_linger=True)[0], 0)
        self.assertFalse((self.linger / self.user).exists())

    def test_login_units_never_autostart_and_shared_linger_is_kept(self):
        (self.linger / self.user).touch()
        self.assertEqual(self.run_action("apply", allow_linger=True)[0], 0)
        for path in self.layout.quadlets.iterdir():
            self.assertNotIn("[Install]", path.read_text())
        code, output = self.run_action("status")
        self.assertEqual(code, 0, output)
        self.assertNotIn("linger", output)
        boot = site_from(EXAMPLE.replace('"login"', '"boot"'))
        self.run_action("remove")
        self.assertEqual(self.run_action("apply", boot)[0], 0)
        self.assertEqual(self.run_action("remove", boot, allow_linger=True)[0], 0)
        self.assertTrue((self.linger / self.user).exists())
        self.assertFalse([c for c in self.host.calls if c[0] == "loginctl"])

    def test_unsupported_platform_refused(self):
        controller.OS_RELEASE.write_text("ID=fedora\nVERSION_ID=45\n")
        _, output = self.run_action("apply")
        self.assertIn("only Fedora 44 x86_64", output)
        self.assertEqual(self.host.calls, [])

    def test_verify_update_requires_fresh_handoff_and_preserves_publication(self):
        guest = self.managed_fleet()["node-b"]
        self.assertEqual(self.run_action("apply", publish=True)[0], 0)
        rules = {k: v.copy() for k, v in self.host.rules.items()}
        active = self.host.active.copy()

        def update(verify=False):
            code, out = self.run_action(
                "update-exporter", approve_host=["node-b"], verify=verify
            )
            self.assertEqual(self.host.rules, rules)
            self.assertEqual(self.host.active, active)
            self.assertEqual(self.mutations(), [])
            self.assertNotIn(["check", "node-a"], self.new_calls)
            return code, out

        self.assertIn(
            "updates need an assisted subject",
            self.run_action("update-exporter", approve_host=["node-a"])[1],
        )
        self.assertEqual(update(verify=True)[0], 1)
        for transaction, expected in (
            (UPGRADE, "updated"),
            (None, "no package change"),
        ):
            guest.tx = transaction
            code, out = update()
            self.assertEqual(code, 1, out)
            self.assertIn("update-exporter --verify", out)
            self.assertNotIn("rerun apply", out.lower())
            request = self.manifest()["updates"]["node-b"]
            self.assertIn(f"update-exporter machine-b lab {request}", out)
            self.assertIn("pending exporter update", self.run_action("apply")[1])
            self.assertEqual(self.host.rules, rules)
            code, out = update(verify=True)
            self.assertEqual(code, 1, out)
            self.assertIn("not verified", out)
            self.assertNotIn("ok node-b", out)
            exporter.run(guest, "update-exporter", "machine-b", "lab", request)
            # The administrator lost the reply and repeated the same handoff.
            guest.tx = None
            exporter.run(guest, "update-exporter", "machine-b", "lab", request)
            with mock.patch.object(guest, "nevra", "node-exporter-1.0-1.fc44.x86_64"):
                self.assertIn("not verified", update(verify=True)[1])
            self.host.metrics["node-b"] = {"age": "60"}
            self.assertEqual(update(verify=True)[0], 1)
            self.host.metrics.clear()
            code, out = update(verify=True)
            self.assertEqual(code, 0, out)
            self.assertIn(expected, out)
            self.assertIn("ok node-b", out)
            self.assertEqual(update(verify=True)[0], 1)

    def test_cancel_update_does_not_contact_host_or_reuse_receipt(self):
        guest = self.managed_fleet()["node-b"]
        self.assertEqual(self.run_action("apply")[0], 0)
        args = {"approve_host": ["node-b"]}
        self.assertEqual(self.run_action("update-exporter", **args)[0], 1)
        old = self.manifest()["updates"]["node-b"]
        self.assertEqual(self.run_action("update-exporter", cancel=True, **args)[0], 0)
        self.assertEqual(self.new_calls, [])
        self.assertEqual(self.run_action("update-exporter", **args)[0], 1)
        guest.tx = None
        exporter.run(guest, "update-exporter", "machine-b", "lab", old)
        code, out = self.run_action("update-exporter", verify=True, **args)
        self.assertEqual(code, 1, out)
        self.assertIn("not verified", out)

    def test_generated_certificate_names_server_and_loopback(self):
        self.run_action("apply")
        server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        server.load_cert_chain(self.layout.cert, self.layout.key)
        for name in ("127.0.0.1", "10.77.0.10", "10.77.0.11"):
            client = ssl.create_default_context(cafile=str(self.layout.cert))
            buffers = [ssl.MemoryBIO() for _ in range(4)]
            near = client.wrap_bio(buffers[0], buffers[1], server_hostname=name)
            far = server.wrap_bio(buffers[2], buffers[3], server_side=True)
            try:
                for _ in range(6):
                    for side, outgoing, incoming in ((near, 1, 2), (far, 3, 0)):
                        with contextlib.suppress(ssl.SSLWantReadError):
                            side.do_handshake()
                        buffers[incoming].write(buffers[outgoing].read())
                outcome = "ok"
            except ssl.SSLCertVerificationError:
                outcome = "refused"
            self.assertEqual(outcome, "refused" if name.endswith(".11") else "ok", name)
        self.assertEqual(self.ctl().certificate_problems(30), [])
        moved = site_from(EXAMPLE.replace("10.77.0.10", "10.77.0.12"))
        problems = self.ctl(moved).certificate_problems(30)
        self.assertEqual(problems, ["certificate lacks IP SAN(s) 10.77.0.12"])

    def test_supplied_credentials_require_owned_regular_private_sources(self):
        self.assertEqual(self.run_action("apply")[0], 0)
        cert = self.tmp / "supplied-cert.pem"
        key = self.tmp / "supplied-key.pem"
        cert.write_bytes(self.layout.cert.read_bytes())
        key.write_bytes(self.layout.key.read_bytes())
        self.assertEqual(self.run_action("remove")[0], 0)
        supplied = site_from(
            EXAMPLE.replace('certificate = "generate"', 'certificate = "supplied"')
        )

        os.chmod(cert, 0o666)
        os.chmod(key, 0o600)
        code, output = self.run_action("apply", supplied, cert_file=cert, key_file=key)
        self.assertEqual(code, 1, output)
        self.assertIn("not writable by group or others", output)

        os.chmod(cert, 0o644)
        os.chmod(key, 0o644)
        code, output = self.run_action("apply", supplied, cert_file=cert, key_file=key)
        self.assertEqual(code, 1, output)
        self.assertIn("owner-only", output)

        os.chmod(key, 0o600)
        linked = self.tmp / "linked-key.pem"
        linked.symlink_to(key)
        code, output = self.run_action(
            "apply", supplied, cert_file=cert, key_file=linked
        )
        self.assertEqual(code, 1, output)
        self.assertIn("cannot securely open credential", output)

        self.layout.cert.unlink()
        self.layout.key.unlink()
        code, output = self.run_action("apply", supplied, cert_file=cert, key_file=key)
        self.assertEqual(code, 0, output)
        self.assertEqual(self.layout.cert.read_bytes(), cert.read_bytes())
        self.assertEqual(self.layout.key.read_bytes(), key.read_bytes())

    def ctl(self, site=None):
        site, values = (
            site or self.site,
            {"instance": "lab", "ssh_config": self.aliases},
        )
        return controller.Controller(
            site, monitor.render(site), argparse.Namespace(**values),
            self.subjects, sys.modules["hmos.dashboard"],
        )  # fmt: skip


class Render(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.home = Path(temporary.name)
        self.layout = units.Layout("lab", self.home)

    def render(self, text=EXAMPLE, published=False):
        site = site_from(text)
        return units.render(
            site, monitor.render(site), dashboard_files(site), self.layout, published
        )

    def test_slugs_and_paths(self):
        for bad in ("project", "Lab", "lab-1", "a" * 13, "1lab", ""):
            with self.subTest(bad), self.assertRaises(ValueError):
                units.Layout(bad, self.home)
        with self.assertRaises(ValueError):
            units.Layout("lab", Path("/home/a b"))
        self.assertEqual(
            self.layout.state, self.home / ".local/state/host-metrics-over-ssh/lab"
        )

    def test_pasta_maps_only_assigned_ports(self):
        self.assertEqual(units.spans([19101, 19100]), ["19100-19101"])
        self.assertEqual(units.spans([19105, 19100, 19101]), ["19100-19101", "19105"])
        pod = self.render()[self.layout.quadlets / "hmos-lab.pod"][0]
        self.assertIn("Network=pasta:-T,19100-19101\n", pod)
        pod = self.render(EXAMPLE.replace("19101", "19105"))[
            self.layout.quadlets / "hmos-lab.pod"
        ][0]
        self.assertIn("Network=pasta:-T,19100,-T,19105\n", pod)

    def test_units_pin_images_and_mount_private_copies(self):
        files = self.render()
        prometheus = files[self.layout.quadlets / "hmos-lab-prometheus.container"][0]
        grafana = files[self.layout.quadlets / "hmos-lab-grafana.container"][0]
        tunnel = files[self.layout.units / "hmos-lab-tunnel-node-b.service"][0]
        self.assertIn(f"Image={units.PROMETHEUS}\n", prometheus)
        self.assertIn(f"Image={units.GRAFANA}\n", grafana)
        for text in (prometheus, grafana):
            self.assertIn("Pull=never\n", text)
            self.assertNotIn("[Install]", text)
        boot = self.render(EXAMPLE.replace('"login"', '"boot"'))
        for name in ("hmos-lab.pod", "hmos-lab-prometheus.container"):
            self.assertIn(
                "[Install]\nWantedBy=default.target\n",
                boot[self.layout.quadlets / name][0],
            )
        self.assertIn(f"Volume={self.layout.prometheus}:/etc/hmos:ro,Z\n", prometheus)
        self.assertIn("--web.listen-address=127.0.0.1:19090", prometheus)
        self.assertIn("Environment=GF_AUTH_ANONYMOUS_ENABLED=false\n", grafana)
        self.assertIn("Environment=GF_SECURITY_COOKIE_SECURE=true\n", grafana)
        self.assertIn(
            "type=mount,uid=472,gid=0,mode=0400,target=/run/secrets/tls.key", grafana
        )
        self.assertIn(
            f"ExecStart=/usr/bin/ssh -NT -F {self.layout.ssh_config} -o BatchMode=yes "
            "-o ExitOnForwardFailure=yes -L 127.0.0.1:19101:127.0.0.1:9100 builder\n",
            tunnel,
        )
        self.assertNotIn("[Install]", tunnel)
        self.assertNotIn("gateway", tunnel)
        with self.assertRaises(ValueError):
            units.render(
                site_from(),
                {},
                {"../x": "", "boards/hosts.json": ""},
                self.layout,
                False,
            )

    @unittest.skipUnless(
        QUADLET.exists() and shutil.which("systemd-analyze"), "no quadlet"
    )
    def test_generated_units_pass_quadlet_and_systemd_checks(self):
        for path, (text, _) in self.render(published=True).items():
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text)
        env = {**os.environ, "QUADLET_UNIT_DIRS": str(self.layout.quadlets)}
        result = subprocess.run(
            [QUADLET, "-dryrun", "-user"],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        for name in ("hmos-lab-pod", "hmos-lab-prometheus", "hmos-lab-grafana"):
            self.assertIn(f"---{name}.service---", result.stdout)
        self.assertIn("--publish 10.77.0.10:3000:3000", result.stdout)
        tunnels = [str(p) for p in self.layout.units.glob("*.service")]
        result = subprocess.run(
            ["systemd-analyze", "--user", "verify", *tunnels],
            capture_output=True, text=True, check=False,
        )  # fmt: skip
        self.assertEqual(result.returncode, 0, result.stderr)


class Cli(unittest.TestCase):
    def invoke(self, *args, code=2):
        with tempfile.TemporaryDirectory() as tmp:
            inventory = Path(tmp) / "site.toml"
            inventory.write_text(EXAMPLE)
            home = Path(tmp) / "home"
            home.mkdir()
            result = subprocess.run(
                [ROOT / "monitor", *args, "--inventory", inventory],
                env={**os.environ, "HOME": str(home)},
                cwd=tmp,
                capture_output=True,
                text=True,
                timeout=20,
                check=False,
            )
            self.assertEqual(list(home.iterdir()), [], "no state written")
        self.assertEqual(result.returncode, code, result.stderr)
        self.assertNotIn("Traceback", result.stderr)
        return result.stdout + result.stderr

    def test_live_actions_need_instance_config_and_exact_approvals(self):
        approve = ["--approve-server", "--approve-host", "node-a"]
        live = ["--instance", "lab", "--ssh-config", "/nonexistent/aliases"]
        for args, message in (
            (["apply"], "requires --dry-run"),
            (["apply", "--instance", "lab"], "requires --dry-run"),
            (["status"], "status requires --instance --ssh-config"),
            (["remove", *live], "--approve-server --approve-host"),
            (
                ["apply", *live, *approve],
                "one --approve-host for each of: node-a node-b",
            ),
            (["remove", *live, *approve], "one --approve-host for each"),
            (
                ["update-exporter", *live, *approve, "--approve-host", "node-b"],
                "exactly one",
            ),
            (["status", *live, "--publish"], "status does not take --publish"),
            (["apply", *live, *approve, "--keep-exporters"], "does not take"),
            (["remove", *live, *approve, "--verify"], "does not take"),
            (
                ["update-exporter", *live, *approve, "--verify", "--publish"],
                "does not take",
            ),
            (
                [
                    "update-exporter",
                    *live,
                    *approve,
                    "--verify",
                    "--approve-host",
                    "node-b",
                ],
                "exactly one",
            ),
            (
                ["update-exporter", *live, *approve, "--verify", "--cancel"],
                "not allowed",
            ),
            (
                ["preview", *live],
                "preview requires --instance --ssh-config --approve-host",
            ),
            (
                ["preview", *live, *approve[1:], "--approve-host", "node-b"],
                "exactly one",
            ),
            (["preview", *live, *approve], "preview does not take --approve-server"),
            (
                [
                    "remove",
                    *live,
                    *approve[:2],
                    "node-a",
                    "--approve-host",
                    "node-b",
                    "--publish",
                ],
                "does not take",
            ),
            (["apply", "--dry-run", "--ssh-config", "/nonexistent"], "offline"),
            (["apply", "--dry-run", "--approve-server"], "offline"),
            (["apply", "--dry-run", "--instance", "project"], "reserved"),
            (["apply", "--dry-run", "--instance", "Lab-1"], "lowercase"),
            (["check", "--instance", "lab"], "check takes only --inventory"),
            (
                [
                    "apply",
                    *live,
                    *approve,
                    "--approve-host",
                    "node-b",
                    "--cert-file",
                    "/x",
                ],
                "--cert-file",
            ),
        ):
            with self.subTest(args):
                self.assertIn(message, self.invoke(*args))

    def test_dry_run_instance_preview_reads_nothing_private(self):
        output = self.invoke("apply", "--dry-run", "--instance", "lab", code=0)
        self.assertIn("Instance hmos-lab", output)
        self.assertIn("+ ", output)
        self.assertIn("ssh_config (from --ssh-config at apply; not opened)", output)
        self.assertIn("hmos-lab-tunnel-node-b.service", output)


if __name__ == "__main__":
    unittest.main()
