# SPDX-License-Identifier: GPL-3.0-only
"""Offline tests of the two-guest lab verification with a simulated lab.

Nothing here runs monitor, ssh, sudo, podman, systemctl, a browser or a
network probe: every effect of hmos.lab_verify.Lab is replaced by FakeLab.
"""

import contextlib
import hashlib
import importlib.util
import io
import json
import os
import re
import shutil
import ssl
import subprocess
import sys
import tempfile
import tomllib
import types
import unittest
import urllib.parse
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from hmos import controller, lab_verify, subjects, units

SITE = """\
# Synthetic lab inventory
version = 1

[controller]
platform = "fedora-44-x86_64"
interface = "hmoslab0"
zone = "hmoslab"
address = "10.77.0.1"
allow_from = "10.77.0.11/32"
port = 43000
certificate = "generate"
startup = "login"

[collection]
scrape_interval_seconds = 5
scrape_timeout_seconds = 3

[[subjects]]
label = "node-a"
platform = "fedora-44-x86_64"
ssh_alias = "node-a"
expected_host = "node-a"
local_port = 43101
mode = "manual"

[[subjects]]
label = "node-b"
platform = "fedora-44-x86_64"
ssh_alias = "node-b"
expected_host = "node-b"
via = "node-a"
local_port = 43102
mode = "assisted"
"""
PEM = "-----BEGIN CERTIFICATE-----\nc3ludGhldGlj\n-----END CERTIFICATE-----\n"
PASSWORD = "synthetic-admin-password"
OLD, NEW = "node-exporter-1.9.1-1.fc44.x86_64", "node-exporter-1.9.2-1.fc44.x86_64"
KEPT_KINDS = ("volume", "secret")
STEP_NAMES = ["inputs", *(name.replace("_", "-") for name in lab_verify.STEPS)]


def done(stdout="", code=0, stderr=""):
    return subprocess.CompletedProcess([], code, stdout, stderr)


class World:
    """State of the simulated controller and guests."""

    def __init__(self, root, home):
        self.root, self.calls, self.guest_calls = root, [], []
        self.layout = units.Layout("lab1", home)
        self.objects, self.loaded, self.tick = {}, False, 0
        self.installed = {"node-a": False, "node-b": False}
        self.nevra = {"node-a": OLD, "node-b": OLD}
        self.last = {"node-a": None, "node-b": None}
        self.request_count, self.receipt = 0, None
        self.exporter = {"node-a": "", "node-b": ""}
        self.repo = {"node-a": "empty", "node-b": "empty"}
        self.invocation = {}
        self.tunnel_b = True
        self.published = False
        self.interval = 5
        self.recorded = None
        self.ignore_drift = False
        self.browser_ok = True

    def unit_names(self):
        L = self.layout
        return [L.pod_unit, *L.services.values(), *map(L.tunnel, ("node-a", "node-b"))]

    def drifted(self):
        path = self.layout.prometheus / "prometheus.yml"
        return path.exists() and path.read_bytes() != self.recorded

    def manifest(self, phase, files=()):
        L = self.layout
        L.state.mkdir(mode=0o700, parents=True, exist_ok=True)
        site = tomllib.loads((self.root / "site.toml").read_text())
        data = {
            "phase": phase,
            "topology": controller.topology(site),
            "files": {str(p): [controller.digest(p)] for p in files},
            "firewall": None,
        }
        controller.write(L.manifest, json.dumps(data).encode(), 0o600)

    def install(self):
        L, p = self.layout, self.layout.prefix
        for path, data in (
            (L.password, PASSWORD),
            (L.key, "key"),
            (L.cert, PEM),
            (L.ssh_config, "ssh"),
            (L.prometheus / "prometheus.yml", "{}\n"),
        ):
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(data)
        self.recorded = (L.prometheus / "prometheus.yml").read_bytes()
        self.objects = {
            (kind, name): "lab1"
            for kind, name in [("pod", p), ("container", f"{p}-prometheus")]
            + [("container", f"{p}-grafana"), ("volume", f"{p}-prometheus")]
            + [("volume", f"{p}-grafana"), ("secret", f"{p}-admin")]
            + [("secret", f"{p}-tls-key")]
        }
        self.loaded = True
        self.invocation = {name: f"{name}-1" for name in self.unit_names()}
        self.manifest("applied", [L.ssh_config, L.prometheus / "prometheus.yml"])

    def remove_units(self):
        self.loaded, self.published = False, False
        self.objects = {k: v for k, v in self.objects.items() if k[0] in KEPT_KINDS}


class FakeLab(lab_verify.Lab):
    """lab_verify.Lab with every host, guest and HTTPS effect simulated."""

    world = None

    def run(self, *argv, timeout=120, stdin=None, env=None):
        argv = [str(a) for a in argv]
        w = self.world
        w.calls.append(argv)
        assert "sudo" not in argv[0] and timeout
        if argv[0] == str(lab_verify.MONITOR):
            return self.fake_monitor(argv[1], Path(argv[3]), argv[4:])
        if argv[0] == "ip":
            key = next(k for k in ("link", "addr", "route") if k in argv)
            return done(
                {
                    "link": "3: hmoslab0: <UP> mtu 1500\\    bridge forward_delay 0\n",
                    "addr": "3: hmoslab0    inet 10.77.0.1/24 brd 10.77.0.255\n",
                    "route": "default via 192.0.2.1 dev eth0 proto static\n",
                }[key]
            )
        if argv[:3] == ["systemctl", "--user", "show"]:
            prop, names = argv[6], argv[7:]
            blocks = []
            for name in names:
                value = {
                    "LoadState": "loaded" if w.loaded else "not-found",
                    "InvocationID": w.invocation.get(name, ""),
                }[prop]
                blocks.append(f"Id={name}\n{prop}={value}")
            return done("\n\n".join(blocks) + "\n")
        if argv[:2] == ["systemctl", "--user"]:
            assert argv[3] == self.layout.tunnel("node-b"), argv
            w.tunnel_b = argv[2] == "start"
            return done()
        if argv[0] == "podman":
            return self.fake_podman(argv[1:])
        if argv[0] == "certutil":
            return done()
        if argv[0] == sys.executable:
            request = json.loads(stdin)
            assert request["password"] == PASSWORD and env.get("HOME")
            assert len(request["titles"]) == 26 and request["charts"] == 18
            ok = w.browser_ok
            result = {"ok": ok, "missing": [], "blank": 0 if ok else 2, "errors": 0}
            return done(
                "HMOS-LAB-BROWSER " + json.dumps(result | {"charts": 18, "blocked": []})
            )
        raise AssertionError(f"unexpected command {argv}")

    def fake_podman(self, args):
        w = self.world
        if args[1] == "rm":
            del w.objects[(args[0], args[2])]
            return done()
        if args[:3] == ["pod", "inspect", "--format"]:
            return done("pod-1\n")
        if args[:3] == ["secret", "inspect", "--format"]:
            return done("2026-01-01\n")
        label = w.objects.get((args[0], args[2]))
        if label is None:
            return done(code=125, stderr="no such object")
        return done(json.dumps([{"Labels": {units.LABEL: label}}]))

    def fake_monitor(self, action, inventory, flags):
        w, L = self.world, self.layout
        prom = L.prometheus / "prometheus.yml"
        if action == "check":
            return done("Valid inventory: 2 subjects. No live checks performed.\n")
        if "--format" in flags:
            targets = [
                {"targets": [f"127.0.0.1:{port}"], "labels": {"instance": label}}
                for label, port in (("node-a", 43101), ("node-b", 43102))
            ]
            config = {
                "global": {"scrape_interval": "5s", "scrape_timeout": "3s"},
                "scrape_configs": [{"job_name": "node", "static_configs": targets}],
            }
            return done(json.dumps(config))
        if "--dry-run" in flags:
            return done(
                "Offline proposal only. No hosts contacted; no changes made.\n"
                "! Pending: verify identities, SSH forwarding, ports, TLS and firewall.\n"
                f"Instance {L.prefix}; private state {L.state}\n+ {prom}\n"
            )
        aliases = flags[flags.index("--ssh-config") + 1]
        assert flags[:2] == ["--instance", "lab1"]
        if "wrong-key" in aliases:
            known = Path(aliases).with_name("known_hosts").read_text()
            assert (
                "node-a ssh-ed25519 AAAAB" in known
                or "node-b ssh-ed25519 AAAAA" in known
            )
            return done(
                code=1, stderr="monitor: error: node-b: Host key verification failed.\n"
            )
        assert aliases == str(self.root / "aliases")
        if action == "preview":
            text = subjects.handoff(self.nodes["node-b"], "lab1", "preview")
            return done(
                code=1,
                stderr=f"monitor: error: {text}\n",
            )
        if action == "status":
            if w.drifted():
                return done(f"! changed outside this tool: {prom}\nok node-a\n", 1)
            if not w.tunnel_b:
                tunnel = L.tunnel("node-b")
                return done(f"! {tunnel} is inactive\nok node-a\nFAIL node-b\n", 1)
            return done("ok node-a\nok node-b\n")
        if action == "update-exporter":
            if flags[-1] == "node-a":
                return done(
                    code=1,
                    stderr="monitor: error: node-a is manual; updates need an assisted subject\n",
                )
            manifest = self.manifest()
            if "--verify" in flags:
                request = self.update_request("node-b")
                if not w.receipt or w.receipt[0] != request:
                    return done(code=1, stderr="node-b: exporter update not verified")
                del manifest["updates"]["node-b"]
                controller.write(L.manifest, json.dumps(manifest).encode(), 0o600)
                outcome = "exporter updated" if w.receipt[1] else "no package change"
                return done(f"node-b: {outcome}\nok node-b\n")
            w.request_count += 1
            request = f"{w.request_count:032x}"
            manifest["updates"] = {"node-b": request}
            controller.write(L.manifest, json.dumps(manifest).encode(), 0o600)
            text = subjects.handoff(
                self.nodes["node-b"], "lab1", "update-exporter", request
            )
            return done(code=1, stderr=f"monitor: error: {text}\n")
        if action == "remove":
            assert "--publish" not in flags
            w.remove_units()
            for label, installed in w.installed.items():
                if installed:
                    text = subjects.handoff(self.nodes[label], "lab1", "remove")
                    wait = f"! Waiting for the handoff on {label}; afterwards rerun remove."
                    return done(f"{text}\n{wait}\n", 1)
            for path in (L.ssh_config, prom):
                path.unlink(missing_ok=True)
            L.prometheus.rmdir()
            w.manifest("removed")
            return done(f"Removed {L.prefix}. Kept history volumes\n")
        assert action == "apply" and "--publish" in flags, (action, flags)
        if w.drifted() and not w.ignore_drift:
            return done(
                code=1,
                stderr=f"monitor: error: unmanaged or locally edited file(s); restore or move them aside: {prom}\n",
            )
        if not w.installed["node-a"]:
            w.manifest("applying")
            node = self.nodes["node-a"]
            text = subjects.handoff(node, "lab1", "apply")
            wait = "! Waiting for the handoff on node-a; afterwards rerun apply."
            return done(f"* subject node-a (manual): apply\n{text}\n{wait}\n", 1)
        if not w.installed["node-b"]:
            node = self.nodes["node-b"]
            text = subjects.handoff(node, "lab1", "apply")
            wait = "! Waiting for the handoff on node-b; afterwards rerun apply."
            return done(f"* subject node-b (assisted): apply\n{text}\n{wait}\n", 1)
        interval = int(re.search(r"interval_seconds = (\d+)", inventory.read_text())[1])
        changed, restarted = 0, "none"
        if not w.loaded:
            w.install()
            changed = 14
        elif interval != w.interval:
            changed, restarted = 2, ", ".join(sorted(L.services.values()))
            for unit in L.services.values():
                w.invocation[unit] += "+"
        w.interval, w.published = interval, True
        return done(
            f"Applied {L.prefix}: {changed} file(s) changed; restarted: {restarted}\n"
            "ok node-a\nok node-b\nLAN URL for 10.77.0.11/32:\nhttps://10.77.0.1:43000/\n"
        )

    def script(self, label, *args, sudo=False, timeout=300):
        w = self.world
        w.guest_calls.append([label, *args, sudo])
        facts = {
            "nodename": label,
            "media_ro": True,
            "repo_files": ["fedora.repo.hmos-disabled", "hmos.repo"],
            "repos": {
                "fedora": {"baseurl": lab_verify.MEDIA + "base", "gpgcheck": "1"},
                "updates": {
                    "baseurl": lab_verify.MEDIA + w.repo[label],
                    "gpgcheck": "1",
                },
            },
            "exporter": w.exporter[label],
        }
        assert sudo == (args[0] == "switch")
        if args[0] == "facts":
            return facts
        if args[0] == "switch":
            assert label == "node-b" and args[1:] == (
                lab_verify.MEDIA + "empty",
                lab_verify.MEDIA + "new",
            )
            w.repo[label] = "new"
            return self.script(label, "facts")
        if args[0] == "tls":
            assert args[2] == PEM
            der = ssl.PEM_cert_to_DER_cert(PEM)
            return {
                "sha256": hashlib.sha256(der).hexdigest(),
                "/api/health": [200, '{"database": "ok"}'],
                "/api/user": [401, "{}"],
            }
        grafana = "10.77.0.1:43000"
        open_ = label == "node-a" and w.published
        return {
            t: "open" if t == grafana and open_ else "EHOSTUNREACH" for t in args[1:]
        }

    def helper(self, label, action, sudo=False):
        w = self.world
        w.guest_calls.append([label, "helper", action, sudo])
        assert sudo == (action != "check")
        if action == "preview":
            if w.installed[label]:
                return {
                    "ok": True,
                    "transaction": [NEW] if w.nevra[label] != NEW else [],
                }
            return {"ok": True, "transaction": [OLD]}
        if action in ("apply", "remove"):
            w.installed[label] = action == "apply"
            w.exporter[label] = f"{label[-1]}-1" if action == "apply" else ""
            w.last[label] = action
            return {"ok": True}
        if action == "update-exporter":
            changed = w.repo[label] == "new" and w.nevra[label] != NEW
            w.receipt = self.update_request(label), changed
            if changed:
                w.nevra[label], w.exporter[label] = NEW, "b-2"
            w.last[label] = action
            return {"ok": True, "changed": changed}
        on = w.installed[label]
        return {
            "owner": "lab1" if on else None,
            "phase": "active" if on else None,
            "last": w.last[label],
            "nevra": w.nevra[label] if on else None,
            "config_ok": on,
            "active": on,
            "enabled": on,
            "complete": on,
        }

    def manage(self, node, action):
        assert node["mode"] == "existing" and action == "apply"
        self.world.guest_calls.append([node["label"], "existing"])
        if not self.world.installed[node["label"]]:
            raise RuntimeError(
                f"{node['label']}: existing exporter is not a loopback-only exporter"
            )

    def api(self, url, path, auth=True):
        w = self.world
        assert url in (self.local, self.lan)
        if path == "api/health":
            return 200, b'{"database": "ok"}'
        if path == "api/user":
            return (200, b"{}") if auth and self.password() == PASSWORD else (401, b"")
        if path.endswith("status/config"):
            return 200, json.dumps(
                {"data": {"yaml": f"scrape_interval: {w.interval}s"}}
            )
        if path == "api/datasources/uid/hmos-prom":
            return 200, json.dumps({"jsonData": {"timeInterval": f"{w.interval}s"}})
        query = urllib.parse.parse_qs(path.split("?", 1)[1])["query"][0]
        historic = "time" in urllib.parse.parse_qs(path.split("?", 1)[1])
        rows = []
        for label in ("node-a", "node-b"):
            if query.startswith("up"):
                up = "1" if label == "node-a" or w.tunnel_b or historic else "0"
                rows.append({"metric": {"instance": label}, "value": [0, up]})
            elif query.startswith("node_uname_info"):
                rows.append({"metric": {"instance": label, "nodename": label}})
            elif query.startswith("count by"):
                rows += [
                    {"metric": {"instance": label, "__name__": name}}
                    for name in controller.REQUIRED
                ]
        return 200, json.dumps({"data": {"result": rows}})

    def sockets(self):
        if not self.world.loaded:
            return {("0.0.0.0", 22)}
        return {
            ("0.0.0.0", 22),
            ("127.0.0.1", 9100),
            ("127.0.0.1", 43101),
            ("127.0.0.1", 43102),
            ("127.0.0.1", 43000),
            ("10.77.0.1", 43000),
        }

    def clock(self):
        self.world.tick += 1
        return self.world.tick

    def now(self):
        return 1_800_000_000.0

    def sleep(self, seconds):
        assert seconds <= 5


class LabTest(unittest.TestCase):
    def setUp(self):
        scratch = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, scratch)
        self.home, self.root = scratch / "home", scratch / "run"
        self.home.mkdir()
        self.root.mkdir(mode=0o700)
        os.chmod(self.root, 0o700)
        patcher = mock.patch.dict(os.environ, {"HOME": str(self.home)})
        patcher.start()
        self.addCleanup(patcher.stop)
        r = self.root
        self.write("site.toml", SITE)
        self.write("instance", "lab1\n")
        self.write("id_ed25519", "synthetic key\n")
        self.write(
            "known_hosts",
            "node-a ssh-ed25519 AAAAA\nnode-b ssh-ed25519 AAAAB\n",
        )
        self.write(
            "aliases",
            "".join(
                f"Host node-{x}\n  HostName 10.77.0.{n}\n  User fedora\n"
                f"  IdentityFile {r}/id_ed25519\n  HostKeyAlias node-{x}\n"
                f"  UserKnownHostsFile {r}/known_hosts\n"
                for x, n in (("a", 11), ("b", 12))
            ),
        )
        self.write("ssh.conf", self.ssh_conf())
        self.world = World(self.root, self.home)
        FakeLab.world = self.world
        self.real_lab = lab_verify.Lab
        patcher = mock.patch.object(lab_verify, "Lab", FakeLab)
        patcher.start()
        self.addCleanup(patcher.stop)

    def write(self, name, text):
        controller.write(self.root / name, text.encode(), 0o600)

    def ssh_conf(self):
        site = tomllib.loads((self.root / "site.toml").read_text())
        return subjects.ssh_config(site, self.root / "aliases")

    def call(self, function):
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            try:
                function(self.root)
            except RuntimeError as error:
                return output.getvalue(), error
        return output.getvalue(), None

    def markers(self, output):
        return re.findall(r"(?m)^HMOS-LAB (PASS|FAIL) ([a-z-]+):", output)

    def claim(self):
        return json.loads((self.root / lab_verify.CLAIM).read_text())

    def test_guest_repository_checks_distinguish_enabled_files_from_backups(self):
        lab = FakeLab(self.root)
        facts = lab.script("node-a", "facts")
        lab.repos("node-a", facts, "empty")
        facts["repo_files"].append("third-party.repo")
        with self.assertRaisesRegex(RuntimeError, "hmos.repo"):
            lab.repos("node-a", facts, "empty")
        facts["repo_files"].pop()
        facts["repos"]["updates"]["gpgcheck"] = "0"
        with self.assertRaisesRegex(RuntimeError, "hmos.repo"):
            lab.repos("node-a", facts, "empty")

    def test_staged_helper_runs_checked_file_and_cleans_up_on_failure(self):
        lab = self.real_lab(self.root)
        target = "/root/hmos-lab1/exporter.py"
        digest = subjects._helper()[1]
        calls = []

        def ssh(node, config, argv, stdin, timeout):
            self.assertEqual(argv[:3], ["/usr/bin/sudo", "-A", "--"])
            self.assertEqual(stdin, b"")
            tool, args = Path(argv[3]).name, argv[4:]
            calls.append(tool)
            output = b""
            if tool == "install":
                self.assertEqual(args[-2:], ["/mnt/hmos/exporter.py", target])
            elif tool == "sha256sum":
                self.assertEqual(args[-1], target)
                output = f"{digest}  {target}\n".encode()
            elif tool == "python3":
                self.assertEqual(args, ["-I", target, "apply", "node-b", "lab1"])
                output = b'HMOS-RESULT {"ok":true}\n'
            elif tool == "rm":
                self.assertEqual(args[-1], target)
            return subprocess.CompletedProcess(argv, int(tool == fail), output, b"")

        with mock.patch.object(subjects, "_ssh", ssh):
            fail = None
            lab.helper("node-b", "apply", sudo=True)
            self.assertEqual(
                calls, ["mkdir", "install", "sha256sum", "python3", "rm", "rmdir"]
            )
            for fail in ("mkdir", "install", "python3", "bad digest"):
                with self.subTest(fail=fail):
                    calls.clear()
                    if fail == "bad digest":
                        digest = "0" * 64
                    with self.assertRaises(RuntimeError):
                        lab.helper("node-b", "apply", sudo=True)
                    if fail == "mkdir":
                        self.assertEqual(calls, ["mkdir"])
                    else:
                        self.assertEqual(calls[-2:], ["rm", "rmdir"])
                    if fail != "python3":
                        self.assertNotIn("python3", calls)

    def test_full_run_passes_each_step_then_remove_purges(self):
        output, error = self.call(lab_verify.verify)
        self.assertIsNone(error, output)
        self.assertEqual(self.markers(output), [("PASS", n) for n in STEP_NAMES])
        self.assertIn("HMOS-LAB OK 22 steps passed for hmos-lab1", output)
        self.assertNotIn(PASSWORD, output)
        self.assertEqual(self.claim()["phase"], "verified")
        w, L = self.world, self.world.layout
        monitor = [c[1] for c in w.calls if c[0] == str(lab_verify.MONITOR)]
        self.assertEqual(monitor[:5], ["check", "apply", "apply", "preview", "preview"])
        self.assertEqual(monitor.count("remove"), 3)
        self.assertEqual(w.repo, {"node-a": "empty", "node-b": "new"})
        self.assertEqual(w.nevra, {"node-a": OLD, "node-b": NEW})
        sudo = [c for c in w.guest_calls if c[-1] is True]
        self.assertEqual(
            sudo,
            [
                ["node-a", "helper", "preview", True],
                ["node-a", "helper", "apply", True],
                ["node-b", "helper", "preview", True],
                ["node-b", "helper", "apply", True],
                [
                    "node-b",
                    "switch",
                    lab_verify.MEDIA + "empty",
                    lab_verify.MEDIA + "new",
                    True,
                ],
                ["node-b", "helper", "preview", True],
                ["node-b", "helper", "update-exporter", True],
                ["node-b", "helper", "preview", True],
                ["node-b", "helper", "update-exporter", True],
                ["node-a", "helper", "remove", True],
                ["node-b", "helper", "remove", True],
            ],
        )
        for name in ("wrong-key", "browser", "site-interval.toml", lab_verify.BACKUP):
            self.assertFalse((self.root / name).exists(), name)
        self.assertEqual(
            sorted(k for k, _ in w.objects), ["secret"] * 2 + ["volume"] * 2
        )

        output, error = self.call(lab_verify.remove)
        self.assertIsNone(error, output)
        self.assertIn("HMOS-LAB PASS remove: hmos-lab1 removed and purged", output)
        self.assertEqual(w.objects, {})
        self.assertFalse(L.state.exists())
        self.assertEqual(self.claim()["phase"], "purged")
        self.assertEqual(self.call(lab_verify.remove)[1], None)

    def test_unsafe_inputs_are_refused_before_any_command(self):
        site = (self.root / "site.toml").read_text()
        cases = {
            "boot": ("site.toml", site.replace('"login"', '"boot"')),
            "direct": ("site.toml", site.replace('via = "node-a"\n', "")),
            "interval": ("site.toml", site.replace("= 5", "= 30")),
            "network": ("site.toml", site.replace("10.77.0.11/32", "10.77.0.0/24")),
            "port": ("site.toml", site.replace("43000", "3000")),
            "swapped": ("site.toml", site.replace('"manual"', '"assisted"')),
            "slug": ("instance", "prod1\n"),
            "long slug": ("instance", "lab123456789x\n"),
            "ssh.conf": ("ssh.conf", self.ssh_conf() + "  ForwardAgent yes\n"),
        }
        for case, (name, text) in cases.items():
            with self.subTest(case):
                original = (self.root / name).read_text()
                self.write(name, text)
                output, error = self.call(lab_verify.verify)
                self.write(name, original)
                self.assertIsNotNone(error)
                self.assertEqual(self.markers(output), [("FAIL", "inputs")])
        os.chmod(self.root, 0o750)
        output, error = self.call(lab_verify.verify)
        self.assertIn("private directory", str(error))
        self.assertEqual(self.world.calls + self.world.guest_calls, [])

    def test_existing_instance_state_is_refused_without_claiming(self):
        self.world.layout.state.mkdir(parents=True)
        output, error = self.call(lab_verify.verify)
        self.assertIn("ambiguous existing instance", str(error))
        self.assertEqual(self.markers(output)[-1], ("FAIL", "fresh"))
        self.assertFalse((self.root / lab_verify.CLAIM).exists())
        self.assertFalse(any(str(lab_verify.MONITOR) in c for c in self.world.calls))
        self.assertIn("not created by lab verify", str(self.call(lab_verify.remove)[1]))
        self.assertTrue(self.world.layout.state.exists())

    def test_failed_drift_check_restores_the_file_and_removal_still_works(self):
        self.world.ignore_drift = True
        output, error = self.call(lab_verify.verify)
        self.assertEqual(self.markers(output)[-1], ("FAIL", "drift"))
        self.assertIn("monitor apply exited 0, expected 1", str(error))
        prom = self.world.layout.prometheus / "prometheus.yml"
        self.assertEqual(prom.read_bytes(), self.world.recorded)
        self.assertFalse((self.root / lab_verify.BACKUP).exists())
        self.assertEqual(
            self.claim(), {"instance": "lab1", "phase": "failed", "step": "drift"}
        )
        output, error = self.call(lab_verify.remove)
        self.assertIsNone(error, output)
        self.assertEqual(self.world.installed, {"node-a": False, "node-b": False})
        self.assertEqual(self.world.objects, {})

    def test_browser_blanks_fail_and_removal_hands_off_node_a(self):
        self.world.browser_ok = False
        output, error = self.call(lab_verify.verify)
        self.assertEqual(self.markers(output)[-1], ("FAIL", "browser"))
        self.assertIn("2 blank", str(error))
        self.assertFalse((self.root / "browser").exists())
        output, error = self.call(lab_verify.remove)
        self.assertIsNone(error, output)
        self.assertIn(["node-a", "helper", "remove", True], self.world.guest_calls)

    def test_purge_refuses_foreign_labels_and_unexpected_files(self):
        self.assertIsNone(self.call(lab_verify.verify)[1])
        L, w = self.world.layout, self.world
        w.objects[("volume", f"{L.prefix}-grafana")] = "other"
        self.assertIn("is not labeled lab1", str(self.call(lab_verify.remove)[1]))
        self.assertEqual(len(w.objects), 4)
        w.objects[("volume", f"{L.prefix}-grafana")] = "lab1"
        (L.state / "notes.txt").write_text("operator note\n")
        self.assertIn("refusing to purge", str(self.call(lab_verify.remove)[1]))
        self.assertTrue(L.password.exists())
        self.assertEqual(len(w.objects), 4)

    def test_listening_reads_ipv4_and_ipv6_tables(self):
        text = (
            "  sl  local_address rem_address   st\n"
            "   0: 0100007F:A85C 00000000:0000 0A\n"
            "   1: 0100004D:A85C 00000000:0000 0A\n"
            "   2: 0100007F:2384 0100007F:9F3A 01\n"
            "   0: 0000000000000000FFFF00000100007F:2384 00000000000000000000000000000000:0000 0A\n"
            "   1: 00000000000000000000000000000000:0016 00000000000000000000000000000000:0000 0A\n"
        )
        self.assertEqual(
            lab_verify.listening(text),
            {
                ("127.0.0.1", 43100),
                ("77.0.0.1", 43100),
                ("127.0.0.1", 9092),
                ("::", 22),
            },
        )

    def test_guest_switch_changes_only_the_updates_url(self):
        script = self.root / "guest.py"
        script.write_text(lab_verify.GUEST)
        spec = importlib.util.spec_from_file_location("hmos_lab_guest", script)
        guest = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(guest)
        repo = self.root / "hmos.repo"
        text = (
            "[fedora]\nname=Fedora\nbaseurl=file:///mnt/hmos/base\ngpgcheck=1\n\n"
            "[updates]\nname=Updates\nbaseurl = file:///mnt/hmos/empty\ngpgcheck=1\n"
        )
        repo.write_text(text)
        commands = []
        guest.REPO, guest.facts = str(repo), lambda: "facts"
        guest.subprocess = types.SimpleNamespace(
            run=lambda argv, **_: commands.append(argv)
        )
        self.assertEqual(
            guest.switch("file:///mnt/hmos/empty", "file:///mnt/hmos/new"), "facts"
        )
        self.assertEqual(
            repo.read_text(),
            text.replace(
                "baseurl = file:///mnt/hmos/empty", "baseurl=file:///mnt/hmos/new"
            ),
        )
        self.assertEqual(
            commands,
            [
                ["/usr/bin/dnf5", "clean", "metadata"],
                ["/usr/bin/dnf5", "-y", "--repo=fedora", "--repo=updates", "makecache"],
            ],
        )
        with self.assertRaises(SystemExit):
            guest.switch("file:///mnt/hmos/empty", "file:///mnt/hmos/new")


if __name__ == "__main__":
    unittest.main()
