# SPDX-License-Identifier: GPL-3.0-only
"""Lab lifecycle fixtures: rendering, input checks, ownership and teardown order.

No sudo, libvirt, firewalld, SSH or download: the system is a recording fake.
"""

import importlib.machinery
import importlib.util
import io
import ipaddress
import json
import os
import subprocess
import sys
import tempfile
import tomllib
import types
import unittest
import xml.etree.ElementTree as ET
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import hmos
from hmos import lab, subjects, units
from hmos import lab_artifacts as artifacts
from hmos import lab_render as render

loader = importlib.machinery.SourceFileLoader("monitor_cli", str(ROOT / "monitor"))
monitor = importlib.util.module_from_spec(
    importlib.util.spec_from_loader(loader.name, loader)
)
loader.exec_module(monitor)


def verifier_module(module):
    """Stand in for the companion verifier, however it was imported before."""
    patches = mock.patch.dict(sys.modules, {"hmos.lab_verify": module})
    attribute = mock.patch.object(hmos, "lab_verify", module, create=True)
    return patches, attribute


def sample(slug="labt3st01"):
    return render.plan(slug, "10.231.4.32/28", [20001, 20002, 20003])


class Fake(lab.System):
    """Recording stand-in for sudo, virsh and firewall-cmd.

    `domains`/`networks` map UUID to name; `stuck` keeps guests after destroy;
    `broken` makes every virsh inspection fail without saying "not found".
    """

    def __init__(self, domains=None, networks=None, stuck=False, broken=False):
        super().__init__(Path("/nonexistent"))
        self.calls, self.stuck, self.broken = [], stuck, broken
        self.objects = {"dom": dict(domains or {}), "net-": dict(networks or {})}

    def run(self, argv, *, timeout=120, input=None, check=True):
        self.calls.append(argv)
        words = argv[3:] if argv[:3] == [lab.SUDO, "-A", "--"] else argv
        code, out, err = 0, "", ""
        if lab.URI in words:
            code, out, err = self.virsh_reply(words[4], words[5:])
        if check and code:
            raise RuntimeError(f"{words}: exit {code}")
        return subprocess.CompletedProcess(argv, code, out, err)

    def virsh_reply(self, verb, args):
        if self.broken:
            return 1, "", "error: failed to connect to the hypervisor"
        for prefix, table in self.objects.items():
            if verb in (f"{prefix}name", f"{prefix}uuid"):
                found = (
                    table.get(args[0])
                    if verb.endswith("name")
                    else next((u for u, n in table.items() if n == args[0]), None)
                )
                if found:
                    return 0, found + "\n", ""
                return 1, "", f"error: failed to get {prefix} '{args[0]}'"
            if verb == {"dom": "list", "net-": "net-list"}[prefix]:
                values = table if "--uuid" in args else table.values()
                return 0, "\n".join(values), ""
            if verb == {"dom": "destroy", "net-": "net-destroy"}[prefix]:
                if not (self.stuck and prefix == "dom"):
                    table.pop(args[0], None)
                return 0, "", ""
        return 0, "", ""

    def verbs(self, *verbs):
        return [
            c for c in self.calls if lab.URI in c and c[c.index(lab.URI) + 2] in verbs
        ]

    def removals(self):
        return [c for c in self.calls if lab.RM in c or lab.RMDIR in c]


class Render(unittest.TestCase):
    def test_slug_names_and_site_pass_existing_checks(self):
        slug = render.new_slug()
        self.assertRegex(slug, r"^lab[a-z0-9]{6}$")
        units.Layout(slug, Path("/home/someone"))
        run = sample()
        site = tomllib.loads(render.site_toml(run))
        monitor.validate(site)
        server, (a, b) = site["controller"], site["subjects"]
        self.assertEqual(
            (server["address"], server["allow_from"], server["zone"]),
            ("10.231.4.33", "10.231.4.34/32", "block"),
        )
        self.assertEqual(
            (a["mode"], b["mode"], b["via"]), ("manual", "assisted", "node-a")
        )
        self.assertEqual({a["expected_host"], b["ssh_alias"]}, {"node-a", "node-b"})
        self.assertEqual(site["collection"]["scrape_interval_seconds"], 5)
        self.assertLessEqual(len(render.Names(slug).bridge), 15)
        with self.assertRaises(ValueError):
            render.Names("lab-1")

    def test_aliases_render_a_jump_through_node_a(self):
        run = sample()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            (root / "ssh").mkdir()
            for name in ("id_ed25519", "known_hosts"):
                (root / "ssh" / name).write_text("x\n")
                os.chmod(root / "ssh" / name, 0o600)
            (root / "aliases").write_text(render.aliases(run, root))
            os.chmod(root / "aliases", 0o600)
            text = subjects.ssh_config(
                tomllib.loads(render.site_toml(run)), root / "aliases"
            )
        self.assertIn("Host node-b\n  HostName 10.231.4.35\n", text)
        self.assertIn("  ProxyJump node-a\n", text)
        self.assertIn("  HostKeyAlias node-a\n", text)

    def test_network_is_isolated_without_dhcp_dns_or_forward(self):
        net = ET.fromstring(render.network_xml(sample()))
        self.assertIsNone(net.find("forward"))
        self.assertIsNone(net.find("ip/dhcp"))
        self.assertEqual(net.find("dns").get("enable"), "no")
        self.assertEqual(net.find("bridge").get("zone"), "block")
        self.assertEqual(net.find("ip").get("netmask"), "255.255.255.240")
        dom = ET.fromstring(render.domain_xml(sample(), "node-b"))
        self.assertEqual(dom.find("devices/serial").get("type"), "pty")
        cdroms = dom.findall("devices/disk[@device='cdrom']")
        self.assertEqual(len(cdroms), 2)
        self.assertTrue(all(d.find("readonly") is not None for d in cdroms))
        self.assertTrue(
            dom.find("devices/disk/source")
            .get("file")
            .startswith("/var/lib/libvirt/images/hmos-labt3st01/")
        )

    def test_both_guests_respect_the_launchers_cpu_set(self):
        run = sample() | {"cpus": [2, 4, 5]}
        for guest in render.GUESTS:
            vcpu = ET.fromstring(render.domain_xml(run, guest)).find("vcpu")
            self.assertEqual(vcpu.get("cpuset"), "2,4,5")
            self.assertEqual(vcpu.get("placement"), "static")
        with self.assertRaises(ValueError):
            render.domain_xml(run | {"cpus": []}, "node-a")

    def test_repositories_and_seed(self):
        text = render.repo_file()
        self.assertEqual(
            [x for x in text.splitlines() if x.startswith("[")],
            ["[fedora]", "[updates]"],
        )
        self.assertIn("baseurl=file:///mnt/hmos/empty", text)
        self.assertEqual(text.count("gpgcheck=1"), 2)
        self.assertIn("file:///mnt/hmos/new", render.repo_file("new"))
        with self.assertRaises(ValueError):
            render.repo_file("/tmp")
        key = "-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n-----END OPENSSH PRIVATE KEY-----\n"
        data = render.user_data(
            "node-a", "ssh-ed25519 AAAA hmos-lab", key, "ssh-ed25519 BBBB node-a"
        )
        self.assertIn("      baseurl=file:///mnt/hmos/base\n", data)
        self.assertIn(
            "[/usr/bin/rpmkeys, --import, /etc/pki/rpm-gpg/RPM-GPG-KEY-fedora-44-primary]",
            data,
        )
        self.assertIn("    -----END OPENSSH PRIVATE KEY-----\n", data)
        self.assertNotIn("sudo:", data)
        with self.assertRaises(ValueError):
            render.user_data(
                "node-a", "ssh-rsa AAAA\nruncmd: x", key, "ssh-ed25519 BBBB"
            )

    def test_subnet_avoids_used_networks(self):
        used = [ipaddress.IPv4Network("10.231.0.0/17")]
        net = render.pick_subnet(used, randbelow=lambda n: 0)
        self.assertEqual(str(net), "10.231.128.0/28")
        with self.assertRaises(RuntimeError):
            render.pick_subnet([ipaddress.IPv4Network("10.0.0.0/8")])
        ports = render.pick_ports(lambda p: p % 2 == 0, randbelow=lambda n: 0)
        self.assertEqual(ports, [20000, 20002, 20004])


class Inputs(unittest.TestCase):
    def test_checksum_entries(self):
        line = f"SHA256 ({artifacts.IMAGE}) = {artifacts.IMAGE_SHA256}"
        self.assertEqual(
            artifacts.parse_checksum(f"# x\n{line}\n"),
            {artifacts.IMAGE: artifacts.IMAGE_SHA256},
        )
        for bad in (f"{line}\n{line}\n", "SHA256 (a b) = 00\n"):
            with self.assertRaises(ValueError):
                artifacts.parse_checksum(bad)

    def test_checksum_needs_the_fedora_signature(self):
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            line = f"SHA256 ({artifacts.IMAGE}) = {artifacts.IMAGE_SHA256}\n"

            def gpgv(status):
                def run(argv, timeout=120):
                    Path(argv[argv.index("--output") + 1]).write_text(line)
                    return subprocess.CompletedProcess(argv, 0, status, "")

                return run

            good = f"[GNUPG:] VALIDSIG {'A' * 40} 2026 0 0 4 0 1 8 01 {artifacts.FINGERPRINT}\n"
            artifacts.verify_checksum(gpgv(good), work, work, work / "k")
            (work / "checksum.verified").unlink()
            with self.assertRaises(RuntimeError):
                artifacts.verify_checksum(
                    gpgv(good.replace(artifacts.FINGERPRINT, "B" * 40)),
                    work,
                    work,
                    work / "k",
                )

    def test_rpm_signature_and_identity(self):
        nevra = artifacts.RPMS["base"]
        ok = f"    Header OpenPGP V4 RSA/SHA256 signature, key fingerprint: {artifacts.FINGERPRINT.lower()}: OK\n"

        def fake(check, query=nevra):
            def run(argv, timeout=120):
                out = check if "--checksig" in argv else query
                return subprocess.CompletedProcess(argv, 0, out, "")

            return run

        artifacts.verify_rpm(fake(ok), [], Path("x.rpm"), nevra)
        for check, query in (
            (ok.replace(": OK", ": NOKEY"), nevra),
            ("    Header V4 RSA/SHA256 Signature, key ID deadbeef: OK\n", nevra),
            (ok, artifacts.RPMS["new"]),
        ):
            with self.assertRaises(RuntimeError):
                artifacts.verify_rpm(fake(check, query), [], Path("x.rpm"), nevra)

    def test_missing_inputs_are_not_downloaded_without_consent(self):
        with tempfile.TemporaryDirectory() as tmp:
            calls = []
            with self.assertRaisesRegex(RuntimeError, "--allow-download"):
                artifacts.fetch(lambda *a, **k: calls.append(a), Path(tmp), False)
            self.assertEqual(calls, [])

    def test_media_includes_the_reviewed_scripts_outside_package_repositories(self):
        from hmos import lab_verify

        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            for nevra in artifacts.RPMS.values():
                (work / f"{nevra}.rpm").write_bytes(b"synthetic")
            with (
                mock.patch.object(artifacts, "rpm_db"),
                mock.patch.object(artifacts, "verify_rpm"),
            ):
                artifacts.build_media(mock.Mock(), work, work)
            self.assertEqual(
                (work / "media/exporter.py").read_bytes(), subjects.HELPER.read_bytes()
            )
            self.assertEqual(
                (work / "media/lab-guest.py").read_bytes(), lab_verify.GUEST.encode()
            )


class Lifecycle(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name).resolve()
        self.base = self.home / "base"
        self.root = self.base / "labt3st01"
        self.root.mkdir(parents=True, mode=0o700)
        os.chmod(self.base, 0o700)
        (self.root / "instance").write_text("labt3st01\n")
        self.run_ = sample()
        self.names = render.Names("labt3st01")
        self.state = {
            "version": 1,
            "phase": "up",
            "run": self.run_,
            "images_created": True,
            "created": {"node-a": True, "node-b": True, "network": True},
        }
        lab.save(self.root, self.state)

    def tearDown(self):
        self.tmp.cleanup()

    def owned(self, **options):
        uuids, names = self.run_["uuids"], self.names
        domains = {uuids[g]: names.domains[g] for g in render.GUESTS}
        return Fake(domains, {uuids["network"]: names.network}, **options)

    def teardown(self, fake):
        with redirect_stdout(io.StringIO()):
            return lab.teardown(fake, self.root, self.state, self.home)

    def test_cli_refuses_without_approval_or_with_mixed_flags(self):
        for argv in (
            ["up", "--artifacts", "x"],
            ["verify", "--approve-lab"],
            ["down", "--approve-lab", "--root", "x", "--allow-download"],
        ):
            with (
                mock.patch("subprocess.run", side_effect=AssertionError),
                redirect_stderr(io.StringIO()),
                self.assertRaises(SystemExit) as raised,
            ):
                lab.main(argv)
            self.assertEqual(raised.exception.code, 2)

    def test_teardown_removes_owned_resources_once(self):
        fake = self.owned()
        self.assertEqual(self.teardown(fake), [])
        uuids = self.run_["uuids"]
        self.assertEqual(
            [c[-1] for c in fake.verbs("destroy", "net-destroy")],
            [uuids["node-b"], uuids["node-a"], uuids["network"]],
        )
        rm = [c for c in fake.calls if lab.RM in c]
        self.assertEqual(rm[0][6:], [str(p) for p in self.names.files()])
        self.assertEqual(
            self.state["created"], dict.fromkeys(self.state["created"], False)
        )
        fake.calls = []
        self.assertEqual(self.teardown(fake), [])
        self.assertEqual(fake.verbs("destroy", "net-destroy") + fake.removals(), [])

    def test_refuses_before_destroying_on_any_mismatch(self):
        uuids, names = self.run_["uuids"], self.names
        foreign = "0f0f0f0f-0000-4000-8000-000000000000"
        cases = {
            "recorded UUID, other name": Fake({uuids["node-a"]: "someone-else"}),
            "our name, other UUID": Fake({foreign: names.domains["node-b"]}),
            "network name, other UUID": Fake(networks={foreign: names.network}),
            "inspection fails": Fake(broken=True),
        }
        for label, fake in cases.items():
            fake.objects["dom"].setdefault(uuids["node-a"], names.domains["node-a"])
            with self.subTest(label), self.assertRaises(lab.Refused):
                self.teardown(fake)
            self.assertEqual(fake.verbs("destroy", "net-destroy") + fake.removals(), [])

    def test_failed_lookup_of_listed_object_is_not_absence(self):
        fake = self.owned()
        real = fake.virsh_reply

        def reply(verb, args):
            if verb == "domname":
                return 1, "", "error: failed to get domain"
            return real(verb, args)

        fake.virsh_reply = reply
        with self.assertRaisesRegex(lab.Refused, "failed; nothing destroyed"):
            self.teardown(fake)
        self.assertFalse(fake.verbs("destroy", "net-destroy") + fake.removals())

    def test_unrecorded_object_is_not_owned(self):
        self.state["created"]["node-b"] = False
        with self.assertRaisesRegex(lab.Refused, "never recorded"):
            self.teardown(self.owned())

    def test_disks_kept_while_a_guest_may_be_active(self):
        fake = self.owned(stuck=True)
        problems = self.teardown(fake)
        self.assertTrue(any("disks kept" in p for p in problems))
        self.assertEqual(fake.removals(), [])
        self.assertTrue(self.state["images_created"])

    def test_teardown_never_touches_rich_rules(self):
        self.state["verify_started"] = True
        fake = self.owned()
        self.teardown(fake)
        self.assertFalse(any("rich-rule" in " ".join(c) for c in fake.calls))

    def test_down_removes_monitoring_before_guests_and_stops_on_failure(self):
        fake, seen = self.owned(), []
        verifier = types.SimpleNamespace(
            remove=lambda root: seen.append(len(fake.calls))
        )
        opts = types.SimpleNamespace(controller_removed=False, keep_root=True)
        self.state["verify_started"] = True
        modules, attribute = verifier_module(verifier)
        with modules, attribute, redirect_stdout(io.StringIO()):
            lab.down(fake, self.root, self.state, self.home, opts)
        self.assertEqual(seen, [0])
        self.assertTrue(self.state["controller_removed"])

        def fail(root):
            raise RuntimeError("tunnel unit still active")

        fake, self.state["controller_removed"] = self.owned(), False
        verifier.remove = fail
        modules, attribute = verifier_module(verifier)
        refused = self.assertRaisesRegex(lab.Refused, "--controller-removed")
        with modules, attribute, refused:
            lab.down(fake, self.root, self.state, self.home, opts)
        self.assertEqual(fake.calls, [])

    def test_down_never_imports_the_verifier_before_verification(self):
        opts = types.SimpleNamespace(controller_removed=False, keep_root=False)
        untouched = types.SimpleNamespace(remove=mock.Mock(side_effect=AssertionError))
        modules, attribute = verifier_module(untouched)
        with modules, attribute, redirect_stdout(io.StringIO()):
            self.assertEqual(
                lab.down(self.owned(), self.root, self.state, self.home, opts), 0
            )
        untouched.remove.assert_not_called()
        self.assertFalse(self.root.exists())

    def test_sudo_accepts_only_fixed_commands(self):
        fake = Fake()
        with self.assertRaises(ValueError):
            fake.sudo(["/usr/bin/sh", "-c", "id"])
        fake.virsh("uri")
        self.assertEqual(fake.calls[0][:4], ["/usr/bin/sudo", "-A", "--", lab.VIRSH])

    def test_root_must_be_a_valid_lab_record(self):
        self.assertEqual(lab.check_root(self.base, self.root)[0], self.root)
        for bad in (
            self.base / "labother",
            self.home / "labt3st01",
            self.base / ".." / "base" / "labt3st01",
        ):
            with self.assertRaises((lab.Refused, ValueError, OSError)):
                lab.check_root(self.base, bad)
        valid = json.loads((self.root / "state.json").read_text())
        broken = {
            "version": lambda s: s.update(version=2),
            "slug": lambda s: s["run"].update(instance="labother"),
            "outside pool": lambda s: s["run"].update(subnet="10.0.0.0/28"),
            "not a /28": lambda s: s["run"].update(subnet="10.231.4.0/27"),
            "low port": lambda s: s["run"].update(port=80),
            "shared port": lambda s: s["run"]["local_ports"].update(
                {"node-b": s["run"]["port"]}
            ),
            "bad uuid": lambda s: s["run"]["uuids"].update(network="x"),
            "same uuid": lambda s: s["run"]["uuids"].update(
                {"node-b": s["run"]["uuids"]["node-a"]}
            ),
            "flag": lambda s: s["created"].update(network="yes"),
        }
        for label, change in broken.items():
            state = json.loads(json.dumps(valid))
            change(state)
            os.unlink(self.root / "state.json")
            lab.save(self.root, state)
            with self.subTest(label), self.assertRaises(lab.Refused):
                lab.check_root(self.base, self.root)

    def test_unowned_root_is_never_deleted(self):
        (self.root / "instance").write_text("labother\n")
        with self.assertRaises(lab.Refused):
            lab.remove_root(self.root)
        self.assertTrue(self.root.exists())
        link = self.base / "labl1nk"
        link.symlink_to(self.root)
        with self.assertRaises((lab.Refused, ValueError, OSError)):
            lab.remove_root(link)
        self.assertTrue(self.root.exists())


if __name__ == "__main__":
    unittest.main()
