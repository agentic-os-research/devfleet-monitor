# SPDX-License-Identifier: GPL-3.0-only
"""Subject-side fixtures: SSH rendering, manage() routing and the exporter helper.

No SSH connection, sudo, package or service change: hosts are stand-ins.
"""

import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from hmos import exporter, subjects

NEVRA = "node-exporter-1.13.1-2.fc44.x86_64"
PKG = "node-exporter"
NEWER = "node-exporter-1.13.2-1.fc44.x86_64"


def stored(action, reason, nevra, repo="updates"):
    return {"action": action, "reason": reason, "nevra": nevra,
            "repo_id": f"@stored_transaction({repo})",
            "package_path": f"./packages/{nevra}.rpm"}  # fmt: skip


INSTALL = {"version": "1.0", "rpms": [
    stored("Install", "User", NEVRA),
    stored("Install", "Dependency", "dep-1-1.fc44.x86_64", "fedora"),
]}  # fmt: skip
REPLACED = {
    "action": "Replaced",
    "reason": "User",
    "nevra": NEVRA,
    "repo_id": "@System",
}
UPGRADE = {"version": "1.0", "rpms": [stored("Upgrade", "User", NEWER), REPLACED]}
UNIT = f"[Service]\n{chr(10).join(exporter.UNIT_LINES)}\n"


class FakeHost(exporter.Host):
    """A Fedora 44 subject rooted in a temporary directory."""

    def __init__(self, root, nodename="machine-b"):
        self.root, self.owner_uid, self.nodename = Path(root), os.getuid(), nodename
        self.calls, self.nevra, self.tx = [], None, INSTALL
        self.enabled, self.active, self.started_with = "disabled", "inactive", None
        for name, text in (
            ("/etc/os-release", "ID=fedora\nVERSION_ID=44\n"),
            ("/sys/fs/selinux/enforce", "1"),
        ):
            self.path(name).parent.mkdir(parents=True, exist_ok=True)
            self.path(name).write_text(text)
        for name in ("/etc/default", exporter.STATE_DIR, "/proc/net"):
            self.path(name).mkdir(parents=True, exist_ok=True)
        os.chmod(self.path(exporter.STATE_DIR), 0o755)
        self.listen()

    def uname(self):
        return SimpleNamespace(nodename=self.nodename, machine="x86_64")

    def euid(self):
        return self.owner_uid

    def uid(self, user):
        return 990

    def pid_uid(self, pid):
        return 990

    def pause(self):
        pass

    def listen(self):
        args = (exporter.read(self, exporter.DEFAULTS) or b"").decode()
        local = "0100007F" if "127.0.0.1:9100" in args else "00000000"
        row = f"   0: {local}:238C 00000000:0000 0A 0 0 0\n"
        table = "  sl local rem st\n" + (row if self.active == "active" else "")
        self.path("/proc/net/tcp").write_text(table)

    def scrape(self):
        if self.active != "active":
            raise OSError("connection refused")
        lines = [f'node_uname_info{{machine="x86_64",nodename="{self.nodename}"}} 1']
        lines += [
            f'node_scrape_collector_success{{collector="{c}"}} 1'
            for c in exporter.COLLECTORS
        ]
        return "\n".join(lines) + "\n"

    def run(self, argv, umask=-1):
        self.calls.append(argv)
        tool, args, out, code = Path(argv[0]).name, argv[1:], "", 0
        if tool == "rpm" and "-qf" in args:
            out = PKG + "\n"
        elif tool == "rpm":
            out, code = (f"{PKG} {self.nevra}\n", 0) if self.nevra else ("", 1)
        elif tool == "dnf5" and "replay" in args:
            assert umask == 0o022
            self.nevra = self.tx["rpms"][0]["nevra"]
            for name, text in (
                (exporter.UNIT_PATH, UNIT),
                (exporter.BINARY, "binary"),
                (exporter.DEFAULTS, "# packaged\nARGS=''\n"),
            ):
                path = self.path(name)
                path.parent.mkdir(parents=True, exist_ok=True)
                if not path.exists():
                    path.write_text(text)
                    os.chmod(path, 0o644)
        elif tool == "dnf5":
            store = Path(next(a for a in args if a.startswith("--store="))[8:])
            if self.tx in ("fail", "silent"):
                out, code = "Nothing to do.\n", int(self.tx == "fail")
                out = out if code else ""
            elif self.tx is None:
                out = "Nothing to do.\n"
            else:
                store.mkdir()
                (store / "transaction.json").write_text(json.dumps(self.tx))
        elif tool == "systemctl":
            out = self.systemctl(args)
        elif tool == "runuser":
            out = " ".join(
                f.split("=")[0].replace("--", "--[no-]") for f in exporter.FLAGS
            )
        return subprocess.CompletedProcess(argv, code, out, "")

    def systemctl(self, args):
        verb = args[0]
        if verb == "is-active":
            return self.active + "\n"
        if verb == "is-enabled":
            return self.enabled + "\n"
        if verb == "show" and "--value" in args:
            return "4242\n"
        if verb == "show":
            vendor = exporter.VENDOR_DROPINS + "10-timeout-abort.conf"
            return f"FragmentPath={exporter.UNIT_PATH}\nDropInPaths={vendor}\n"
        if verb == "enable":
            self.enabled, self.active = "enabled", "active"
            self.started_with = exporter.read(self, exporter.DEFAULTS)
        elif verb == "disable":
            self.enabled = "disabled"
        elif verb == "stop":
            self.active = "inactive"
        self.listen()
        return ""

    def mutations(self):
        return [
            c
            for c in self.calls
            if Path(c[0]).name in ("dnf5", "restorecon")
            or c[1] in ("enable", "disable", "stop", "restart")
        ]


class Helper(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.host = FakeHost(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def helper(
        self, action, expected="machine-b", instance="lab", code=0, request=None
    ):
        umask = os.umask(0o022)
        try:
            with mock.patch("sys.stdout") as out, mock.patch("sys.stderr"):
                argv = [action, expected, instance]
                if request is not None:
                    argv.append(request)
                code_seen = exporter.main(argv, self.host)
        finally:
            os.umask(umask)
        self.assertEqual(code_seen, code)
        line = out.write.call_args_list[-2].args[0]
        return json.loads(line.removeprefix("HMOS-RESULT "))

    def test_install_is_loopback_before_start_idempotent_and_removable(self):
        result = self.helper("apply")
        self.assertTrue(result["changed"])
        self.assertIn(b"--web.listen-address=127.0.0.1:9100", self.host.started_with)
        self.assertIn(b"--collector.disable-defaults", self.host.started_with)
        self.assertEqual(result["listeners"], ["127.0.0.1"])
        dnf = [c for c in self.host.calls if c[0] == "/usr/bin/dnf5"]
        self.assertEqual([c[7] for c in dnf], ["install", "replay"])
        self.assertEqual(dnf[1][8], dnf[0][8].removeprefix("--store="))
        self.assertIn("--setopt=localpkg_gpgcheck=1", dnf[1])
        self.assertTrue(self.helper("check")["complete"])
        before = len(self.host.mutations())
        self.assertFalse(self.helper("apply")["changed"])
        self.assertEqual(len(self.host.mutations()), before)
        extra = self.host.path(exporter.PRIVATE + "/operator-note")
        extra.write_text("keep")
        self.assertIn("unexpected files", self.helper("remove", code=3)["message"])
        self.assertEqual(self.host.active, "active")
        extra.unlink()
        self.assertEqual(self.helper("remove")["residue"], [NEVRA])
        self.assertEqual(
            self.host.path(exporter.DEFAULTS).read_text(), "# packaged\nARGS=''\n"
        )
        self.assertEqual(
            (self.host.enabled, self.host.active), ("disabled", "inactive")
        )
        self.assertEqual(self.host.nevra, NEVRA)
        self.assertFalse(self.host.path(exporter.STATE_DIR + "/state.json").exists())
        self.assertFalse(self.helper("remove")["changed"])

    def test_refusals_precede_changes(self):
        self.assertIn("identity", self.helper("apply", "machine-a", code=3)["message"])
        self.host.nevra = NEVRA
        self.assertIn("not owned", self.helper("apply", code=3)["message"])
        self.assertIn(
            "complete installation", self.helper("update-exporter", code=3)["message"]
        )
        self.assertEqual(self.host.mutations(), [])
        self.host.nevra = None
        self.helper("apply")
        self.assertIn(
            "owned by instance lab",
            self.helper("apply", instance="other", code=3)["message"],
        )
        self.host.path(exporter.DEFAULTS).write_text(
            "ARGS='--web.listen-address=:9100'\n"
        )
        before = len(self.host.mutations())
        self.assertIn("outside the helper", self.helper("apply", code=3)["message"])
        self.assertIn("outside the helper", self.helper("remove", code=3)["message"])
        self.assertEqual(len(self.host.mutations()), before)
        self.assertTrue(self.host.path(exporter.STATE_DIR + "/state.json").exists())

    def test_check_requires_service_owned_rpm_and_exact_identity(self):
        self.helper("apply")
        self.assertTrue(self.helper("check")["complete"])
        self.host.enabled = "disabled"
        self.assertFalse(self.helper("check")["complete"])
        self.host.enabled, self.host.nevra = "enabled", None
        self.assertFalse(self.helper("check")["complete"])
        for nodename, expected, same in [
            ("machine-b.lab.example", "machine-b", True),
            ("machine-b.lab.example", "MACHINE-B.lab.example", True),
            ("machine-b", "machine-b.lab.example", False),
            ("machine-b.lab.example", "machine-b.other.example", False),
            ("machine-bb", "machine-b", False),
        ]:
            self.assertEqual(exporter.same_host(nodename, expected), same)

    def test_interrupted_install_resumes_without_a_second_transaction(self):
        exporter.private_dirs(self.host)
        exporter.save_state(self.host, {"instance": "lab", "phase": "installing"})
        self.host.run([exporter.DNF[0], "replay", "x"], umask=0o022)
        self.host.calls.clear()
        self.assertTrue(self.helper("apply")["changed"])
        self.assertFalse([c for c in self.host.calls if c[0] == "/usr/bin/dnf5"])

    def test_update_is_exporter_only_and_restarts_once(self):
        self.helper("apply")
        self.host.tx = None
        self.assertFalse(self.helper("update-exporter")["changed"])
        for failure in ("fail", "silent"):
            self.host.tx = failure
            message = self.helper("update-exporter", code=1)["message"]
            self.assertIn("dnf5 upgrade", message)
        self.assertEqual(exporter.load_state(self.host)["phase"], "active")
        self.host.tx = UPGRADE
        self.host.calls.clear()
        result = self.helper("update-exporter")
        self.assertEqual((result["changed"], result["nevra"]), (True, NEWER))
        verbs = [c[1] for c in self.host.calls if c[0] == "/usr/bin/systemctl"]
        self.assertEqual(verbs.count("restart"), 1)
        self.assertEqual(self.helper("check")["last"], "update-exporter")

    def test_update_receipt_only_after_verified_helper_success(self):
        self.helper("apply")
        self.host.tx = UPGRADE
        request = "a" * 32
        with mock.patch.object(
            exporter, "verify_running", side_effect=RuntimeError("offline")
        ):
            self.helper("update-exporter", request=request, code=1)
        self.assertFalse(self.helper("check").get("update"))
        self.host.tx = None
        self.helper("update-exporter", request=request)
        receipt = self.helper("check")["update"]
        self.assertEqual(receipt, {"request": request, "nevra": NEWER, "changed": True})
        self.host.nevra = NEVRA  # Simulate an unrelated package change.
        self.assertFalse(self.helper("update-exporter")["changed"])
        self.assertFalse(self.helper("check").get("update"))

    def test_completed_request_retry_keeps_upgrade_result_and_checks_drift(self):
        self.helper("apply")
        self.host.tx = UPGRADE
        request = "b" * 32
        first = self.helper("update-exporter", request=request)
        receipt = self.helper("check")["update"]
        self.assertTrue(first["changed"])

        self.host.tx = None
        self.host.calls.clear()
        retry = self.helper("update-exporter", request=request)
        self.assertEqual(retry, first)
        self.assertEqual(self.helper("check")["update"], receipt)
        with mock.patch.object(self.host, "active", "inactive"):
            self.helper("update-exporter", request=request, code=3)
        self.host.nevra = NEVRA
        self.helper("update-exporter", request=request, code=3)
        self.assertEqual(self.helper("check")["update"], receipt)
        self.assertEqual(self.host.mutations(), [])

    def test_completed_noop_cannot_install_a_later_upgrade(self):
        self.helper("apply")
        self.host.tx = None
        request = "c" * 32
        first = self.helper("update-exporter", request=request)
        self.assertFalse(first["changed"])

        self.host.tx = UPGRADE
        self.host.calls.clear()
        self.assertEqual(self.helper("update-exporter", request=request), first)
        self.assertEqual(self.host.mutations(), [])
        self.assertTrue(self.helper("update-exporter", request="d" * 32)["changed"])

    def test_only_updates_take_a_well_formed_request(self):
        for action, request in (("apply", "a" * 32), ("update-exporter", "invalid")):
            with self.subTest(action=action), mock.patch("sys.stderr"):
                code = exporter.main([action, "machine-b", "lab", request], self.host)
                self.assertEqual(code, 2)
        self.assertEqual(self.host.calls, [])

    def test_transaction_guard(self):
        check = exporter.check_transaction
        self.assertEqual(len(check(INSTALL, "install")), 2)
        self.assertEqual(check(UPGRADE, "upgrade", PKG), [NEWER])
        first, dep = INSTALL["rpms"]
        upgrade = UPGRADE["rpms"][0]
        other = "glibc-9-1.fc44.x86_64"
        for bad, verb in [
            ({"rpms": [{**first, "repo_id": "updates"}]}, "install"),
            ({"rpms": [stored("Install", "User", NEVRA, "copr")]}, "install"),
            ({"rpms": [{**first, "package_path": "./packages/x.rpm"}]}, "install"),
            ({"rpms": [{**first, "package_path": "/srv/x.rpm"}]}, "install"),
            ({"rpms": [first, stored("Install", "User", other)]}, "install"),
            ({"rpms": [first, stored("Upgrade", "User", other)]}, "install"),
            ({"rpms": [first, stored("Remove", "User", other)]}, "install"),
            ({"rpms": [first, stored("Reason Change", "User", other)]}, "install"),
            ({"rpms": [first], "groups": [{"id": "x"}]}, "install"),
            ({"rpms": [first], "unexpected": 1}, "install"),
            ({"rpms": [first] + [dep] * 6}, "install"),
            ({"rpms": [stored("Downgrade", "User", NEVRA), REPLACED]}, "upgrade"),
            ({"rpms": [stored("Reinstall", "User", NEVRA)]}, "upgrade"),
            ({"rpms": [upgrade, REPLACED, dep]}, "upgrade"),
            ({"rpms": [stored("Upgrade", "User", other)]}, "upgrade"),
            ({"rpms": [upgrade, {**REPLACED, "nevra": other}]}, "upgrade"),
            (INSTALL, "upgrade"),
        ]:
            with self.subTest(bad=bad), self.assertRaises(exporter.Refused):
                check(bad, verb, PKG if verb == "upgrade" else None)

    def test_standalone_usage_from_stdin(self):
        result = subprocess.run(
            [sys.executable, "-I", "-", "apply", "bad/host", "lab"],
            input=exporter.__loader__.get_data(exporter.__file__),
            capture_output=True,
            timeout=30,
            check=False,
        )
        self.assertEqual((result.returncode, result.stdout), (2, b""))


class Subjects(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.key, self.known = self.dir / "id_test", self.dir / "known_hosts"
        for path in (self.key, self.known):
            path.write_text("synthetic\n")
            os.chmod(path, 0o600)
        self.source = self.dir / "aliases"
        self.site = {"subjects": [
            {"label": "node-a", "ssh_alias": "gateway", "expected_host": "machine-a"},
            {"label": "node-b", "ssh_alias": "builder", "expected_host": "machine-b",
             "via": "gateway"},
        ]}  # fmt: skip
        self.config = self.dir / "ssh_config"
        self.write(self.config, "Host x\n")

    def tearDown(self):
        self.tmp.cleanup()

    def write(self, path, text, mode=0o600):
        path.write_text(text)
        os.chmod(path, mode)

    def aliases(self, extra="", port="2222"):
        blocks = [
            f"Host {alias}\n  HostName {host}\n  Port {port}\n  User monitor\n"
            f"  IdentityFile {self.key}\n  HostKeyAlias {key_alias}\n"
            f"  UserKnownHostsFile {self.known}\n"
            for alias, host, key_alias in (
                ("gateway", "192.0.2.10", "machine-a"),
                ("builder", "fd00::b", "machine-b"),
            )
        ]
        return "# synthetic\n" + "\n".join(blocks) + extra

    def test_rendered_config_is_strict_for_both_hops(self):
        self.write(self.source, self.aliases())
        text = subjects.ssh_config(self.site, self.source)
        builder = text.split("Host builder\n")[1].split("\n\n")[0]
        gateway = text.split("Host gateway\n")[1].split("\n\n")[0]
        self.assertIn("ProxyJump gateway", builder)
        self.assertIn("ProxyJump none", gateway)
        for setting in ("StrictHostKeyChecking yes", "ControlPath none", "ForwardAgent no",
                        "IdentityAgent none", "GlobalKnownHostsFile none", "BatchMode yes"):  # fmt: skip
            self.assertIn(f"\n  {setting}\n", text)
        for unsafe in ("Forward ", "Include", "Match", "ProxyCommand", "%", "~"):
            self.assertNotIn(unsafe, text)
        if not Path(subjects.SSH).exists():
            self.skipTest("ssh client absent; syntax not checked with ssh -G")
        self.write(self.config, text)
        effective = {}
        for alias in ("builder", "gateway", "unlisted"):
            result = subprocess.run(
                [subjects.SSH, "-G", "-F", self.config, alias],
                capture_output=True, text=True, timeout=10, check=True,
            )  # fmt: skip
            effective[alias] = set(result.stdout.splitlines())
        self.assertLessEqual(
            {"proxyjump gateway", "port 2222", "stricthostkeychecking true",
             f"userknownhostsfile {self.known}", "hostkeyalias machine-b",
             "forwardagent no", "controlmaster false", "identityagent none",
             "clearallforwardings no", "permitlocalcommand no"},
            effective["builder"],
        )  # fmt: skip
        self.assertNotIn("proxyjump gateway", effective["gateway"])
        self.assertIn("userknownhostsfile none", effective["unlisted"])

    def test_alias_file_rules(self):
        good = self.aliases()
        cases = [
            ("group-writable", good, 0o620),
            ("CRLF", good.replace("\n", "\r\n"), 0o600),
            ("no final newline", good.rstrip("\n"), 0o600),
            ("ProxyCommand", good + "  ProxyCommand nc %h %p\n", 0o600),
            ("LocalForward", good + "  LocalForward 9100 localhost:9100\n", 0o600),
            ("Include", "Include other\n" + good, 0o600),
            ("relative key", good.replace(f" {self.key}", " id_test"), 0o600),
            ("token", good.replace(str(self.key), str(self.key) + "%d"), 0o600),
            ("dot-dot", good.replace(str(self.key), f"{self.dir}/../id_test"), 0o600),
            ("equals", good.replace("User monitor", "User=monitor"), 0o600),
            ("comment", good.replace("User monitor", "User monitor # x"), 0o600),
            ("duplicate", good + "Host GATEWAY\n", 0o600),
            ("pattern", good + "Host *\n", 0o600),
            ("repeated key", good + "  User other\n", 0o600),
            (
                "missing key",
                good.replace(f"  UserKnownHostsFile {self.known}\n", "", 1),
                0o600,
            ),
            ("port", self.aliases(port="70000"), 0o600),
            ("hostname option", good.replace("192.0.2.10", "-oProxyCommand"), 0o600),
            ("non-ASCII", good + "# caf\u00e9\n", 0o600),
            ("missing jump", good.replace("Host gateway", "Host other"), 0o600),
        ]
        for name, text, mode in cases:
            with self.subTest(name), self.assertRaises(ValueError):
                self.write(self.source, text, mode)
                subjects.ssh_config(self.site, self.source)
        self.write(self.source, good)
        os.chmod(self.key, 0o640)
        with self.assertRaises(ValueError):
            subjects.ssh_config(self.site, self.source)
        os.chmod(self.key, 0o600)
        loop = {"subjects": [
            {"ssh_alias": "gateway", "via": "builder"},
            {"ssh_alias": "builder", "via": "gateway"},
        ]}  # fmt: skip
        with self.assertRaisesRegex(ValueError, "loops"):
            subjects.ssh_config(loop, self.source)
        with self.assertRaisesRegex(ValueError, "absolute"):
            subjects.ssh_config(self.site, Path("aliases"))

    def manage(self, mode, action, replies, instance="lab"):
        node = {
            **self.site["subjects"][1],
            "platform": "fedora-44-x86_64",
            "mode": mode,
        }
        calls = []

        def fake(node, config, command, stdin, timeout):
            calls.append(command)
            reply = replies.pop(0)
            code = 1 if reply is None else reply.pop("exit", 3 * (not reply["ok"]))
            line = "HMOS-RESULT " + json.dumps(reply) if reply else ""
            err = b"" if reply else b"sudo: no askpass program specified"
            return subprocess.CompletedProcess(command, code, line.encode(), err)

        with mock.patch.object(subjects, "_ssh", fake), mock.patch("sys.stderr"):
            try:
                subjects.manage(node, self.config, instance, action)
            finally:
                self.calls = calls

    def test_manage_routes_each_mode_safely(self):
        pending = {"ok": True, "owner": None, "complete": False}
        done = {"ok": True, "owner": "lab", "complete": True, "last": "apply"}
        healthy = {"ok": True, "loopback_only": True, "identity_ok": True,
                   "collectors": list(exporter.COLLECTORS)}  # fmt: skip
        self.manage("existing", "remove", [])
        self.manage("existing", "apply", [healthy])
        self.assertEqual(self.calls[0][:4], ["/usr/bin/python3", "-I", "-", "check"])
        with self.assertRaisesRegex(RuntimeError, "missing collectors: .*'uname'"):
            self.manage("existing", "apply", [{**healthy, "collectors": ["cpu"]}])
        with self.assertRaises(ValueError):
            self.manage("existing", "update-exporter", [])
        digest = hashlib.sha256(subjects.HELPER.read_bytes()).hexdigest()
        with self.assertRaises(subjects.HandoffRequired) as handoff:
            self.manage("manual", "apply", [pending])
        text = str(handoff.exception)
        for part in (digest, "apply machine-b lab", "preview", "existing root shell"):
            self.assertIn(part, text)
        self.assertIn("sudo -A mkdir -m 0700 /root/hmos-lab   # stop if", text)
        steps = "\n".join(x for x in text.splitlines() if x.startswith("  "))
        self.assertEqual(steps.count("sudo "), steps.count("sudo -A "))
        self.assertEqual(len(self.calls), 1)
        updated = {**done, "last": "update-exporter"}
        with self.assertRaisesRegex(subjects.HandoffRequired, "update-exporter"):
            self.manage("manual", "update-exporter", [updated])
        with self.assertRaisesRegex(subjects.HandoffRequired, "update-exporter"):
            self.manage("assisted", "update-exporter", [done])
        self.assertEqual(len(self.calls), 1)
        with self.assertRaises(subjects.HandoffRequired):
            self.manage("assisted", "apply", [pending])
        self.assertEqual(len(self.calls), 1)
        self.assertNotEqual(self.calls[0][0], "/usr/bin/sudo")
        self.manage("manual", "apply", [done])
        self.manage("assisted", "apply", [done])
        self.assertEqual(len(self.calls), 1)
        with self.assertRaises(subjects.HandoffRequired) as preview:
            self.manage("assisted", "preview", [pending])
        self.assertEqual(str(preview.exception).count(" preview machine-b lab"), 1)
        with self.assertRaisesRegex(RuntimeError, "identity mismatch"):
            self.manage(
                "assisted", "remove", [{"ok": False, "message": "identity mismatch"}]
            )
        self.assertEqual(len(self.calls), 1)
        for args in (("assisted", "apply", [], "a/b"), ("assisted", "upgrade-all", [])):
            with self.subTest(args), self.assertRaises(ValueError):
                self.manage(*args)
        with self.assertRaises(ValueError):
            subjects.manage({}, Path("ssh_config"), "lab", "apply")

    def test_remote_output_is_bounded_and_terminal_controls_are_escaped(self):
        with mock.patch.object(subjects, "OUTPUT_LIMIT", 1024):
            result = subjects._bounded_run(
                [sys.executable, "-c", "import sys; sys.stdout.write('x' * 2048)"],
                b"",
                10,
            )
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, b"")
        self.assertIn(b"remote output exceeded", result.stderr)
        with mock.patch.object(subjects, "OUTPUT_LIMIT", 1024):
            result = subjects._bounded_run(
                [
                    sys.executable,
                    "-c",
                    "import sys; sys.stderr.write('x' * 2048)",
                ],
                b"",
                10,
            )
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, b"")
        self.assertIn(b"remote output exceeded", result.stderr)

        control = "\x1b]52;c;YXR0YWNr\x07\u202eforged".encode()
        proc = subprocess.CompletedProcess([], 1, b"", control)
        with self.assertRaises(RuntimeError) as raised:
            subjects._result({"label": "node-b"}, "check", proc)
        message = str(raised.exception)
        self.assertNotIn("\x1b", message)
        self.assertNotIn("\u202e", message)
        self.assertIn("\\x1b", message)
        self.assertIn("\\u202e", message)

        malformed = subprocess.CompletedProcess([], 0, b"HMOS-RESULT []\n", b"")
        with self.assertRaisesRegex(RuntimeError, "malformed result"):
            subjects._result({"label": "node-b"}, "check", malformed)


if __name__ == "__main__":
    unittest.main()
