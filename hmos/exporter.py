# SPDX-License-Identifier: GPL-3.0-only
"""Loopback-only Fedora 44 Node Exporter helper for one named machine.

Copy this single file to the machine, check its digest and run it locally:

  python3 -I exporter.py check EXPECTED_HOST INSTANCE         (read-only)
  sudo -A python3 -I exporter.py preview EXPECTED_HOST INSTANCE  (no package change)
  sudo -A python3 -I exporter.py apply|remove EXPECTED_HOST INSTANCE
  sudo -A python3 -I exporter.py update-exporter EXPECTED_HOST INSTANCE [REQUEST]

The last stdout line is "HMOS-RESULT <json>". Exit status: 0 done,
2 usage, 3 refused before an unsafe change, 1 other failure.
"""

import fcntl
import hashlib
import ipaddress
import json
import os
import pwd
import re
import shutil
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

ACTIONS = ("check", "preview", "apply", "remove", "update-exporter")
NAME = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,62}")
UPDATE_REQUEST = re.compile(r"[0-9a-f]{32}")
UNIT = "prometheus-node-exporter.service"
UNIT_PATH = "/usr/lib/systemd/system/" + UNIT
BINARY = "/usr/bin/prometheus-node-exporter"
DEFAULTS = "/etc/default/prometheus-node-exporter"
UNIT_LINES = (
    "User=prometheus",
    "EnvironmentFile=" + DEFAULTS,
    "ExecStart=" + BINARY + " $ARGS",
)
STATE_DIR = "/var/lib/host-metrics-over-ssh"
PACKAGE = "node-exporter"
REPOS = ("fedora", "updates")
STORED = tuple(f"@stored_transaction({repo})" for repo in REPOS)
DNF = ["/usr/bin/dnf5", "-y", *(f"--repo={repo}" for repo in REPOS)]
DNF += ["--setopt=gpgcheck=1", "--setopt=localpkg_gpgcheck=1"]
DNF += ["--setopt=install_weak_deps=False"]
MAX_DEPENDENCIES = 5
COLLECTORS = ("loadavg", "cpu", "stat", "processes", "meminfo", "netdev")
COLLECTORS += ("netstat", "sockstat", "filesystem", "uname")
TRANSIENT = r"^(lo|veth.*|tap.*|tun.*|vnet.*|virbr.*|docker.*|br-.*|cni.*|podman.*)$"
FLAGS = ["--web.listen-address=127.0.0.1:9100", "--web.disable-exporter-metrics"]
FLAGS += ["--collector.disable-defaults", *(f"--collector.{c}" for c in COLLECTORS)]
FLAGS += [f"--collector.netdev.device-exclude={TRANSIENT}"]
PRIVATE = STATE_DIR + "/private"
KNOWN_PRIVATE = ("defaults.orig", ".defaults.orig.hmos-tmp", "transaction")
PHASES = ("installing", "installed", "configured", "active", "updating")
VENDOR_DROPINS = "/usr/lib/systemd/system/service.d/"
ENV = {"PATH": "/usr/sbin:/usr/bin", "LC_ALL": "C.UTF-8"}


class Refused(Exception):
    """A safety check failed before the next change."""


def digest(data):
    return None if data is None else hashlib.sha256(data).hexdigest()


def desired(instance):
    return (
        f"# Managed by host-metrics-over-ssh instance {instance}; "
        "the helper's remove action restores the original.\n"
        f"ARGS='{' '.join(FLAGS)}'\n"
    ).encode()


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


class Host:
    """System access; tests replace it with a stand-in rooted elsewhere."""

    root = Path("/")
    owner_uid = 0

    def path(self, name):
        return self.root / name.lstrip("/")

    def run(self, argv, umask=-1):
        return subprocess.run(
            argv,
            capture_output=True,
            text=True,
            env=ENV,
            umask=umask,
            timeout=1800,
            check=False,
        )

    def uname(self):
        return os.uname()

    def euid(self):
        return os.geteuid()

    def uid(self, user):
        return pwd.getpwnam(user).pw_uid

    def scrape(self):
        opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}), NoRedirect()
        )
        with opener.open("http://127.0.0.1:9100/metrics", timeout=5) as reply:
            return reply.read(8 << 20).decode()

    def pid_uid(self, pid):
        status = self.path(f"/proc/{pid}/status").read_text()
        return int(re.search(r"^Uid:\s+(\d+)", status, re.MULTILINE).group(1))

    def pause(self):
        time.sleep(1)


def call(host, *argv, umask=-1):
    result = host.run(list(argv), umask=umask)
    if result.returncode:
        raise RuntimeError(f"{' '.join(argv[:3])} failed: {result.stderr[-800:]}")
    return result.stdout


def read(host, name):
    try:
        return host.path(name).read_bytes()
    except FileNotFoundError:
        return None


def same_host(nodename, expected):
    """Match an expected FQDN exactly, or a short name against the first label."""
    name, want = (nodename or "").lower(), expected.lower()
    return name == want or ("." not in want and name.split(".")[0] == want)


def identify(host, expected):
    """Refuse anything but the named Fedora 44 x86_64 machine in enforcing mode."""
    uname = host.uname()
    if not same_host(uname.nodename, expected):
        raise Refused(f"identity mismatch: expected {expected}, found {uname.nodename}")
    release = dict(
        line.split("=", 1)
        for line in (read(host, "/etc/os-release") or b"").decode().splitlines()
        if "=" in line
    )
    found = (release.get("ID", "").strip('"'), release.get("VERSION_ID", "").strip('"'))
    if found != ("fedora", "44") or uname.machine != "x86_64":
        raise Refused(
            f"unsupported platform {found} {uname.machine}; Fedora 44 x86_64 only"
        )
    if (read(host, "/sys/fs/selinux/enforce") or b"").strip() != b"1":
        raise Refused("SELinux must be enforcing")


def package(host):
    result = host.run(
        [
            "/usr/bin/rpm",
            "-q",
            PACKAGE,
            "--qf",
            "%{NAME} %{NEVRA}\n",
        ]
    )
    if result.returncode:
        return None
    if len(result.stdout.split()) != 2:
        raise Refused(f"ambiguous {PACKAGE} packages: {result.stdout.split()}")
    return tuple(result.stdout.split())


def load_state(host):
    raw = read(host, STATE_DIR + "/state.json")
    if raw is None:
        return None
    try:
        state = json.loads(raw)
        assert isinstance(state, dict) and NAME.fullmatch(state["instance"])
        assert state["phase"] in PHASES
    except (ValueError, KeyError, TypeError, AssertionError) as error:
        raise Refused(
            f"unreadable helper state {STATE_DIR}/state.json; repair by hand"
        ) from error
    return state


def write(host, name, data, mode):
    """Atomically replace a file and keep its SELinux label."""
    path = host.path(name)
    temp = path.with_name(f".{path.name}.hmos-tmp")
    temp.unlink(missing_ok=True)
    fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode)
    try:
        os.fchmod(fd, mode)
        os.write(fd, data)
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(temp, path)
    dir_fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(dir_fd)
    finally:
        os.close(dir_fd)
    if not name.startswith(STATE_DIR):
        call(host, "/usr/sbin/restorecon", "-F", name)


def save_state(host, state):
    write(
        host,
        STATE_DIR + "/state.json",
        json.dumps(state, sort_keys=True).encode(),
        0o644,
    )


def private_dirs(host):
    for name, mode in ((STATE_DIR, 0o755), (PRIVATE, 0o700)):
        path = host.path(name)
        if not path.exists():
            path.mkdir()
            os.chmod(path, mode)
        info = path.lstat()
        if (
            not path.is_dir()
            or path.is_symlink()
            or info.st_uid != host.owner_uid
            or info.st_mode & 0o7777 != mode
        ):
            raise Refused(
                f"{name} must be a real directory owned by root with mode {mode:o}"
            )


def check_transaction(tx, verb, owned=None):
    """Accept only a stored exporter install or an exporter-only upgrade."""
    keys = {"version", "rpms", "groups", "environments", "modules"}
    if not isinstance(tx, dict) or set(tx) - keys:
        raise Refused("unexpected transaction format")
    if any(tx.get(key) for key in ("groups", "environments", "modules")):
        raise Refused("transaction changes groups, environments or modules")
    rpms, main, deps = tx.get("rpms"), [], []
    if not isinstance(rpms, list) or not rpms:
        raise Refused("empty transaction")
    for item in rpms:
        if not isinstance(item, dict) or not isinstance(item.get("nevra"), str):
            raise Refused("unexpected transaction entry")
        nevra, action, reason = item["nevra"], item.get("action"), item.get("reason")
        name, source = nevra.rsplit("-", 2)[0], item.get("repo_id")
        if (verb, action, name, source) == ("upgrade", "Replaced", owned, "@System"):
            if "package_path" in item:
                raise Refused(f"{nevra}: unexpected package for a replaced version")
            continue
        if (
            source not in STORED
            or item.get("package_path") != f"./packages/{nevra}.rpm"
        ):
            raise Refused(f"{nevra}: not a stored fedora or updates package")
        if (verb, action, reason) == ("install", "Install", "Dependency"):
            deps.append(nevra)
        elif reason == "User" and (action, name) == (
            ("Install", PACKAGE) if verb == "install" else ("Upgrade", owned)
        ):
            main.append(nevra)
        else:
            raise Refused(f"unexpected transaction action {action} {reason} {nevra}")
    if len(main) != 1 or len(deps) > MAX_DEPENDENCIES:
        raise Refused(f"transaction is not limited to the exporter: {main + deps}")
    return main + deps


def preview(host, verb, target):
    """Store and verify a DNF transaction; print exactly what it would change."""
    store = host.path(PRIVATE + "/transaction")
    if store.exists():
        shutil.rmtree(store)
    result = host.run([*DNF, verb, f"--store={store}", target], umask=0o022)
    output = (result.stdout + result.stderr)[-800:]
    if result.returncode:
        raise RuntimeError(f"dnf5 {verb} preview failed: {output}")
    if not (store / "transaction.json").exists():
        if "Nothing to do" not in output:
            raise RuntimeError(f"dnf5 {verb} stored no transaction: {output}")
        return None, []
    owned = target if verb == "upgrade" else None
    changes = check_transaction(
        json.loads((store / "transaction.json").read_text()), verb, owned
    )
    print(
        f"Signed-repository transaction ({verb}):",
        *changes,
        sep="\n  ",
        file=sys.stderr,
    )
    return store, changes


def replay(host, store):
    call(host, *DNF, "replay", str(store), umask=0o022)
    shutil.rmtree(store)


def systemctl(host, *args):
    return host.run(["/usr/bin/systemctl", *args, UNIT]).stdout.strip()


def verify_package(host, name):
    """Check the packaged unit, binary, flags and lack of overrides."""
    lines = [
        line.strip() for line in (read(host, UNIT_PATH) or b"").decode().splitlines()
    ]
    for line in UNIT_LINES:
        key = line.split("=", 1)[0] + "="
        if [item for item in lines if item.startswith(key)] != [line]:
            raise Refused(f"{UNIT_PATH}: expected exactly {line!r}")
    shown = dict(
        line.split("=", 1)
        for line in systemctl(
            host, "show", "--property=FragmentPath,DropInPaths"
        ).splitlines()
    )
    extra = [
        p
        for p in shown.get("DropInPaths", "").split()
        if not p.startswith(VENDOR_DROPINS)
    ]
    if shown.get("FragmentPath") != UNIT_PATH or extra:
        raise Refused(f"{UNIT} has an override or unexpected unit file: {shown}")
    for item in (UNIT_PATH, BINARY):
        info = host.path(item).lstat()
        if (
            info.st_uid != host.owner_uid
            or info.st_mode & 0o022
            or host.path(item).is_symlink()
        ):
            raise Refused(f"{item}: unexpected owner or permissions")
    owner = call(host, "/usr/bin/rpm", "-qf", "--qf", "%{NAME}\n", BINARY).strip()
    if owner != name:
        raise Refused(f"{BINARY} belongs to {owner}, not {name}")
    usage = host.run(["/usr/sbin/runuser", "-u", "prometheus", "--", BINARY, "--help"])
    missing = [
        f
        for f in FLAGS
        if f.split("=")[0].lstrip("-") not in usage.stdout + usage.stderr
    ]
    if missing:
        raise Refused(f"installed exporter lacks flags: {missing}")


def listeners(host):
    """Return the addresses listening on TCP port 9100."""
    found = []
    for table in ("/proc/net/tcp", "/proc/net/tcp6"):
        for row in (read(host, table) or b"").decode().splitlines()[1:]:
            local, state = row.split()[1], row.split()[3]
            address, port = local.split(":")
            if state != "0A" or int(port, 16) != 9100:
                continue
            raw = bytes.fromhex(address)
            raw = b"".join(raw[i : i + 4][::-1] for i in range(0, len(raw), 4))
            found.append(ipaddress.ip_address(raw))
    return found


def loopback(address):
    mapped = getattr(address, "ipv4_mapped", None)
    return address.is_loopback or bool(mapped and mapped.is_loopback)


def exporter_status(host, expected):
    """Describe the running exporter without changing anything."""
    addresses = listeners(host)
    status = {
        "listeners": [str(a) for a in addresses],
        "nodename": None,
        "collectors": [],
    }
    status["loopback_only"] = bool(addresses) and all(map(loopback, addresses))
    if not status["loopback_only"]:
        return status
    for _ in range(15):
        try:
            text = host.scrape()
            break
        except OSError:
            host.pause()
    else:
        return status
    found = re.search(
        r'^node_uname_info\{[^}\n]*\bnodename="([^"]*)"', text, re.MULTILINE
    )
    status["nodename"] = found and found.group(1)
    pattern = r'^node_scrape_collector_success\{collector="([a-z_]+)"\} 1$'
    status["collectors"] = sorted(re.findall(pattern, text, re.MULTILINE))
    status["transient_nics"] = bool(
        re.search(r'^node_network_\w+\{[^}\n]*device="lo"', text, re.MULTILINE)
    )
    status["identity_ok"] = bool(status["nodename"]) and same_host(
        status["nodename"], expected
    )
    return status


def verify_running(host, expected):
    deadline = 15
    while systemctl(host, "is-active") != "active" and deadline:
        deadline -= 1
        host.pause()
    pid = systemctl(host, "show", "--property=MainPID", "--value")
    if not pid.isdigit() or host.pid_uid(int(pid)) != host.uid("prometheus"):
        raise Refused(f"{UNIT} is not running as the packaged prometheus user")
    status = exporter_status(host, expected)
    if not status["loopback_only"] or not status.get("identity_ok"):
        raise Refused(
            f"exporter is not loopback-only or reports another identity: {status}"
        )
    if status["collectors"] != sorted(COLLECTORS) or status["transient_nics"]:
        raise Refused(f"unexpected collectors or interfaces: {status}")
    return status


def original_ok(data):
    lines = [
        x.strip()
        for x in data.decode().splitlines()
        if x.strip() and not x.lstrip().startswith("#")
    ]
    return lines in ([], ["ARGS=''"], ['ARGS=""'], ["ARGS="])


def configure(host, state, instance):
    """Write the loopback-only settings; return True when the file changed."""
    want, current = desired(instance), read(host, DEFAULTS)
    backup = PRIVATE + "/defaults.orig"
    if digest(current) == digest(want):
        state["desired"] = digest(want)
        return False
    if state["phase"] == "installed":
        if "original" not in state:
            if current is None or not original_ok(current):
                raise Refused(
                    f"{DEFAULTS} has unexpected settings; refusing to replace them"
                )
            write(host, backup, current, 0o600)
            mode = host.path(DEFAULTS).stat().st_mode & 0o7777
            state["original"] = {"sha256": digest(current), "mode": mode}
            save_state(host, state)
        if digest(current) != state["original"]["sha256"]:
            raise Refused(f"{DEFAULTS} changed during setup; review it by hand")
    elif digest(current) != state.get("desired"):
        raise Refused(
            f"{DEFAULTS} was edited outside the helper; restore it or remove by hand"
        )
    write(host, DEFAULTS, want, 0o644)
    state["desired"] = digest(want)
    return True


def install(host, state, instance):
    found = package(host)
    if state is None:
        if found:
            raise Refused(
                f"{found[1]} is already installed and not owned; use mode existing"
            )
        if read(host, DEFAULTS) is not None:
            raise Refused(
                f"{DEFAULTS} exists without the package; refusing an unowned file"
            )
        state = {"instance": instance, "phase": "installing"}
    if state["phase"] == "installing":
        if not found:
            store, _ = preview(host, "install", PACKAGE)
            if store is None:
                raise RuntimeError("DNF found nothing to install from fedora/updates")
            save_state(host, state)
            replay(host, store)
            found = package(host)
        if not found:
            raise RuntimeError("the exporter package is still not installed")
        if systemctl(host, "is-active") == "active":
            raise Refused(
                f"{UNIT} started before loopback configuration; stop it and review"
            )
        state.update(phase="installed", package=found[0], nevra=found[1])
        state["was"] = {"enabled": systemctl(host, "is-enabled"), "active": "inactive"}
        save_state(host, state)
    return state


def apply(host, expected, instance, state):
    if state and state["phase"] == "updating":
        raise Refused("an exporter update was interrupted; rerun update-exporter")
    state = install(host, state, instance)
    found = package(host)
    if not found or found[0] != state["package"]:
        raise Refused("the owned exporter package is not installed; review by hand")
    state["nevra"] = found[1]
    verify_package(host, state["package"])
    changed = configure(host, state, instance)
    if state["phase"] == "installed":
        state["phase"] = "configured"
        save_state(host, state)
    if state["phase"] == "configured":
        call(host, "/usr/bin/systemctl", "enable", "--now", UNIT)
        state["phase"] = "active"
    elif (systemctl(host, "is-enabled"), systemctl(host, "is-active")) != (
        "enabled",
        "active",
    ):
        raise Refused(f"{UNIT} was stopped or disabled outside the helper; review it")
    elif changed:
        call(host, "/usr/bin/systemctl", "restart", UNIT)
    state["last"] = "apply"
    state.pop("update", None)
    save_state(host, state)
    return {
        "changed": changed,
        "nevra": state["nevra"],
        **verify_running(host, expected),
    }


def remove(host, expected, instance, state):
    """Restore only what the helper changed; leave the package installed."""
    if state is None:
        return {"changed": False, "residue": []}
    private = host.path(PRIVATE)
    extra = sorted(set(os.listdir(private)) - set(KNOWN_PRIVATE))
    if extra:
        raise Refused(f"unexpected files in {PRIVATE}: {extra}; review them by hand")
    current = read(host, DEFAULTS)
    backup = read(host, PRIVATE + "/defaults.orig")
    allowed = (state.get("desired"), digest(desired(instance)))
    if "original" in state and digest(current) not in (
        *allowed,
        state["original"]["sha256"],
    ):
        raise Refused(f"{DEFAULTS} was edited outside the helper; restore it by hand")
    if "original" in state and digest(backup) != state["original"]["sha256"]:
        raise Refused("private backup is missing or changed; restore by hand")
    if state["phase"] in ("active", "updating", "configured"):
        if state["was"]["active"] != "active":
            call(host, "/usr/bin/systemctl", "stop", UNIT)
        if state["was"]["enabled"] != "enabled":
            call(host, "/usr/bin/systemctl", "disable", UNIT)
    if "original" in state and digest(current) != state["original"]["sha256"]:
        write(host, DEFAULTS, backup, state["original"]["mode"])
    host.path(STATE_DIR + "/state.json").unlink()
    for name in KNOWN_PRIVATE[:2]:
        (private / name).unlink(missing_ok=True)
    if (private / "transaction").exists():
        shutil.rmtree(private / "transaction")
    private.rmdir()
    return {"changed": True, "residue": [state.get("nevra", "package not recorded")]}


def update(host, expected, instance, state, request=None):
    """Exporter-only upgrade of an installation this helper owns."""
    if state is None or state["phase"] not in ("active", "updating"):
        raise Refused(
            "update-exporter needs a complete installation owned by this instance"
        )
    verify_package(host, state["package"])
    if digest(read(host, DEFAULTS)) != state.get("desired"):
        raise Refused(f"{DEFAULTS} was edited outside the helper; review it")
    receipt = state.get("update")
    if (
        request is not None
        and isinstance(receipt, dict)
        and receipt.get("request") == request
    ):
        # A lost reply does not authorize a second transaction for this request.
        if (
            state["phase"] != "active"
            or state.get("last") != "update-exporter"
            or type(receipt.get("changed")) is not bool
            or receipt.get("nevra") != state["nevra"]
            or package(host) != (state["package"], state["nevra"])
        ):
            raise Refused(
                "completed update no longer matches the installation; review by hand"
            )
        return {
            "changed": receipt["changed"],
            "nevra": receipt["nevra"],
            **verify_running(host, expected),
        }
    store, changes = preview(host, "upgrade", state["package"])
    if store is not None:
        state["phase"] = "updating"
        save_state(host, state)
        replay(host, store)
        verify_package(host, state["package"])
    if store is not None or state["phase"] == "updating":
        call(host, "/usr/bin/systemctl", "restart", UNIT)
    found = package(host)
    if not found or found[0] != state["package"]:
        raise RuntimeError("the owned exporter package is no longer installed")
    # A retry after replay may have an empty preview but still finish the upgrade.
    changed = state["phase"] == "updating" and found[1] != state["nevra"]
    if changes and not changed:
        raise RuntimeError("exporter upgrade did not change the installed version")
    running = verify_running(host, expected)
    state.update(phase="active", last="update-exporter", nevra=found[1])
    state.pop("update", None)
    if request is not None:
        state["update"] = {"request": request, "nevra": found[1], "changed": changed}
    save_state(host, state)
    return {"changed": changed, "nevra": state["nevra"], **running}


def check(host, expected, instance):
    """Read-only report used to verify identity and completion."""
    state = load_state(host)
    found = package(host)
    report = {"owner": state and state["instance"], "phase": state and state["phase"]}
    report |= {"last": state and state.get("last"), "nevra": found and found[1]}
    report["update"] = state and state.get("update")
    report["config_ok"] = bool(state) and digest(read(host, DEFAULTS)) == digest(
        desired(instance)
    )
    report["active"] = systemctl(host, "is-active") == "active"
    report["enabled"] = systemctl(host, "is-enabled") == "enabled"
    report["owned_rpm"] = bool(state and found and found[0] == state.get("package"))
    report |= exporter_status(host, expected)
    report["complete"] = bool(
        report["owner"] == instance
        and report["phase"] == "active"
        and report["config_ok"]
        and report["active"]
        and report["enabled"]
        and report["owned_rpm"]
        and report.get("identity_ok")
        and report.get("collectors") == sorted(COLLECTORS)
        and not report.get("transient_nics")
    )
    return report


def trusted_script(host):
    """Refuse to run as root from a file another user could change."""
    if host.euid() != 0 or sys.argv[0] in ("-", ""):
        return
    for path in (Path(sys.argv[0]).resolve(), Path(sys.argv[0]).resolve().parent):
        info = path.stat()
        if info.st_uid != 0 or info.st_mode & 0o022:
            raise Refused(f"{path} must be owned by root and not writable by others")


def run(host, action, expected, instance, request=None):
    identify(host, expected)
    if action == "check":
        return check(host, expected, instance)
    if host.euid() != host.owner_uid:
        raise Refused(f"{action} must run as root (for example with sudo -A)")
    trusted_script(host)
    private_dirs(host)
    with host.path(STATE_DIR + "/lock").open("a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as error:
            raise Refused("another helper run holds the lock") from error
        state = load_state(host)
        if state and state["instance"] != instance:
            raise Refused(f"owned by instance {state['instance']}, not {instance}")
        if action == "preview":
            if state is not None and state["phase"] != "installing":
                _, changes = preview(host, "upgrade", state["package"])
            else:
                _, changes = preview(host, "install", PACKAGE)
            if host.path(PRIVATE + "/transaction").exists():
                shutil.rmtree(host.path(PRIVATE + "/transaction"))
            return {"changed": False, "transaction": changes}
        if action == "update-exporter":
            return update(host, expected, instance, state, request)
        step = {"apply": apply, "remove": remove}[action]
        return step(host, expected, instance, state)


def main(argv=None, host=None):
    argv = sys.argv[1:] if argv is None else argv
    if (
        len(argv) not in (3, 4)
        or argv[0] not in ACTIONS
        or not all(map(NAME.fullmatch, argv[1:3]))
        or len(argv) == 4
        and (argv[0] != "update-exporter" or not UPDATE_REQUEST.fullmatch(argv[3]))
    ):
        print(__doc__, file=sys.stderr)
        return 2
    os.umask(0o077)
    try:
        result, code = {"ok": True, **run(host or Host(), *argv)}, 0
    except Refused as error:
        result, code = {"ok": False, "refused": True, "message": str(error)}, 3
    except (OSError, RuntimeError, ValueError, KeyError, TypeError) as error:
        result, code = {"ok": False, "refused": False, "message": str(error)}, 1
    if not result["ok"]:
        print(f"{argv[0]}: {result['message']}", file=sys.stderr)
    print("HMOS-RESULT " + json.dumps({"action": argv[0], **result}, sort_keys=True))
    return code


if __name__ == "__main__":
    sys.exit(main())
