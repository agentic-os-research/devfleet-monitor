# SPDX-License-Identifier: GPL-3.0-only
"""Devfleet Monitor acceptance lab: exactly two transient Fedora 44 guests on qemu:///system.

`lab up`, `lab verify` and `lab down`; see docs/lab.md. Every live effect needs
--approve-lab; downloads also need --allow-download. Privileged steps are
fixed argument vectors through `sudo -A`; this process never runs as root.
"""

import argparse
import contextlib
import fcntl
import ipaddress
import json
import os
import shlex
import shutil
import signal
import socket
import stat
import subprocess
import sys
import time
import tomllib
import uuid
from pathlib import Path

from . import lab_artifacts as artifacts
from . import lab_render as render
from . import subjects

SUDO, VIRSH, FIREWALL = "/usr/bin/sudo", "/usr/bin/virsh", "/usr/bin/firewall-cmd"
SSH, SSH_KEYGEN, IP = "/usr/bin/ssh", "/usr/bin/ssh-keygen", "/usr/bin/ip"
CLOUD_LOCALDS = "/usr/bin/cloud-localds"
INSTALL, MKDIR, RM, RMDIR = (
    "/usr/bin/install",
    "/usr/bin/mkdir",
    "/usr/bin/rm",
    "/usr/bin/rmdir",
)
URI = "qemu:///system"
PRIVILEGED = {VIRSH, FIREWALL, INSTALL, MKDIR, RM, RMDIR, artifacts.QEMU_IMG}
TOOLS = [
    VIRSH, FIREWALL, SSH, SSH_KEYGEN, IP, CLOUD_LOCALDS, SUDO, artifacts.GPG,
    artifacts.GPGV, artifacts.QEMU_IMG, artifacts.RPM, artifacts.RPMKEYS,
    artifacts.CREATEREPO, artifacts.GENISOIMAGE, "/usr/bin/python3",
]  # fmt: skip
MONITOR = Path(__file__).resolve().parents[1] / "monitor"
WAIT = {"guest": 900, "poll": 5}
BLOCKED = (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)


class Refused(RuntimeError):
    """A safety check failed before the change it guards."""


class System:
    """Runs fixed argument vectors; privileged ones only through `sudo -A`."""

    def __init__(self, home):
        self.env = {"PATH": "/usr/bin:/bin", "LC_ALL": "C.UTF-8", "HOME": str(home)}
        if os.environ.get("SUDO_ASKPASS"):
            self.env["SUDO_ASKPASS"] = os.environ["SUDO_ASKPASS"]

    def run(self, argv, *, timeout=120, input=None, check=True):
        proc = subprocess.run(
            argv, input=input, capture_output=True, text=True, env=self.env,
            timeout=timeout, check=False,
        )  # fmt: skip
        if check and proc.returncode:
            detail = (proc.stderr or proc.stdout).strip()[-600:]
            raise RuntimeError(f"{shlex.join(argv)}: exit {proc.returncode}: {detail}")
        return proc

    def sudo(self, argv, **options):
        if argv[0] not in PRIVILEGED:
            raise ValueError(f"{argv[0]}: not an allowed privileged command")
        return self.run([SUDO, "-A", "--", *argv], **options)

    def virsh(self, *args, **options):
        return self.sudo([VIRSH, "--connect", URI, "--quiet", *args], **options)

    def firewall(self, *args, **options):
        return self.sudo([FIREWALL, *args], **options)


@contextlib.contextmanager
def critical():
    """Create a resource and record it without a signal in between."""
    old = signal.pthread_sigmask(signal.SIG_BLOCK, BLOCKED)
    try:
        yield
    finally:
        signal.pthread_sigmask(signal.SIG_SETMASK, old)


def interrupt(signum, frame):
    raise KeyboardInterrupt(f"signal {signum}")


@contextlib.contextmanager
def locked(base):
    """One lab change at a time for this account."""
    base.mkdir(mode=0o700, parents=True, exist_ok=True)
    artifacts.private_dir(base)
    fd = os.open(base / ".lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError as error:
        os.close(fd)
        raise Refused("another lab command is running") from error
    try:
        yield
    finally:
        os.close(fd)


def write(path, text, mode=0o600):
    """Create a new private file; never follow or replace an existing one."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode)
    with os.fdopen(fd, "w", encoding="ascii") as stream:
        stream.write(text)


def save(root, state):
    tmp = root / "state.json.tmp"
    tmp.unlink(missing_ok=True)
    write(tmp, json.dumps(state, indent=2, sort_keys=True) + "\n")
    os.replace(tmp, root / "state.json")


def free_port(port):
    for host in ("127.0.0.1", "0.0.0.0"):
        with socket.socket() as probe:
            try:
                probe.bind((host, port))
            except OSError:
                return False
    return True


def used_networks(system):
    """IPv4 networks of local addresses and routes (excluding default routes)."""
    used = []
    for entry in json.loads(system.run([IP, "-j", "-4", "addr", "show"]).stdout):
        for info in entry.get("addr_info", []):
            used.append(
                ipaddress.IPv4Network(
                    f"{info['local']}/{info['prefixlen']}", strict=False
                )
            )
    routes = json.loads(
        system.run([IP, "-j", "-4", "route", "show", "table", "all"]).stdout
    )
    for route in routes:
        if route.get("dst", "default") != "default":
            used.append(ipaddress.IPv4Network(route["dst"], strict=False))
    return used


def controller_paths(slug, home):
    """Where a controller instance with this slug would keep files."""
    return [
        home / ".local/state/host-metrics-over-ssh" / slug,
        *sorted((home / ".config/systemd/user").glob(f"hmos-{slug}-*")),
        *sorted((home / ".config/containers/systemd").glob(f"hmos-{slug}*")),
    ]


def platform():
    info = dict(
        line.split("=", 1)
        for line in Path("/etc/os-release").read_text().splitlines()
        if "=" in line
    )
    found = (
        info.get("ID", "").strip('"'),
        info.get("VERSION_ID", "").strip('"'),
        os.uname().machine,
    )
    if found != ("fedora", "44", "x86_64"):
        raise Refused(f"lab host must be Fedora 44 x86_64, found {' '.join(found)}")


def preflight(system, slug, home, download):
    """Read-only checks; refuse before any change."""
    if os.geteuid() == 0:
        raise Refused(
            "run the lab as your unprivileged account; it uses sudo -A itself"
        )
    platform()
    missing = [
        t for t in TOOLS + [artifacts.CURL] * download if not os.access(t, os.X_OK)
    ]
    if missing or not artifacts.KEY.is_file():
        raise Refused(
            f"missing tools or Fedora key: {' '.join(missing) or artifacts.KEY}"
        )
    if not stat.S_ISCHR(os.stat("/dev/kvm").st_mode):
        raise Refused("/dev/kvm is not available")
    if Path("/sys/fs/selinux/enforce").read_text().strip() != "1":
        raise Refused("SELinux must be enforcing")
    if not MONITOR.is_file():
        raise Refused(f"{MONITOR}: monitor entry point missing")
    names = render.Names(slug)
    if system.virsh("uri").stdout.strip() != URI:
        raise Refused(f"virsh does not connect to {URI}")
    domains = system.virsh("list", "--all", "--name").stdout.split()
    networks = system.virsh("net-list", "--all", "--name").stdout.split()
    taken = [n for n in names.domains.values() if n in domains]
    taken += [names.network] * (names.network in networks)
    taken += [
        str(p)
        for p in (names.images, Path("/sys/class/net") / names.bridge)
        if os.path.lexists(p)
    ]
    taken += [str(p) for p in controller_paths(slug, home) if os.path.lexists(p)]
    if taken:
        raise Refused(f"name collision, not touched: {', '.join(taken)}")
    if system.firewall("--state", check=False).stdout.strip() != "running":
        raise Refused("firewalld is not running")
    if system.firewall("--get-default-zone").stdout.strip() == render.ZONE:
        raise Refused(f"zone {render.ZONE} is the default zone; it must be unused")
    for scope in ([], ["--permanent"]):
        for what in ("--list-interfaces", "--list-sources"):
            bound = system.firewall(
                *scope, f"--zone={render.ZONE}", what
            ).stdout.split()
            if bound:
                raise Refused(
                    f"zone {render.ZONE} is in use ({' '.join(scope + [what])}: {' '.join(bound)})"
                )


def read_owned(path):
    """Text of a regular file you own, without following a link."""
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    with os.fdopen(fd, encoding="ascii") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid():
            raise Refused(f"{path}: expected a regular file owned by you")
        return stream.read(1 << 20)


def check_state(state, slug):
    """Everything teardown relies on, checked before any command runs."""
    try:
        run, created = state["run"], state.get("created", {})
        if state["version"] != 1 or run["instance"] != render.check_slug(slug):
            raise ValueError("version or instance")
        net = ipaddress.IPv4Network(run["subnet"])
        if net.prefixlen != 28 or not net.subnet_of(render.POOL):
            raise ValueError(f"subnet {net} outside the lab /28 pool {render.POOL}")
        if set(run["local_ports"]) != set(render.GUESTS):
            raise ValueError("local_ports")
        ports = [run["port"], *run["local_ports"].values()]
        if len(set(ports)) != 3 or any(
            type(p) is not int or p not in render.PORTS for p in ports
        ):
            raise ValueError("ports")
        keys = (*render.GUESTS, "network")
        ids = [run["uuids"][k] for k in keys]
        if set(run["uuids"]) != set(keys) or len(set(ids)) != 3:
            raise ValueError("uuids")
        if any(not isinstance(i, str) or str(uuid.UUID(i)) != i for i in ids):
            raise ValueError("uuids")
        flags = [state.get("images_created", False), *created.values()]
        if not set(created) <= set(keys) or any(type(f) is not bool for f in flags):
            raise ValueError("ownership flags")
    except (KeyError, TypeError, ValueError, AttributeError) as error:
        raise Refused(
            f"state.json for {slug} is not a valid lab record: {error}"
        ) from error


def check_root(base, root):
    """The run directory must be a valid lab record directly under the state base."""
    root = render.check_path(Path(root))
    if root.parent != base or not render.SLUG.fullmatch(root.name):
        raise Refused(f"{root}: expected {base}/labXXXXXX created by lab up")
    artifacts.private_dir(root)
    if read_owned(root / "instance") != root.name + "\n":
        raise Refused(f"{root}: instance file does not name this directory")
    try:
        state = json.loads(read_owned(root / "state.json"))
    except ValueError as error:
        raise Refused(f"{root}/state.json: {error}") from error
    if not isinstance(state, dict):
        raise Refused(f"{root}/state.json: expected an object")
    check_state(state, root.name)
    return root, state


def keypair(system, path, comment):
    system.run(
        [SSH_KEYGEN, "-q", "-t", "ed25519", "-N", "", "-C", comment, "-f", str(path)]
    )
    return path.read_text(encoding="ascii"), Path(f"{path}.pub").read_text(
        encoding="ascii"
    ).strip()


def credentials(system, root, run):
    """Throwaway login key, seeded host keys and the files the controller reads."""
    keys = root / "ssh"
    keys.mkdir(mode=0o700)
    _, login = keypair(system, keys / "id_ed25519", "hmos-lab")
    hosts, known = {}, []
    for guest in render.GUESTS:
        hosts[guest] = keypair(system, root / "work" / f"host-{guest}", guest)
        kind, key = hosts[guest][1].split()[:2]
        known.append(f"{guest} {kind} {key}\n")
    write(keys / "known_hosts", "".join(known))
    write(root / "site.toml", render.site_toml(run))
    write(root / "aliases", render.aliases(run, root))
    with open(root / "site.toml", "rb") as stream:
        site = tomllib.load(stream)
    write(root / "ssh.conf", subjects.ssh_config(site, root / "aliases"))
    system.run(
        [
            "/usr/bin/python3",
            "-I",
            str(MONITOR),
            "check",
            "--inventory",
            str(root / "site.toml"),
        ]
    )
    return login, hosts


def seed(system, root, run, guest, login, host):
    work = root / "work" / f"seed-{guest}"
    work.mkdir(mode=0o700)
    write(work / "user-data", render.user_data(guest, login, host[0], host[1]))
    write(work / "meta-data", render.meta_data(run, guest))
    write(work / "network-config", render.network_config(run, guest))
    out = root / "work" / f"seed-{guest}.iso"
    system.run([CLOUD_LOCALDS, "-N", str(work / "network-config"), str(out),
                str(work / "user-data"), str(work / "meta-data")])  # fmt: skip
    return out


def ssh(system, root, guest, *argv, timeout=60, check=True):
    command = [SSH, "-F", str(root / "ssh.conf"), "-T", "--", guest, shlex.join(argv)]
    return system.run(command, timeout=timeout, check=check)


def wait_guest(system, root, run, guest, clock=time.monotonic, sleep=time.sleep):
    """Bounded wait for SSH with the pinned host key and finished cloud-init."""
    deadline = clock() + WAIT["guest"]
    while True:
        try:
            proc = ssh(
                system,
                root,
                guest,
                "cloud-init",
                "status",
                "--format=json",
                check=False,
            )
        except subprocess.TimeoutExpired:
            proc = subprocess.CompletedProcess([], 255, "", "timed out")
        if (
            "Host key verification failed" in proc.stderr
            or "IDENTIFICATION HAS CHANGED" in proc.stderr
        ):
            raise Refused(f"{guest}: host key differs from the seeded key")
        if proc.returncode != 255:
            try:
                status = json.loads(proc.stdout)
            except ValueError:
                status = {}
            if status.get("status") == "error" or status.get("errors"):
                raise RuntimeError(
                    f"{guest}: cloud-init failed: {status.get('errors')}"
                )
            if status.get("status") == "done":
                break
        if clock() > deadline:
            raise RuntimeError(f"{guest}: not ready within {WAIT['guest']} s")
        sleep(WAIT["poll"])
    keys = ssh(system, root, guest, "/usr/bin/rpmkeys", "--list").stdout
    if artifacts.FINGERPRINT not in keys.upper().split():
        raise Refused(f"{guest}: expected Fedora 44 signing key is not trusted")
    checks = {
        "uname -n": (["uname", "-n"], guest),
        "instance-id": (
            ["cat", "/var/lib/cloud/data/instance-id"],
            run["instance_ids"][guest],
        ),
        "getenforce": (["getenforce"], "Enforcing"),
        "hmos.repo": (
            ["cat", "/etc/yum.repos.d/hmos.repo"],
            render.repo_file().strip(),
        ),
        "/mnt/hmos": (["findmnt", "-n", "-o", "FSTYPE,OPTIONS", "/mnt/hmos"], None),
        "repos": (["ls", "-1", "/etc/yum.repos.d"], None),
    }
    for label, (argv, expected) in checks.items():
        found = ssh(system, root, guest, *argv).stdout.strip()
        if expected is not None and found != expected:
            raise Refused(f"{guest}: {label} is {found!r}, expected {expected!r}")
        if label == "/mnt/hmos" and (
            found.split()[:1] != ["iso9660"] or "ro" not in found.split()[-1].split(",")
        ):
            raise Refused(
                f"{guest}: /mnt/hmos is not the read-only lab medium: {found!r}"
            )
        if label == "repos" and any(
            f != "hmos.repo" and f.endswith(".repo") for f in found.split()
        ):
            raise Refused(f"{guest}: other repository files are still enabled: {found}")
    ssh(system, root, guest, "test", "-f", "/mnt/hmos/base/repodata/repomd.xml", "-a",
        "-f", "/mnt/hmos/empty/repodata/repomd.xml", "-a", "-f", "/mnt/hmos/new/repodata/repomd.xml")  # fmt: skip
    print(f"{guest}: identity, SSH, cloud-init, SELinux and lab repositories verified")


def up(system, base, home, opts):
    slug = render.new_slug()
    preflight(system, slug, home, opts.allow_download)
    folder = artifacts.private_dir(render.check_path(opts.artifacts.resolve()))
    ports = render.pick_ports(free_port)
    run = render.plan(slug, render.pick_subnet(used_networks(system)), ports)
    # System libvirt launches QEMU outside this process's CPU affinity.
    run["cpus"] = sorted(os.sched_getaffinity(0))
    root = base / slug
    root.mkdir(mode=0o700)
    write(root / "instance", slug + "\n")
    state = {"version": 1, "phase": "creating", "run": run, "images_created": False}
    state["created"] = {key: False for key in (*render.GUESTS, "network")}
    save(root, state)
    print(f"Lab {slug}: state {root}", flush=True)
    try:
        create(system, root, run, state, folder, opts.allow_download)
    except BaseException as error:
        print(
            f"lab up failed: {error!r}; removing what this run created", file=sys.stderr
        )
        state["phase"] = "failed"
        save(root, state)
        try:
            problems = teardown(system, root, state, home)
        except (
            OSError,
            ValueError,
            RuntimeError,
            subprocess.SubprocessError,
        ) as stopped:
            problems = [f"cleanup stopped: {stopped!r}"]
        finish(root, state, problems, keep=True)
        raise
    state["phase"] = "up"
    save(root, state)
    ip = render.addresses(run["subnet"])
    print(f"Lab {slug} is up: node-a {ip['node-a']}, node-b {ip['node-b']} via node-a.")
    print(f"Next: ./lab verify --approve-lab --root {root}")
    print(f"Then: ./lab down --approve-lab --root {root}")
    return 0


def create(system, root, run, state, folder, download):
    names = render.Names(run["instance"])
    work = root / "work"
    (work / "gnupg").mkdir(mode=0o700, parents=True)
    artifacts.fetch(system.run, folder, download)
    keyring = artifacts.signing_key(system.run, work / "gnupg")
    artifacts.verify_checksum(system.run, folder, work, keyring)
    artifacts.verify_image(system.run, folder / artifacts.IMAGE)
    media = artifacts.build_media(system.run, folder, work)
    login, hosts = credentials(system, root, run)
    seeds = {g: seed(system, root, run, g, login, hosts[g]) for g in render.GUESTS}
    write(work / "network.xml", render.network_xml(run))
    for guest in render.GUESTS:
        write(work / f"{guest}.xml", render.domain_xml(run, guest))
    with critical():
        system.sudo([MKDIR, "-m", "0755", "--", str(names.images)])
        state["images_created"] = True
        save(root, state)
    copies = [
        (folder / artifacts.IMAGE, names.base, "0444"),
        (media, names.media, "0644"),
    ]
    copies += [(seeds[g], names.seeds[g], "0600") for g in render.GUESTS]
    for source, target, mode in copies:
        system.sudo(
            [
                INSTALL,
                "-o",
                "root",
                "-g",
                "root",
                "-m",
                mode,
                "-T",
                "--",
                str(source),
                str(target),
            ],
            timeout=600,
        )
    artifacts.verify_image(system.run, names.base)
    for guest in render.GUESTS:
        system.sudo([artifacts.QEMU_IMG, "create", "-q", "-f", "qcow2", "-F", "qcow2",
                     "-b", str(names.base), str(names.overlays[guest])])  # fmt: skip
    with critical():
        system.virsh("net-create", str(work / "network.xml"))
        state["created"]["network"] = True
        save(root, state)
    xml = system.virsh("net-dumpxml", run["uuids"]["network"]).stdout
    zone = system.firewall(
        f"--get-zone-of-interface={names.bridge}", check=False
    ).stdout.strip()
    if "<forward" in xml or "<dhcp" in xml or zone != render.ZONE:
        raise Refused(
            f"{names.network}: expected an isolated network in zone {render.ZONE}, got {zone!r}"
        )
    for guest in render.GUESTS:
        with critical():
            system.virsh("create", str(work / f"{guest}.xml"))
            state["created"][guest] = True
            save(root, state)
    for guest in render.GUESTS:
        wait_guest(system, root, run, guest)


def lookup(system, verb, key):
    """Require a successful full inventory before declaring a failed lookup absent."""
    proc = system.virsh(verb, key, check=False)
    if proc.returncode == 0 and proc.stdout.strip():
        return proc.stdout.strip()
    if proc.returncode:
        listing = "net-list" if verb.startswith("net-") else "list"
        column = "--uuid" if verb.endswith("name") else "--name"
        known = system.virsh(listing, "--all", column, check=False)
        if not known.returncode and key not in known.stdout.splitlines():
            return None
    detail = (proc.stderr or proc.stdout).strip()[-300:]
    raise Refused(f"virsh {verb} {key} failed; nothing destroyed: {detail}")


def inspect(system, state):
    """Owned objects still present; refuse on anything foreign, unrecorded or unknown."""
    run, names = state["run"], render.Names(state["run"]["instance"])
    expected = [("dom", g, names.domains[g]) for g in render.GUESTS]
    expected.append(("net-", "network", names.network))
    present, problems = [], []
    for prefix, key, name in expected:
        recorded = run["uuids"][key]
        by_uuid = lookup(system, f"{prefix}name", recorded)
        by_name = lookup(system, f"{prefix}uuid", name)
        if by_uuid is None and by_name is None:
            continue
        if by_uuid == name and by_name == recorded and state["created"].get(key):
            present.append(key)
        elif by_uuid == name and by_name == recorded:
            problems.append(
                f"{name} ({recorded}) exists but was never recorded as created"
            )
        else:
            problems.append(
                f"{name}: name maps to {by_name}, recorded UUID {recorded} maps to {by_uuid}"
            )
    if problems:
        raise Refused(
            "refusing before destroying anything:\n  " + "\n  ".join(problems)
        )
    return present


def teardown(system, root, state, home):
    """Destroy only recorded, exactly matching objects; return the problems left over."""
    run, problems = state["run"], []
    names = render.Names(run["instance"])
    state.setdefault("created", {})
    present = inspect(system, state)
    for guest in reversed(render.GUESTS):
        if guest in present:
            system.virsh("destroy", run["uuids"][guest], timeout=180)
    if "network" in present:
        system.virsh("net-destroy", run["uuids"]["network"])
    remaining = inspect(system, state)
    for key in present:
        if key not in remaining:
            state["created"][key] = False
    save(root, state)
    problems += [f"{key} still exists after destroy" for key in remaining]
    zone = system.firewall(
        f"--get-zone-of-interface={names.bridge}", check=False
    ).stdout.strip()
    gone = not os.path.lexists(Path("/sys/class/net") / names.bridge)
    destroyed = "network" in present and "network" not in remaining
    if destroyed and zone == render.ZONE and gone:
        system.firewall(f"--zone={render.ZONE}", f"--remove-interface={names.bridge}")
    if state.get("images_created"):
        if any(guest in remaining for guest in render.GUESTS):
            problems.append(f"{names.images}: disks kept while a guest may be active")
        else:
            system.sudo([RM, "-f", "--", *map(str, names.files())])
            if os.path.lexists(names.images):
                system.sudo([RMDIR, "--", str(names.images)])
            state["images_created"] = False
            save(root, state)
    leftover = [
        names.images,
        Path("/sys/class/net") / names.bridge,
        *controller_paths(run["instance"], home),
    ]
    problems += [f"{p} remains" for p in leftover if os.path.lexists(p)]
    return problems


def remove_root(root):
    """Delete a run directory only when it is a valid record and wholly yours."""
    check_root(root.parent, root)
    for folder, dirs, files in os.walk(root):
        for name in dirs + files:
            if os.lstat(os.path.join(folder, name)).st_uid != os.getuid():
                raise Refused(f"{root}: contains {name} not owned by you; not removed")
    shutil.rmtree(root)


def finish(root, state, problems, keep):
    if problems:
        state["phase"] = "cleanup-incomplete"
        save(root, state)
        print("Cleanup incomplete:", *problems, sep="\n  ", file=sys.stderr)
        print(
            f"Resolve these, then rerun: ./lab down --approve-lab --root {root}",
            file=sys.stderr,
        )
        return 1
    state["phase"] = "down"
    save(root, state)
    if keep:
        print(f"All lab resources removed; private state kept in {root}")
    else:
        remove_root(root)
        print(f"All lab resources and {root} removed")
    return 0


def verify(system, root, state):
    if state["phase"] not in ("up", "verified", "verify-failed"):
        raise Refused(f"{root}: lab is {state['phase']}, not up")
    from . import lab_verify

    state["verify_started"] = True
    save(root, state)
    try:
        lab_verify.verify(root)
    except BaseException:
        state["phase"] = "verify-failed"
        save(root, state)
        raise
    state["phase"] = "verified"
    save(root, state)
    print(f"Lab {root.name}: verification passed")
    return 0


def down(system, root, state, home, opts):
    if state.get("verify_started") and not state.get("controller_removed"):
        if not opts.controller_removed:
            from . import lab_verify

            try:
                lab_verify.remove(root)
            except RuntimeError as error:
                raise Refused(
                    f"monitoring instance not removed, guests kept: {error}. Remove it "
                    "by hand (docs/lab.md), then rerun down with --controller-removed"
                ) from error
        state["controller_removed"] = True
        save(root, state)
    return finish(root, state, teardown(system, root, state, home), opts.keep_root)


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="lab", description=__doc__, allow_abbrev=False
    )
    parser.add_argument("action", choices=["up", "verify", "down"])
    parser.add_argument("--approve-lab", action="store_true",
                        help="required: permits sudo -A, libvirt and firewalld changes for the lab")  # fmt: skip
    parser.add_argument("--state-dir", type=Path, metavar="DIR",
                        help="private base directory (default ~/.local/state/hmos-lab)")  # fmt: skip
    parser.add_argument(
        "--artifacts",
        type=Path,
        metavar="DIR",
        help="up: private folder of pinned inputs",
    )
    parser.add_argument(
        "--allow-download",
        action="store_true",
        help="up: fetch missing pinned inputs over HTTPS",
    )
    parser.add_argument(
        "--root",
        type=Path,
        metavar="DIR",
        help="verify, down: run directory printed by up",
    )
    parser.add_argument("--controller-removed", action="store_true",
                        help="down: you already removed the lab's monitoring instance by hand")  # fmt: skip
    parser.add_argument(
        "--keep-root", action="store_true", help="down: keep the private run directory"
    )
    opts = parser.parse_args(argv)
    if not opts.approve_lab:
        parser.error(f"{opts.action} changes this machine; add --approve-lab")
    is_up = opts.action == "up"
    if (
        is_up != bool(opts.artifacts)
        or (opts.allow_download and not is_up)
        or is_up == bool(opts.root)
    ):
        parser.error(
            "up takes --artifacts [--allow-download]; verify and down take --root"
        )
    if (opts.controller_removed or opts.keep_root) and opts.action != "down":
        parser.error("--controller-removed and --keep-root apply to down only")
    home = Path.home()
    try:
        base = render.check_path(
            (opts.state_dir or home / ".local/state/hmos-lab").absolute()
        )
    except ValueError as error:
        parser.error(str(error))
    previous = {s: signal.signal(s, interrupt) for s in BLOCKED[1:]}
    try:
        with locked(base):
            if is_up:
                return up(System(base), base, home, opts)
            root, state = check_root(base, opts.root.absolute())
            if opts.action == "verify":
                return verify(System(root), root, state)
            return down(System(root), root, state, home, opts)
    except (
        ImportError,
        OSError,
        ValueError,
        RuntimeError,
        subprocess.SubprocessError,
    ) as error:
        print(f"lab {opts.action}: {error}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print(f"lab {opts.action}: interrupted; rerun lab down --root", file=sys.stderr)
        return 130
    finally:
        for number, handler in previous.items():
            signal.signal(number, handler)
