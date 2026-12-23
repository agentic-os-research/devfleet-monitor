# SPDX-License-Identifier: GPL-3.0-only
"""Acceptance check of one instance in the isolated two-guest Fedora 44 lab.

`lab verify --approve-lab` calls verify(root); `lab down` calls remove(root)
before it destroys the guests. Both return None or raise RuntimeError. ROOT is
the lab's private run directory. docs/lab-verification.md lists its files,
the accepted steps and their markers. Only an instance that verify() claimed
in ROOT/verify.json, before creating anything, is ever changed or removed.
"""

import contextlib
import hashlib
import ipaddress
import json
import os
import re
import shutil
import ssl
import stat
import subprocess
import sys
import time
import tomllib
import urllib.parse
from pathlib import Path

from hmos import controller, dashboard, subjects, units
from hmos.exporter import UPDATE_REQUEST, same_host

MONITOR = Path(__file__).resolve().parents[1] / "monitor"
SLUG = re.compile(r"lab[a-z0-9]{0,9}")
MARK = "HMOS-LAB"
LABELS = ("node-a", "node-b")
SHAPE = [
    ("node-a", "node-a", "node-a", "manual", None),
    ("node-b", "node-b", "node-b", "assisted", "node-a"),
]
MEDIA = "file:///mnt/hmos/"
INTERVAL, TIMEOUT, OVERRIDE = 5, 3, 10
LOW_PORT = 10000
EXPORTER, PROMETHEUS = 9100, 19090
CLAIM, BACKUP = "verify.json", "drift-backup"
KEPT = (
    "state.json",
    "secrets/grafana-admin-password",
    "secrets/tls.key",
    "tls/cert.pem",
)
BLANK = ("No data", "No target", "None in range")
ERRORS = (OSError, ValueError, KeyError, TypeError, RuntimeError)
ERRORS += (subprocess.SubprocessError,)
STEPS = (
    "bridge",
    "fresh",
    "offline",
    "guests",
    "wrong_key",
    "handoff_a",
    "install_a",
    "existing",
    "preview_b",
    "apply",
    "health",
    "listeners",
    "endpoint",
    "lan",
    "browser",
    "reapply",
    "outage_b",
    "interval",
    "drift",
    "update_b",
    "remove",
)

# Only unprivileged observations use stdin. The repository switch runs from a checked file.
GUEST = r"""
import configparser, errno, hashlib, http.client, json, os, socket, ssl, subprocess, sys

UNIT = "prometheus-node-exporter.service"
REPO = "/etc/yum.repos.d/hmos.repo"
ENV = {"PATH": "/usr/sbin:/usr/bin", "LC_ALL": "C.UTF-8"}


def facts():
    options = {}
    with open("/proc/self/mountinfo") as stream:
        for line in stream:
            fields = line.split()
            options[fields[4]] = fields[5].split(",")
    parser = configparser.ConfigParser(interpolation=None)
    parser.read(REPO)
    shown = subprocess.run(
        ["/usr/bin/systemctl", "show", "-p", "InvocationID", "--value", UNIT],
        capture_output=True, text=True, env=ENV, timeout=60, check=False,
    )
    return {
        "nodename": os.uname().nodename,
        "media_ro": "ro" in options.get("/mnt/hmos", []),
        "repo_files": sorted(os.listdir("/etc/yum.repos.d")),
        "repos": {name: dict(parser[name]) for name in parser.sections()},
        "exporter": shown.stdout.strip(),
    }


def connect(*targets):
    found = {}
    for target in targets:
        host, port = target.rsplit(":", 1)
        try:
            socket.create_connection((host, int(port)), timeout=3).close()
            found[target] = "open"
        except TimeoutError:
            found[target] = "timeout"
        except OSError as error:
            found[target] = errno.errorcode.get(error.errno, "error")
    return found


def tls(target, certificate):
    host, port = target.rsplit(":", 1)
    context = ssl.create_default_context(cadata=certificate)
    found = {}
    for path in ("/api/health", "/api/user"):
        conn = http.client.HTTPSConnection(host, int(port), context=context, timeout=5)
        try:
            conn.connect()
            found["sha256"] = hashlib.sha256(conn.sock.getpeercert(True)).hexdigest()
            conn.request("GET", path)
            reply = conn.getresponse()
            found[path] = [reply.status, reply.read(65536).decode(errors="replace")]
        finally:
            conn.close()
    return found


def switch(old, new):
    with open(REPO, "r+") as stream:
        lines, section, hits = stream.read().splitlines(True), None, []
        for number, line in enumerate(lines):
            text = line.strip()
            if text.startswith("[") and text.endswith("]"):
                section = text[1:-1].strip()
            elif section == "updates" and text.replace(" ", "") == "baseurl=" + old:
                hits.append(number)
        if len(hits) != 1:
            raise SystemExit("the updates baseurl is not exactly " + old)
        lines[hits[0]] = "baseurl=" + new + "\n"
        stream.seek(0)
        stream.write("".join(lines))
        stream.truncate()
        stream.flush()
        os.fsync(stream.fileno())
    for argv in (["clean", "metadata"], ["-y", "--repo=fedora", "--repo=updates", "makecache"]):
        subprocess.run(
            ["/usr/bin/dnf5", *argv], env=ENV, capture_output=True, timeout=900, check=True
        )
    return facts()


if __name__ == "__main__":
    actions = {"facts": facts, "connect": connect, "tls": tls, "switch": switch}
    result = actions[sys.argv[1]](*sys.argv[2:])
    print("HMOS-LAB-GUEST " + json.dumps(result, sort_keys=True))
"""

# Run with `python3 -E -P -c`; the request, including the password, is on stdin.
BROWSER = r"""
import json, sys, time
from urllib.parse import urlsplit
from playwright.sync_api import sync_playwright

args = json.load(sys.stdin)
origin, blocked, result = args["origin"], set(), {"ok": False}
PREFS = {
    "app.update.enabled": False,
    "browser.safebrowsing.malware.enabled": False,
    "browser.safebrowsing.phishing.enabled": False,
    "datareporting.policy.dataSubmissionEnabled": False,
    "network.captive-portal-service.enabled": False,
    "network.connectivity-service.enabled": False,
    "network.dns.disablePrefetch": True,
    "network.prefetch-next": False,
    "network.proxy.type": 0,
    "toolkit.telemetry.enabled": False,
}


def route(request):
    url = request.request.url
    if url.startswith((origin + "/", "data:", "blob:")):
        return request.continue_()
    blocked.add(urlsplit(url).hostname or "?")
    return request.abort()


with sync_playwright() as playwright:
    context = playwright.firefox.launch_persistent_context(
        args["profile"], headless=True, firefox_user_prefs=PREFS,
        viewport={"width": 1600, "height": args["height"]},
    )
    try:
        context.route("**/*", route)
        page = context.new_page()
        page.goto(origin + "/login", timeout=60000)
        page.fill('input[name="user"]', "admin")
        page.fill('input[name="password"]', args["password"])
        page.press('input[name="password"]', "Enter")
        page.wait_for_url(lambda url: "/login" not in url, timeout=60000)
        page.goto(origin + "/d/host-metrics?orgId=1&from=now-15m&to=now", timeout=60000)
        deadline = time.monotonic() + 120
        while True:
            missing = [t for t in args["titles"] if not page.get_by_text(t, exact=True).count()]
            blank = sum(page.get_by_text(t, exact=True).count() for t in args["blank"])
            errors = page.locator('[data-testid="data-testid Panel status error"]').count()
            charts = page.locator("canvas").count()
            done = not missing and not blank and not errors and charts >= args["charts"]
            if done or time.monotonic() > deadline:
                break
            page.wait_for_timeout(2000)
        page.screenshot(path=args["screenshot"], full_page=True)
        result = {"ok": done, "missing": missing, "blank": blank, "errors": errors}
        result["charts"] = charts
    finally:
        context.close()
result["blocked"] = sorted(blocked)
print("HMOS-LAB-BROWSER " + json.dumps(result, sort_keys=True))
"""


def _private(path, directory=False):
    """A file or directory of yours, not a link; directories closed to others."""
    info = path.lstat()
    kind, forbidden = (stat.S_ISDIR, 0o077) if directory else (stat.S_ISREG, 0o022)
    if not kind(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & forbidden:
        what = "private directory" if directory else "file not writable by others"
        raise RuntimeError(f"{path}: expected a {what}, owned by you, not a link")


def listening(text):
    """(address, port) of TCP listeners in /proc/net/tcp and tcp6 text."""
    found = set()
    for row in text.splitlines():
        fields = row.split()
        if len(fields) < 4 or fields[3] != "0A" or ":" not in fields[1]:
            continue
        address, port = fields[1].split(":")
        raw = bytes.fromhex(address)
        ip = ipaddress.ip_address(
            b"".join(raw[i : i + 4][::-1] for i in range(0, len(raw), 4))
        )
        found.add((str(getattr(ip, "ipv4_mapped", None) or ip), int(port, 16)))
    return found


class Lab:
    """One lab run directory, its instance and the steps that check it."""

    def __init__(self, root):
        if os.geteuid() == 0:
            raise RuntimeError("run as the unprivileged owner of the lab, not root")
        if not root.is_absolute() or not subjects.PATH.fullmatch(str(root)):
            raise RuntimeError(f"{root}: expected an absolute path of safe characters")
        _private(root, directory=True)
        for name in ("site.toml", "aliases", "ssh.conf", "instance"):
            _private(root / name)
        info = MONITOR.lstat()
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_mode & 0o022
            or not (info.st_uid in (0, os.getuid()) and info.st_mode & 0o100)
        ):
            raise RuntimeError(f"{MONITOR}: expected this checkout's executable")
        self.root, self.secrets = root, set()
        self.helper_digest = subjects._helper()[1]
        self.slug = (root / "instance").read_text().removesuffix("\n")
        if not SLUG.fullmatch(self.slug):
            raise RuntimeError(
                "instance: 'lab' plus at most 9 lowercase letters or digits"
            )
        self.layout = units.Layout(self.slug, Path.home())
        self.text = (root / "site.toml").read_text()
        self.site = tomllib.loads(self.text)
        self.server = self.site["controller"]
        self.nodes = {node["label"]: node for node in self.site["subjects"]}
        self.ssh = root / "ssh.conf"
        self.hosts = subjects.aliases(root / "aliases")
        self.check_site()
        if self.ssh.read_text() != subjects.ssh_config(self.site, root / "aliases"):
            raise RuntimeError(
                "ssh.conf: must equal the strict configuration for aliases"
            )
        self.port = self.server["port"]
        self.local = f"https://127.0.0.1:{self.port}/"
        self.lan = f"https://{self.address}:{self.port}/"
        self.live = ["--instance", self.slug, "--ssh-config", str(root / "aliases")]
        self.approve = ["--approve-server", "--approve-host", "node-a"]
        self.approve += ["--approve-host", "node-b"]
        self.change = [*self.live, *self.approve, "--publish"]

    def check_site(self):
        nodes, collection = self.site["subjects"], self.site.get("collection", {})
        keys = ("label", "ssh_alias", "expected_host", "mode", "via")
        shape = [tuple(node.get(key) for key in keys) for node in nodes]
        ports = [self.port_of(self.server), *map(self.port_of, nodes)]
        self.address = ipaddress.IPv4Address(self.server["address"])
        if sorted(self.hosts) != list(LABELS):
            raise RuntimeError("aliases: define exactly node-a and node-b")
        self.guests = {
            label: ipaddress.IPv4Address(self.hosts[label]["HostName"])
            for label in LABELS
        }
        isolated = all(
            self.root in Path(entry[key]).parents
            for entry in self.hosts.values()
            for key in ("IdentityFile", "UserKnownHostsFile")
        )
        problems = [
            (shape != SHAPE, "subjects: node-a manual, node-b assisted via node-a"),
            (
                (self.server.get("startup"), self.server.get("certificate"))
                != ("login", "generate"),
                "controller: startup login and certificate generate",
            ),
            (
                (
                    collection.get("scrape_interval_seconds"),
                    collection.get("scrape_timeout_seconds"),
                )
                != (INTERVAL, TIMEOUT),
                f"collection: {INTERVAL}s interval, {TIMEOUT}s timeout",
            ),
            (
                len(set(ports)) != 3 or min(ports) < LOW_PORT,
                f"ports: three distinct ports from {LOW_PORT}",
            ),
            (
                self.server.get("allow_from") != f"{self.guests['node-a']}/32",
                "controller.allow_from: node-a's address as a /32",
            ),
            (
                not self.address.is_private
                or len({self.address, *self.guests.values()}) != 3,
                "addresses: distinct private controller and guest addresses",
            ),
            (not isolated, "aliases: keys and known hosts must be inside the root"),
        ]
        wrong = [message for failed, message in problems if failed]
        if wrong:
            raise RuntimeError("site.toml or aliases: expected " + "; ".join(wrong))

    @staticmethod
    def port_of(table):
        port = table.get("local_port", table.get("port"))
        if type(port) is not int or not 1024 <= port <= 65535:
            raise RuntimeError("site.toml: ports must be integers from 1024 to 65535")
        return port

    # -- effects (tests replace these) -----------------------------------------
    def run(self, *argv, timeout=120, stdin=None, env=None):
        argv = [str(arg) for arg in argv]
        feed = {"input": stdin} if stdin is not None else {"stdin": subprocess.DEVNULL}
        try:
            return subprocess.run(
                argv,
                capture_output=True,
                text=True,
                timeout=timeout,
                env=env,
                check=False,
                **feed,
            )
        except (OSError, subprocess.TimeoutExpired) as error:
            raise RuntimeError(f"{Path(argv[0]).name}: {error}") from error

    def staged(self, label, name, args, timeout):
        """Exercise the administrator's file handoff only on a disposable guest."""
        digest = {
            "exporter.py": self.helper_digest,
            "lab-guest.py": hashlib.sha256(GUEST.encode()).hexdigest(),
        }[name]
        folder = f"/root/hmos-{self.slug}"
        target = f"{folder}/{name}"

        def admin(tool, *options, timeout=60):
            argv = ["/usr/bin/sudo", "-A", "--", f"/usr/bin/{tool}", *options]
            proc = subjects._ssh(self.nodes[label], self.ssh, argv, b"", timeout)
            if proc.returncode:
                detail = subjects._safe_text(proc.stderr.decode(errors="replace"))
                raise RuntimeError(f"{label}: staged {tool} failed: {detail}")
            return proc

        admin("mkdir", "-m", "0700", "--", folder)
        try:
            admin(
                "install",
                "-o",
                "root",
                "-g",
                "root",
                "-m",
                "0644",
                "-T",
                "--",
                f"/mnt/hmos/{name}",
                target,
            )
            actual = admin("sha256sum", "--", target).stdout
            if actual != f"{digest}  {target}\n".encode():
                raise RuntimeError(f"{label}: staged {name} digest mismatch")
            return admin("python3", "-I", target, *args, timeout=timeout)
        finally:
            admin("rm", "-f", "--", target)
            admin("rmdir", "--", folder)

    def script(self, label, *args, sudo=False, timeout=300):
        """Run the fixed GUEST script on a guest through the lab's ssh.conf."""
        try:
            if sudo:
                proc = self.staged(label, "lab-guest.py", args, timeout)
            else:
                argv = ["/usr/bin/python3", "-I", "-", *args]
                proc = subjects._ssh(
                    self.nodes[label], self.ssh, argv, GUEST.encode(), timeout
                )
        except (OSError, subprocess.TimeoutExpired) as error:
            raise RuntimeError(f"{label}: SSH failed: {error}") from error
        text = proc.stdout.decode(errors="replace").splitlines()
        lines = [line for line in text if line.startswith("HMOS-LAB-GUEST ")]
        if proc.returncode or not lines:
            detail = self.excerpt(proc.stderr.decode(errors="replace"))
            raise RuntimeError(
                f"{label}: {args[0]} failed ({proc.returncode}): {detail}"
            )
        return json.loads(lines[-1].split(" ", 1)[1])

    def update_request(self, label):
        request = (self.manifest() or {}).get("updates", {}).get(label)
        if not isinstance(request, str) or not UPDATE_REQUEST.fullmatch(request):
            raise RuntimeError(f"{label}: missing pending update request")
        return request

    def helper(self, label, action, sudo=False):
        """Only the unprivileged check runs without a staged file."""
        if not sudo:
            return subjects._call(self.nodes[label], self.ssh, self.slug, action)
        args = [action, self.nodes[label]["expected_host"], self.slug]
        if action == "update-exporter":
            args.append(self.update_request(label))
        proc = self.staged(label, "exporter.py", args, 3600)
        return subjects._result(self.nodes[label], action, proc)

    def manage(self, node, action):
        return subjects.manage(node, self.ssh, self.slug, action)

    def api(self, url, path, auth=True):
        password = self.password() if auth else None
        try:
            status, _, body = controller.fetch(url + path, self.layout.cert, password)
        except (OSError, ValueError) as error:
            raise RuntimeError(f"{url}{path.split('?')[0]}: {error}") from error
        return status, body

    def sockets(self):
        tables = (Path("/proc/net/tcp"), Path("/proc/net/tcp6"))
        return listening("".join(table.read_text() for table in tables))

    def clock(self):
        return time.monotonic()

    def now(self):
        return time.time()

    def sleep(self, seconds):
        time.sleep(seconds)

    # -- shared checks ---------------------------------------------------------
    def redact(self, text):
        for secret in self.secrets:
            text = text.replace(secret, "[redacted]")
        return text

    def excerpt(self, text):
        lines = text.strip().splitlines()[-12:]
        return self.redact("\n".join(line[:300] for line in lines))

    def need(self, output, *texts):
        for text in texts:
            if text not in output:
                raise RuntimeError(f"expected {text!r}:\n{self.excerpt(output)}")

    def must(self, *argv, timeout=120):
        result = self.run(*argv, timeout=timeout)
        if result.returncode:
            command = " ".join(map(str, argv[:4]))
            reason = self.excerpt(result.stderr or result.stdout)
            raise RuntimeError(f"{command} failed: {reason}")
        return result

    def monitor(self, action, *args, inventory="site.toml", code=0, timeout=1800):
        """This checkout's monitor by absolute path; returns stdout and stderr."""
        argv = [MONITOR, action, "--inventory", self.root / inventory, *args]
        result = self.run(*argv, timeout=timeout)
        output = result.stdout + result.stderr
        if result.returncode != code:
            raise RuntimeError(
                f"monitor {action} exited {result.returncode}, expected {code}:\n"
                + self.excerpt(output)
            )
        return output

    def wait(self, what, problem, seconds):
        deadline = self.clock() + seconds
        while found := problem():
            if self.clock() > deadline:
                raise RuntimeError(f"{what}: still {found} after {seconds}s")
            self.sleep(2)

    def claimed(self):
        try:
            data = json.loads((self.root / CLAIM).read_text())
        except FileNotFoundError:
            return None
        if data.get("instance") != self.slug:
            raise RuntimeError(f"{CLAIM} names another instance; refusing")
        return data

    def claim(self, **values):
        data = {**(self.claimed() or {}), "instance": self.slug, **values}
        controller.write(self.root / CLAIM, json.dumps(data).encode(), 0o600)

    def password(self):
        value = self.layout.password.read_text().strip()
        self.secrets.add(value)
        return value

    def query(self, expr, at=None):
        params = {"query": expr, **({"time": f"{at:.3f}"} if at else {})}
        path = "api/datasources/proxy/uid/hmos-prom/api/v1/query?"
        status, body = self.api(self.local, path + urllib.parse.urlencode(params))
        if status != 200:
            raise RuntimeError(f"query {expr} returned {status}")
        return json.loads(body)["data"]["result"]

    def up(self, at=None):
        rows = self.query('up{job="node"}', at)
        return {row["metric"].get("instance"): row["value"][1] for row in rows}

    def series_problem(self):
        """Both subjects up, distinct expected identities, required series."""
        if (up := self.up()) != {"node-a": "1", "node-b": "1"}:
            return f"up {up}"
        names = {
            row["metric"].get("instance"): row["metric"].get("nodename")
            for row in self.query('node_uname_info{job="node"}')
        }
        if len(set(names.values())) != 2 or not all(
            same_host(names.get(label), label) for label in LABELS
        ):
            return f"identities {names}"
        series = "|".join(controller.REQUIRED)
        rows = self.query(
            f'count by (instance, __name__) ({{job="node",__name__=~"{series}"}})'
        )
        present = {
            (r["metric"].get("instance"), r["metric"].get("__name__")) for r in rows
        }
        missing = [
            f"{label} {name}"
            for label in LABELS
            for name in controller.REQUIRED
            if (label, name) not in present
        ]
        if missing:
            return f"missing series {missing}"
        if self.query('node_scrape_collector_success{job="node"} == 0'):
            return "failing collectors"
        return None

    def unit_names(self):
        L = self.layout
        return [L.pod_unit, *L.services.values(), *map(L.tunnel, LABELS)]

    def unit_paths(self):
        L, p = self.layout, self.layout.prefix
        names = (f"{p}.pod", f"{p}-prometheus.container", f"{p}-grafana.container")
        return [L.quadlets / n for n in names] + [L.units / L.tunnel(x) for x in LABELS]

    def objects(self):
        p = self.layout.prefix
        found = [
            ("pod", p),
            ("container", f"{p}-prometheus"),
            ("container", f"{p}-grafana"),
        ]
        found += [("volume", name) for name in self.layout.volumes]
        return found + [("secret", name) for name in self.layout.podman_secrets]

    def units_state(self, prop):
        names = self.unit_names()
        shown = self.must("systemctl", "--user", "show", "-p", "Id", "-p", prop, *names)
        found = {}
        for block in shown.stdout.strip().split("\n\n"):
            values = dict(
                line.split("=", 1) for line in block.splitlines() if "=" in line
            )
            found[values.get("Id")] = values.get(prop, "")
        if sorted(found) != sorted(names):
            raise RuntimeError(
                f"systemctl show returned unexpected units {sorted(found)}"
            )
        return found

    def owner(self, kind, name):
        """Instance label of a Podman object: None if absent, '' if unlabeled."""
        result = self.run("podman", kind, "inspect", name)
        if result.returncode:
            return None
        item = json.loads(result.stdout)
        item = item[0] if isinstance(item, list) else item
        labels = (
            item.get("Labels")
            or item.get("Config", {}).get("Labels")
            or item.get("Spec", {}).get("Labels")
            or {}
        )
        return labels.get(units.LABEL, "")

    def present(self):
        """Every trace of this slug on the controller, before or after a run."""
        L = self.layout
        found = [str(L.state)] if L.state.exists() or L.state.is_symlink() else []
        found += [str(p) for p in self.unit_paths() if p.exists() or p.is_symlink()]
        loaded = self.units_state("LoadState").items()
        found += [name for name, state in loaded if state != "not-found"]
        return found + [
            f"{kind} {name}"
            for kind, name in self.objects()
            if self.owner(kind, name) is not None
        ]

    def observe(self, label):
        status = self.helper(label, "check")
        keep = ("owner", "phase", "last", "nevra", "config_ok", "active", "enabled")
        state = {key: status.get(key) for key in keep}
        return state | {"exporter": self.script(label, "facts")["exporter"]}

    def repos(self, label, facts, updates):
        """Only hmos.repo: fedora from the media's base, updates as expected."""
        repos = facts["repos"]
        values = [value for repo in repos.values() for value in repo.values()]
        wanted = {"fedora": MEDIA + "base", "updates": MEDIA + updates}
        if (
            [f for f in facts["repo_files"] if f.endswith(".repo")] != ["hmos.repo"]
            or {name: repo.get("baseurl") for name, repo in repos.items()} != wanted
            or any(repo.get("gpgcheck") != "1" for repo in repos.values())
            or any("://" in v and not v.startswith("file:///") for v in values)
            or any({"metalink", "mirrorlist"} & set(repo) for repo in repos.values())
        ):
            raise RuntimeError(
                f"{label}: expected only hmos.repo with fedora {wanted['fedora']} "
                f"and updates {wanted['updates']}"
            )

    def snapshot(self):
        """Credentials, secrets, unit invocations and both guests' exporters."""
        L = self.layout
        files = [L.password, L.key, L.cert, L.ssh_config]
        stamps = {
            name: self.must(
                "podman", "secret", "inspect", "--format", "{{.UpdatedAt}}", name
            ).stdout.strip()
            for name in L.podman_secrets
        }
        return {
            "files": [controller.digest(path) for path in files],
            "secrets": stamps,
            "units": self.units_state("InvocationID"),
            "guests": {x: self.script(x, "facts")["exporter"] for x in LABELS},
        }

    # -- steps -----------------------------------------------------------------
    def step(self, name):
        label = name.replace("_", "-")
        try:
            detail = getattr(self, "step_" + name)()
        except ERRORS as error:
            reason = self.redact(str(error) or type(error).__name__)
            print(f"{MARK} FAIL {label}: {reason}", flush=True)
            with contextlib.suppress(*ERRORS):
                if self.claimed() is not None:
                    self.claim(phase="failed", step=label)
            raise RuntimeError(f"lab verify failed at {label}: {reason}") from error
        print(f"{MARK} PASS {label}: {detail}", flush=True)

    def step_bridge(self):
        iface = self.server["interface"]
        link = self.must("ip", "-d", "-o", "link", "show", "dev", iface).stdout
        shown = self.must("ip", "-4", "-o", "addr", "show", "dev", iface).stdout
        held = [ipaddress.IPv4Interface(x) for x in re.findall(r"\binet (\S+)", shown)]
        net = next((x.network for x in held if x.ip == self.address), None)
        routes = self.must("ip", "-4", "route", "show", "default").stdout
        if " bridge " not in link.replace("\\", " ") or net is None:
            raise RuntimeError(
                f"{iface}: expected a bridge holding the controller address"
            )
        if any(guest not in net for guest in self.guests.values()):
            raise RuntimeError(f"guests must be on {iface}'s network")
        if re.search(rf"\bdev {re.escape(iface)}\b", routes):
            raise RuntimeError(f"{iface} carries a default route; it is not isolated")
        return f"{iface} is a bridge without a default route; both guests are on it"

    def step_fresh(self):
        if self.claimed() is not None:
            raise RuntimeError(f"{CLAIM} exists: this run was already verified")
        if found := self.present():
            raise RuntimeError(f"ambiguous existing instance: {', '.join(found[:4])}")
        self.claim(phase="started")
        return f"no {self.layout.prefix} state, units or Podman objects; claimed"

    def step_offline(self):
        self.need(self.monitor("check"), "Valid inventory: 2 subjects. No live checks")
        out = self.monitor("apply", "--dry-run", "--instance", self.slug)
        self.need(out, "Offline proposal only. No hosts contacted; no changes made.")
        if re.search(r"(?m)^(! unmanaged|~ /|= /)", out) or "\n+ /" not in out:
            raise RuntimeError("the dry run did not list only new files")
        config = json.loads(
            self.monitor("apply", "--dry-run", "--format", "prometheus")
        )
        targets = [
            {
                "targets": [f"127.0.0.1:{self.nodes[label]['local_port']}"],
                "labels": {"instance": label},
            }
            for label in LABELS
        ]
        timing = {"scrape_interval": f"{INTERVAL}s", "scrape_timeout": f"{TIMEOUT}s"}
        jobs = [{"job_name": "node", "static_configs": targets}]
        if config["global"] != timing or config["scrape_configs"] != jobs:
            raise RuntimeError("the Prometheus preview differs from site.toml")
        if found := self.present():
            raise RuntimeError(f"the offline preview left {found}")
        return "check, dry-run file list and Prometheus preview; nothing created"

    def step_guests(self):
        for label in LABELS:
            facts = self.script(label, "facts")
            self.repos(label, facts, "empty")
            if not same_host(facts["nodename"], label) or not facts["media_ro"]:
                raise RuntimeError(f"{label}: wrong identity or writable /mnt/hmos")
            status = self.helper(label, "check")
            if status.get("owner") or status.get("nevra"):
                raise RuntimeError(f"{label}: an exporter is already installed")
        return (
            "identities, read-only media, hmos.repo only (updates empty), no exporter"
        )

    def step_wrong_key(self):
        folder = self.root / "wrong-key"
        folder.mkdir(mode=0o700)
        try:
            for bad, good in (LABELS, LABELS[::-1]):
                aliases = self.substitute(folder, bad, good)
                args = ["--instance", self.slug, "--ssh-config", aliases]
                out = self.monitor(
                    "preview", *args, "--approve-host", "node-b", code=1, timeout=300
                )
                self.need(out, "Host key verification failed")
        finally:
            shutil.rmtree(folder)
        return "preview refused with node-a's and then node-b's host key substituted"

    def substitute(self, folder, bad, good):
        """Isolated aliases whose known hosts give BAD only GOOD's host keys."""
        names = {label: self.hosts[label]["HostKeyAlias"] for label in LABELS}
        lines = set()
        for label in LABELS:
            path = Path(self.hosts[label]["UserKnownHostsFile"])
            lines.update(path.read_text().splitlines())

        def hosts(line):
            fields = line.split()
            plain = len(fields) >= 3 and not line.startswith(("#", "@", "|"))
            return fields[0].split(",") if plain else []

        keys = [line.split()[1:3] for line in lines if names[good] in hosts(line)]
        if names[bad] == names[good] or not keys:
            raise RuntimeError(f"no distinct plain known_hosts entry for {good}")
        kept = sorted(
            line for line in lines if hosts(line) and names[bad] not in hosts(line)
        )
        kept += [f"{names[bad]} {kind} {key}" for kind, key in keys]
        known = folder / "known_hosts"
        controller.write(known, ("\n".join(kept) + "\n").encode(), 0o600)
        text = re.sub(
            r"(?im)^(\s*UserKnownHostsFile\s+)\S+[ \t]*$",
            lambda match: match[1] + str(known),
            (self.root / "aliases").read_text(),
        )
        controller.write(folder / "aliases", text.encode(), 0o600)
        return folder / "aliases"

    def step_handoff_a(self):
        out = self.monitor("apply", *self.change, code=1)
        self.need(
            out,
            "* subject node-a (manual): apply",
            "On node-a (inventory label node-a), as an administrator.",
            f"must print {self.helper_digest}",
            "! Waiting for the handoff on node-a; afterwards rerun apply.",
        )
        if "* subject node-b" in out:
            raise RuntimeError("apply reached node-b before the node-a handoff")
        return f"apply stopped for node-a's handoff; helper digest {self.helper_digest[:16]} matches"

    def step_install_a(self):
        preview = self.helper("node-a", "preview", sudo=True)
        if not any(x.startswith("node-exporter-") for x in preview["transaction"]):
            raise RuntimeError(f"node-a preview: {preview['transaction']}")
        self.helper("node-a", "apply", sudo=True)
        status = self.helper("node-a", "check")
        if not status.get("complete") or status.get("owner") != self.slug:
            raise RuntimeError("node-a: the handoff did not complete")
        return f"disposable lab administrator ran preview and apply: {status['nevra']}"

    def step_existing(self):
        before = {label: self.observe(label) for label in LABELS}
        self.manage(dict(self.nodes["node-a"], mode="existing"), "apply")
        try:
            self.manage(dict(self.nodes["node-b"], mode="existing"), "apply")
        except RuntimeError as error:
            if "existing exporter is not a loopback-only exporter" not in str(error):
                raise
        else:
            raise RuntimeError("existing mode accepted node-b without an exporter")
        if {label: self.observe(label) for label in LABELS} != before:
            raise RuntimeError("an existing-mode check changed a subject")
        return "node-a accepted, node-b refused; owners, packages and units unchanged"

    def step_preview_b(self):
        out = self.monitor("preview", *self.live, "--approve-host", "node-b", code=1)
        self.need(
            out,
            "On node-b (inventory label node-b), as an administrator.",
            f"must print {self.helper_digest}",
            "Review the preview; no controller-side change was made.",
        )
        preview = self.helper("node-b", "preview", sudo=True)
        if not any(x.startswith("node-exporter-") for x in preview["transaction"]):
            raise RuntimeError(f"node-b preview: {preview['transaction']}")
        status = self.helper("node-b", "check")
        if status.get("owner") or status.get("nevra"):
            raise RuntimeError("node-b: the preview installed or claimed the exporter")
        return "controller required a handoff; lab administrator previewed; no install"

    def step_apply(self):
        pending = self.monitor("apply", *self.change, code=1)
        self.need(
            pending,
            "* subject node-b (assisted): apply",
            "On node-b (inventory label node-b), as an administrator.",
            f"must print {self.helper_digest}",
            "! Waiting for the handoff on node-b; afterwards rerun apply.",
        )
        self.helper("node-b", "apply", sudo=True)
        out = self.monitor("apply", *self.change)
        allow = self.server["allow_from"]
        self.need(out, "ok node-a", "ok node-b", f"LAN URL for {allow}:", self.lan)
        for label in LABELS:
            if not self.helper(label, "check").get("complete"):
                raise RuntimeError(f"{label}: installation is not complete")
        return "node-b handoff completed; both healthy; LAN published to node-a"

    def step_health(self):
        out = self.monitor("status", *self.live, timeout=300)
        self.need(out, "ok node-a", "ok node-b")
        if re.search(r"(?m)^! ", out):
            raise RuntimeError(f"status reported problems:\n{self.excerpt(out)}")
        self.wait("health", self.series_problem, 60)
        return "status ok; up, distinct identities and required series per label"

    def step_listeners(self):
        held = {}
        for address, port in self.sockets():
            held.setdefault(port, set()).add(address)
        problems = [
            f"tunnel :{self.nodes[label]['local_port']}"
            for label in LABELS
            if held.get(self.nodes[label]["local_port"]) != {"127.0.0.1"}
        ]
        if held.get(self.port) != {"127.0.0.1", str(self.address)}:
            problems.append(f"Grafana :{self.port}")
        for port in (PROMETHEUS, EXPORTER):
            if any(not ipaddress.ip_address(x).is_loopback for x in held.get(port, ())):
                problems.append(f"port {port} off loopback")
        if problems:
            raise RuntimeError("unexpected listeners: " + ", ".join(problems))
        return "tunnels on loopback only; Grafana on loopback and the lab address only"

    def step_endpoint(self):
        for url in (self.local, self.lan):
            status, body = self.api(url, "api/health", auth=False)
            if status != 200 or json.loads(body).get("database") != "ok":
                raise RuntimeError(f"{url}: health returned {status}")
            if self.api(url, "api/user", auth=False)[0] != 401:
                raise RuntimeError(f"{url}: anonymous access is not refused")
            if self.api(url, "api/user")[0] != 200:
                raise RuntimeError(f"{url}: admin sign-in failed")
        return "TLS pinned to the instance certificate on both URLs; anonymous refused"

    def step_lan(self):
        grafana = f"{self.address}:{self.port}"
        pem = self.layout.cert.read_text()
        found = self.script("node-a", "tls", grafana, pem)
        if found["sha256"] != hashlib.sha256(ssl.PEM_cert_to_DER_cert(pem)).hexdigest():
            raise RuntimeError("node-a reached another TLS certificate")
        if (found["/api/health"][0], found["/api/user"][0]) != (200, 401):
            raise RuntimeError("node-a: LAN health or anonymous refusal failed")
        ports = [PROMETHEUS, EXPORTER, *(self.nodes[x]["local_port"] for x in LABELS)]
        closed = [f"{self.address}:{port}" for port in ports]
        results = {}
        for label, other in zip(LABELS, LABELS[::-1], strict=True):
            targets = [*closed, f"{self.guests[other]}:{EXPORTER}"]
            targets += [grafana] if label == "node-b" else []
            results[label] = found = self.script(label, "connect", *targets)
            if sorted(found) != sorted(targets) or "open" in found.values():
                opened = [target for target, state in found.items() if state == "open"]
                raise RuntimeError(f"{label} reached {opened or 'unprobed targets'}")
        denied = results["node-b"][grafana]
        return (
            f"node-a: pinned HTTPS; node-b denied ({denied}); no metrics port reachable"
        )

    def step_browser(self):
        profile = self.root / "browser"
        profile.mkdir(mode=0o700)
        try:
            database = f"sql:{profile}"
            self.must("certutil", "-N", "-d", database, "--empty-password")
            name = f"{self.layout.prefix}-lab"
            cert = self.layout.cert
            self.must(
                "certutil", "-A", "-d", database, "-n", name, "-t", "C,,", "-i", cert
            )
            panels = [
                p for p in dashboard.board(self.site)["panels"] if p["type"] != "row"
            ]
            bottom = max(p["gridPos"]["y"] + p["gridPos"]["h"] for p in panels)
            request = {
                "origin": self.local.rstrip("/"),
                "password": self.password(),
                "profile": str(profile),
                "titles": [p["title"] for p in panels],
                "blank": BLANK,
                "charts": sum(p["type"] == "timeseries" for p in panels),
                "height": bottom * 40 + 400,
                "screenshot": str(self.root / "dashboard.png"),
            }
            keep = (
                "HOME",
                "PATH",
                "LANG",
                "XDG_RUNTIME_DIR",
                "PLAYWRIGHT_BROWSERS_PATH",
            )
            env = {key: os.environ[key] for key in keep if key in os.environ}
            argv = [sys.executable, "-E", "-P", "-c", BROWSER]
            result = self.run(*argv, stdin=json.dumps(request), env=env, timeout=600)
        finally:
            shutil.rmtree(profile)
        lines = [
            x for x in result.stdout.splitlines() if x.startswith("HMOS-LAB-BROWSER ")
        ]
        if not lines:
            raise RuntimeError(f"browser failed: {self.excerpt(result.stderr)}")
        seen = json.loads(lines[-1].split(" ", 1)[1])
        if not seen["ok"]:
            raise RuntimeError(
                f"dashboard: missing {seen['missing'][:3]}, {seen['blank']} blank, "
                f"{seen['errors']} errors, {seen['charts']} charts"
            )
        blocked = ", ".join(seen["blocked"]) or "none"
        return f"Firefox signed in; {len(panels)} panels, no blanks; blocked: {blocked}"

    def step_reapply(self):
        before = self.snapshot()
        out = self.monitor("apply", *self.change)
        self.need(
            out, f"Applied {self.layout.prefix}: 0 file(s) changed; restarted: none"
        )
        if self.snapshot() != before:
            raise RuntimeError("reapply changed credentials or restarted something")
        return "0 files changed, nothing restarted, credentials and secrets unchanged"

    def step_outage_b(self):
        before, unit = self.units_state("InvocationID"), self.layout.tunnel("node-b")

        def problem(wanted):
            up = self.up()
            if up.get("node-a") != "1":
                raise RuntimeError("node-a went down while only node-b was paused")
            return (
                None if up.get("node-b") == wanted else f"node-b up={up.get('node-b')}"
            )

        self.must("systemctl", "--user", "stop", unit)
        try:
            self.wait("node-b loss", lambda: problem("0"), 60)
            out = self.monitor("status", *self.live, code=1, timeout=300)
            self.need(out, "ok node-a", "FAIL node-b", f"! {unit} is inactive")
        finally:
            self.must("systemctl", "--user", "start", unit)
        self.wait("node-b recovery", lambda: problem("1"), 90)
        self.monitor("status", *self.live, timeout=300)
        after = self.units_state("InvocationID")
        if any(after[x] != before[x] for x in after if x != unit):
            raise RuntimeError("pausing node-b restarted another unit")
        return (
            "node-b tunnel stopped: node-b down, node-a up; started: node-b recovered"
        )

    def step_interval(self):
        text, count = re.subn(
            rf"(?m)^(\s*scrape_interval_seconds\s*=\s*){INTERVAL}([ \t]*)$",
            lambda match: f"{match[1]}{OVERRIDE}{match[2]}",
            self.text,
        )
        site = tomllib.loads(text)
        site["collection"]["scrape_interval_seconds"] = INTERVAL
        if count != 1 or site != self.site:
            raise RuntimeError(
                "site.toml: cannot override only scrape_interval_seconds"
            )
        mark, before, pod = self.now(), self.snapshot(), self.pod()
        restarted = "restarted: " + ", ".join(sorted(self.layout.services.values()))
        path = self.root / "site-interval.toml"
        controller.write(path, text.encode(), 0o600)
        try:
            for inventory, seconds in (
                (path.name, OVERRIDE),
                (path.name, None),
                ("site.toml", INTERVAL),
            ):
                out = self.monitor("apply", *self.change, inventory=inventory)
                self.need(
                    out, restarted if seconds else "0 file(s) changed; restarted: none"
                )
                if seconds:
                    self.wait(
                        f"{seconds}s interval", lambda s=seconds: self.interval(s), 120
                    )
                    self.monitor("status", *self.live, inventory=inventory, timeout=300)
        finally:
            path.unlink(missing_ok=True)
        after = self.snapshot()
        services = set(self.layout.services.values())
        for snap in (before, after):
            snap["units"] = {
                k: v for k, v in snap["units"].items() if k not in services
            }
        if after != before or self.up(mark) != {"node-a": "1", "node-b": "1"}:
            raise RuntimeError(
                "the override restarted tunnels or exporters, or lost history"
            )
        if self.pod() != pod:
            raise RuntimeError("the pod was replaced")
        return f"{OVERRIDE}s applied, reapplied as a no-op, {INTERVAL}s restored; history kept"

    def pod(self):
        inspect = ["podman", "pod", "inspect", "--format", "{{.Id}}"]
        return self.must(*inspect, self.layout.prefix).stdout.strip()

    def interval(self, seconds):
        path = "api/datasources/proxy/uid/hmos-prom/api/v1/status/config"
        config = json.loads(self.api(self.local, path)[1])["data"]["yaml"]
        source = json.loads(self.api(self.local, "api/datasources/uid/hmos-prom")[1])
        if f"scrape_interval: {seconds}s" not in config:
            return "Prometheus interval"
        if source["jsonData"].get("timeInterval") != f"{seconds}s":
            return "Grafana data source interval"
        return self.series_problem()

    def step_drift(self):
        path = self.layout.prometheus / "prometheus.yml"
        backup = self.root / BACKUP
        controller.write(backup, path.read_bytes(), 0o600)
        try:
            fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_NOFOLLOW)
            with os.fdopen(fd, "wb") as stream:
                stream.write(b"# lab drift check\n")
            out = self.monitor("apply", *self.change, code=1)
            self.need(out, "unmanaged or locally edited file(s)", str(path))
            out = self.monitor("status", *self.live, code=1, timeout=300)
            self.need(out, f"! changed outside this tool: {path}")
        finally:
            self.restore(path, backup)
        self.monitor("status", *self.live, timeout=300)
        return "one managed file edited: apply and status refused; restored, status ok"

    def restore(self, path, backup):
        data = backup.read_bytes()
        fd = os.open(path, os.O_WRONLY | os.O_TRUNC | os.O_NOFOLLOW)
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
        if controller.digest(path) != controller.sha(data):
            raise RuntimeError(f"{path}: restore did not take effect")
        backup.unlink()

    def step_update_b(self):
        a, b = self.observe("node-a"), self.helper("node-b", "check")
        update = ["update-exporter", *self.live, "--approve-server", "--approve-host"]
        out = self.monitor(*update, "node-a", code=1, timeout=300)
        self.need(out, "node-a is manual; updates need an assisted subject")
        new_url = (MEDIA + "empty", MEDIA + "new")
        facts = self.script("node-b", "switch", *new_url, sudo=True, timeout=1800)
        self.repos("node-b", facts, "new")
        self.update_b(update, changed=True)
        new = self.observe("node-b")
        if new["last"] != "update-exporter" or new["nevra"] == b.get("nevra"):
            raise RuntimeError(f"node-b was not updated from {b.get('nevra')}")
        self.update_b(update, changed=False)
        if self.observe("node-b") != new or self.observe("node-a") != a:
            raise RuntimeError("the repeat changed node-b, or node-a changed")
        self.repos("node-a", self.script("node-a", "facts"), "empty")
        return (
            f"node-b {b.get('nevra')} -> {new['nevra']}; repeat no-op; node-a untouched"
        )

    def update_b(self, update, changed):
        out = self.monitor(*update, "node-b", code=1)
        request = self.update_request("node-b")
        self.need(
            out,
            "On node-b (inventory label node-b), as an administrator.",
            f"must print {self.helper_digest}",
            f"update-exporter node-b {self.slug} {request}",
            "update-exporter --verify",
        )
        verify = [*update, "node-b", "--verify"]
        self.need(self.monitor(*verify, code=1), "exporter update not verified")
        preview = self.helper("node-b", "preview", sudo=True)
        if bool(preview["transaction"]) != changed:
            raise RuntimeError("unexpected node-b update preview")
        result = self.helper("node-b", "update-exporter", sudo=True)
        if result.get("changed") is not changed:
            raise RuntimeError("node-b update differed from its preview")
        self.need(
            self.monitor(*verify),
            "ok node-b",
            "exporter updated" if changed else "no package change",
        )

    def step_remove(self):
        self.finish_removal()
        L = self.layout
        if self.manifest()["phase"] != "removed" or self.present() != [str(L.state)] + [
            f"{kind} {name}" for kind, name in self.objects()[3:]
        ]:
            raise RuntimeError("removal left units, a pod or files behind")
        ports = {self.port, *(self.nodes[x]["local_port"] for x in LABELS)}
        if any(port in ports for _, port in self.sockets()):
            raise RuntimeError("a removed listener is still open")
        for label in LABELS:
            status = self.helper(label, "check")
            if status.get("owner") or status.get("active") or status.get("enabled"):
                raise RuntimeError(f"{label}: the exporter was not released")
        grafana = f"{self.address}:{self.port}"
        if self.script("node-a", "connect", grafana)[grafana] == "open":
            raise RuntimeError("node-a still reaches Grafana after removal")
        self.claim(phase="removed")
        return "both subjects handed off; units, pod, LAN rule and exporters gone"

    # -- removal ---------------------------------------------------------------
    def manifest(self):
        try:
            return json.loads(self.layout.manifest.read_text())
        except FileNotFoundError:
            return None

    def finish_removal(self):
        """Real monitor remove; performs each disposable subject handoff once."""
        handled = set()
        for _ in range(len(LABELS) + 1):
            result = self.run(
                MONITOR,
                "remove",
                "--inventory",
                self.root / "site.toml",
                *self.live,
                *self.approve,
                timeout=1800,
            )
            output = result.stdout + result.stderr
            if result.returncode == 0:
                return self.need(output, f"Removed {self.layout.prefix}.")
            pending = next(
                (
                    label
                    for label in LABELS
                    if label not in handled
                    and f"! Waiting for the handoff on {label}; afterwards rerun remove."
                    in output
                ),
                None,
            )
            if pending is None:
                raise RuntimeError(
                    f"monitor remove exited {result.returncode}:\n{self.excerpt(output)}"
                )
            self.need(
                output,
                f"must print {self.helper_digest}",
                f"remove {pending} {self.slug}",
            )
            self.helper(pending, "remove", sudo=True)
            handled.add(pending)
        raise RuntimeError("monitor remove did not finish after both handoffs")

    def owned(self, manifest):
        """The manifest describes this site and only this instance's paths."""
        L, p = self.layout, self.layout.prefix
        if manifest.get("topology") != controller.topology(self.site):
            raise RuntimeError("the recorded instance was not applied from site.toml")
        for name in manifest["files"]:
            path = Path(name)
            mine = L.state in path.parents or (
                path.parent in (L.quadlets, L.units)
                and (path.name == f"{p}.pod" or path.name.startswith(f"{p}-"))
            )
            if not mine:
                raise RuntimeError(f"the manifest records a foreign path {path}")
        source = ipaddress.IPv4Network(self.server["allow_from"])
        rule = (
            f'rule family="ipv4" source address="{source}" destination '
            f'address="{self.address}" port port="{self.port}" protocol="tcp" accept'
        )
        if (manifest.get("firewall") or {}).get("rule", rule) != rule:
            raise RuntimeError("the manifest records a foreign firewall rule")

    def restore_drift(self, manifest):
        backup = self.root / BACKUP
        if backup.exists():
            path = self.layout.prometheus / "prometheus.yml"
            recorded = manifest["files"].get(str(path), [])
            if controller.sha(backup.read_bytes()) not in recorded:
                raise RuntimeError(
                    f"{backup} does not match the manifest; restore by hand"
                )
            self.restore(path, backup)

    def purge(self):
        """Delete only the kept secrets, volumes and state of this instance."""
        loaded = [
            n for n, s in self.units_state("LoadState").items() if s != "not-found"
        ]
        running = [n for k, n in self.objects()[:3] if self.owner(k, n) is not None]
        if loaded or running:
            raise RuntimeError(f"still loaded or running: {loaded + running}; refusing")
        kept = []
        for kind, name in self.objects()[3:]:
            found = self.owner(kind, name)
            if found not in (None, self.slug):
                raise RuntimeError(f"podman {kind} {name} is not labeled {self.slug}")
            kept += [(kind, name)] * (found is not None)
        files, folders = self.state_files()
        for kind, name in kept:
            self.must("podman", kind, "rm", name)
        for path in files:
            path.unlink()
        for path in folders:
            path.rmdir()

    def state_files(self):
        """Files monitor remove keeps; anything else refuses the purge."""
        state = self.layout.state
        if not (state.exists() or state.is_symlink()):
            return [], []
        _private(state, directory=True)
        files, folders = [], []
        for top, names, others in os.walk(state):
            for name in names + others:
                path = Path(top) / name
                relative = str(path.relative_to(state))
                if path.is_symlink() or name in others and relative not in KEPT:
                    raise RuntimeError(f"unexpected {path}; refusing to purge {state}")
                (folders if name in names else files).append(path)
        return files, [*sorted(folders, reverse=True), state]


def verify(root):
    """Run every accepted step in order; None when all pass."""
    try:
        lab = Lab(Path(root))
    except ERRORS as error:
        print(f"{MARK} FAIL inputs: {error}", flush=True)
        raise RuntimeError(f"lab verify failed at inputs: {error}") from error
    print(
        f"{MARK} PASS inputs: private run directory for {lab.layout.prefix}", flush=True
    )
    for name in STEPS:
        lab.step(name)
    lab.claim(phase="verified")
    print(
        f"{MARK} OK {len(STEPS) + 1} steps passed for {lab.layout.prefix}", flush=True
    )


def remove(root):
    """Finish removing what verify() created, then purge what removal keeps."""
    try:
        lab = Lab(Path(root))
        if lab.claimed() is None:
            if found := lab.present():
                raise RuntimeError(
                    f"{lab.layout.prefix} exists ({', '.join(found[:3])}) but was "
                    "not created by lab verify from this run; refusing"
                )
            print(f"{MARK} PASS remove: lab verify created nothing", flush=True)
            return
        manifest = lab.manifest()
        if manifest is not None:
            lab.owned(manifest)
            lab.restore_drift(manifest)
            if manifest.get("phase") != "removed":
                lab.finish_removal()
        lab.purge()
        lab.claim(phase="purged")
    except ERRORS as error:
        print(f"{MARK} FAIL remove: {error}", flush=True)
        raise RuntimeError(f"lab remove failed: {error}") from error
    print(f"{MARK} PASS remove: {lab.layout.prefix} removed and purged", flush=True)
