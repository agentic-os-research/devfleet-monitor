# SPDX-License-Identifier: GPL-3.0-only
"""Live controller for one private monitoring instance on Fedora 44.

Rootless Podman Quadlets and user systemd units in the operator's account.
Read-only checks and refusals precede the changes they protect. Each change
is journaled in a private manifest before it happens, so a rerun resumes.
"""

import base64
import contextlib
import fcntl
import hashlib
import ipaddress
import json
import os
import platform
import pwd
import re
import secrets
import shutil
import socket
import ssl
import stat
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

from hmos import units
from hmos.exporter import same_host

OS_RELEASE = Path("/etc/os-release")
LINGER = Path("/var/lib/systemd/linger")
SAFE_TARGETS = {"default", "CONTINUE", "DROP", "REJECT", "%%REJECT%%"}
REQUIRED = (
    "node_load1",
    "node_cpu_seconds_total",
    "node_memory_MemTotal_bytes",
    "node_filesystem_size_bytes",
    "node_network_receive_bytes_total",
)
WAIT = {"grafana": 180, "subjects": 300, "poll": 5}
CREDENTIAL_LIMIT = 1 << 20
ROUTE_CHANGED = (
    "SSH settings or routes changed: run remove --keep-exporters with the "
    "applied alias file before applying the new route to the same hosts"
)


class Refused(RuntimeError):
    """A safety check or command failed; the next change was not made."""


def sh(*argv, check=True):
    argv = [str(a) for a in argv]
    try:
        result = subprocess.run(
            argv,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=600,
            check=False,
        )
    except FileNotFoundError as error:
        raise Refused(f"{argv[0]}: command not found") from error
    if check and result.returncode:
        lines = (result.stderr or result.stdout).strip().splitlines()
        reason = lines[-1] if lines else f"exit status {result.returncode}"
        raise Refused(f"{' '.join(argv[:4])} failed: {reason}")
    return result


def sudo(*argv, check=True):
    """The only privileged path: firewalld policy through the askpass helper."""
    return sh("sudo", "-A", *argv, check=check)


def systemctl(*argv, check=True):
    return sh("systemctl", "--user", *argv, check=check)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def digest(path):
    """SHA-256 of a regular file, or None if absent. Links are never followed."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    except FileNotFoundError:
        return None
    except OSError as error:
        raise Refused(f"{path}: not a regular file ({error.strerror})") from error
    with os.fdopen(fd, "rb") as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise Refused(f"{path}: not a regular file")
        return sha(stream.read())


def credential_bytes(path, private):
    """Read one operator credential through an owned, non-symlink descriptor."""
    path = Path(path)
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError as error:
        raise Refused(
            f"{path}: cannot securely open credential ({error.strerror})"
        ) from error
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        forbidden = 0o077 if private else 0o022
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.getuid()
            or info.st_mode & forbidden
        ):
            access = "owner-only" if private else "not writable by group or others"
            raise Refused(f"{path}: expected a regular file owned by you and {access}")
        data = stream.read(CREDENTIAL_LIMIT + 1)
    if len(data) > CREDENTIAL_LIMIT:
        raise Refused(f"{path}: credential exceeds {CREDENTIAL_LIMIT} bytes")
    return data


def write(path, data, mode):
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f".{path.name}.hmos-tmp")
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW
    with os.fdopen(os.open(temporary, flags, mode), "wb") as stream:
        stream.write(data)
        os.fchmod(stream.fileno(), mode)
        stream.flush()
        os.fsync(stream.fileno())
    os.replace(temporary, path)


def parse(text):
    """firewall-cmd --list-all or --info-service output: fields, rich rules."""
    fields, rules = {}, []
    for line in text.splitlines()[1:]:
        line = line.strip()
        if line.startswith("rule "):
            rules.append(line)
        elif ":" in line:
            key, _, value = line.partition(":")
            fields[key] = value.split()
    return fields, rules


def covers(entries, port):
    for entry in entries:
        numbers, _, protocol = entry.partition("/")
        low, _, high = numbers.partition("-")
        if protocol == "tcp" and int(low) <= port <= int(high or low):
            return True
    return False


def canonical(rule):
    """Rich rule text with addresses as firewalld may print them (/32 bare)."""

    def address(match):
        try:
            net = ipaddress.ip_network(match[1], strict=False)
        except ValueError:
            return match[0]
        bare = net.prefixlen == net.max_prefixlen
        return f'address="{net.network_address if bare else net}"'

    return re.sub(r'address="([^"]+)"', address, " ".join(rule.split()))


def rich_opens(rule, port, service_opens):
    """Whether a rich rule may admit IPv4 TCP to port; unknown counts as yes."""
    if 'family="ipv6"' in rule:
        return False
    if re.search(r"forward-port|source-port", rule):
        return True
    if not re.search(r"\baccept\b", rule) or re.search(r"icmp-(type|block)", rule):
        return False
    if found := re.search(r'\bport port="([\d-]+)" protocol="(\w+)"', rule):
        return covers([f"{found[1]}/{found[2]}"], port)
    if found := re.search(r'service name="([^"]+)"', rule):
        return service_opens(found[1])
    if found := re.search(r'protocol value="([^"]+)"', rule):
        return found[1].lower() in ("tcp", "6")
    return True


def exposure(fields, rules, port, service_opens, ours):
    """Ways a zone or policy already admits TCP to port, beyond our own rule."""
    problems = []
    if (fields.get("target") or ["?"])[0] not in SAFE_TARGETS:
        problems.append(f"target {fields.get('target')}")
    tcp = [p for p in fields.get("source-ports", []) if p.endswith("/tcp")]
    if (
        "tcp" in fields.get("protocols", [])
        or tcp
        or covers(fields.get("ports", []), port)
    ):
        problems.append("TCP ports or protocol already open")
    for forward in fields.get("forward-ports", []):
        spec = dict(part.split("=", 1) for part in forward.split(":") if "=" in part)
        if any(
            covers([f"{spec[k]}/tcp"], port) for k in ("port", "toport") if spec.get(k)
        ):
            problems.append(f"forward {forward}")
    problems += [f"service {s}" for s in fields.get("services", []) if service_opens(s)]
    for rule in rules:
        if canonical(rule) != ours and rich_opens(rule, port, service_opens):
            problems.append(f"rich rule {rule}")
    return problems


class NoRedirect(urllib.request.HTTPRedirectHandler):
    """Never resend credentials to another location."""

    def redirect_request(self, *args, **kwargs):
        return None


def owner(kind, name):
    """Instance label of a Podman object: None if absent, '' if unlabeled."""
    result = sh("podman", kind, "inspect", name, check=False)
    if result.returncode:
        exists = sh("podman", kind, "exists", name, check=False)
        if exists.returncode == 1:
            return None
        detail = (result.stderr or result.stdout).strip()[-300:]
        raise Refused(
            f"podman {kind} {name}: inspect failed" + (f": {detail}" if detail else "")
        )
    item = json.loads(result.stdout)
    item = item[0] if isinstance(item, list) else item
    labels = (
        item.get("Labels")
        or item.get("Config", {}).get("Labels")
        or item.get("Spec", {}).get("Labels")
        or {}
    )
    return labels.get(units.LABEL, "")


def fetch(url, cafile, password=None, data=None):
    """HTTPS request pinned to the instance certificate, never via a proxy."""
    context = ssl.create_default_context(cafile=str(cafile))
    context.verify_flags |= ssl.VERIFY_X509_PARTIAL_CHAIN
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        urllib.request.HTTPSHandler(context=context),
        NoRedirect(),
    )
    request = urllib.request.Request(url, data=data)
    if data:
        request.add_header("Content-Type", "application/json")
    if password:
        token = base64.b64encode(f"admin:{password}".encode()).decode()
        request.add_header("Authorization", "Basic " + token)
    try:
        with opener.open(request, timeout=15) as response:
            return response.status, response.headers, response.read()
    except urllib.error.HTTPError as error:
        with error:
            return error.code, error.headers, b""


@contextlib.contextmanager
def locked(root):
    """Serialize all changes by this account's instances."""
    root.mkdir(parents=True, exist_ok=True)
    os.chmod(root, 0o700)
    fd = os.open(root / ".lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError as error:
        os.close(fd)
        raise Refused("another monitor change is in progress") from error
    try:
        yield
    finally:
        os.close(fd)


def bindable(host, port):
    """Refuse a listener another process holds (or an unassigned address)."""
    with socket.socket() as probe:
        probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            probe.bind((host, port))
        except OSError as error:
            raise Refused(
                f"cannot listen on {host}:{port}: {error.strerror}"
            ) from error


def topology(site):
    """Fingerprint of everything except collection settings."""
    shape = {k: v for k, v in site.items() if k != "collection"}
    shape["subjects"] = sorted(site["subjects"], key=lambda n: n["label"])
    return sha(json.dumps(shape, sort_keys=True).encode())


def supported():
    release = OS_RELEASE.read_text().splitlines()
    info = dict(line.split("=", 1) for line in release if "=" in line)
    found = info.get("ID"), info.get("VERSION_ID", "").strip('"')
    if found != ("fedora", "44") or platform.machine() != "x86_64":
        raise Refused("unsupported controller: only Fedora 44 x86_64 is implemented")
    if os.geteuid() == 0:
        raise Refused("run as the unprivileged account that owns the instance")


def lingering():
    return (LINGER / pwd.getpwuid(os.getuid()).pw_name).exists()


class Controller:
    def __init__(self, site, prometheus, opts, subjects, dashboard):
        self.site, self.opts, self.subjects = site, opts, subjects
        self.server = site["controller"]
        self.nodes = sorted(site["subjects"], key=lambda n: n["label"])
        self.layout = units.Layout(opts.instance, Path.home())
        self.prometheus, self.provisioning = prometheus, dashboard.files(site)
        self.supplied_credentials = None
        try:
            self.m = json.loads(self.layout.manifest.read_text())
        except FileNotFoundError:
            self.m = None

    # -- state ---------------------------------------------------------------
    def save(self):
        write(self.layout.manifest, json.dumps(self.m, indent=1).encode(), 0o600)

    def recorded_ssh(self):
        """Applied SSH hash, with recovery from the managed-file journal."""
        recorded = self.m.get("files", {}).get(str(self.layout.ssh_config), [])
        # Older interrupted replacements can still carry the removed route's hash.
        if self.m["phase"] == "applying" and len(recorded) == 2 and recorded[1] is None:
            return recorded[0]
        return self.m.get("ssh") or (recorded[0] if recorded else None)

    def managed_subjects(self):
        return {
            node["label"]: [node["expected_host"], node["platform"], node["mode"]]
            for node in self.nodes
            if node["mode"] != "existing"
        }

    def ssh_text(self):
        return self.subjects.ssh_config(self.site, self.opts.ssh_config.absolute())

    def files(self, published, ssh=None):
        L = self.layout
        rendered = units.render(
            self.site, self.prometheus, self.provisioning, L, published
        )
        rendered[L.ssh_config] = (
            ssh if ssh is not None else self.ssh_text(),
            units.PRIVATE,
        )
        return rendered

    def drift(self, paths):
        bad = []
        for path in sorted(set(map(str, paths))):
            actual = digest(Path(path))
            if actual and actual not in self.m["files"].get(path, []):
                bad.append(path)
        if bad:
            raise Refused(
                "unmanaged or locally edited file(s); restore or move them aside: "
                + ", ".join(bad)
            )

    def recorded(self, applied=True):
        if not self.m:
            raise Refused(f"no instance {self.layout.instance} is recorded")
        if self.m["topology"] != topology(self.site):
            raise Refused("the inventory topology differs from the recorded instance")
        if applied and self.m["phase"] != "applied":
            raise Refused(f"instance is {self.m['phase']}; run apply or remove")

    def unit_files(self):
        L = self.layout
        named = {L.pod_unit: L.quadlets / f"{L.prefix}.pod"}
        for name, unit in L.services.items():
            named[unit] = L.quadlets / f"{L.prefix}-{name}.container"
        for node in self.nodes:
            named[L.tunnel(node["label"])] = L.units / L.tunnel(node["label"])
        return named

    # -- read-only checks ----------------------------------------------------
    def preflight(self, files, publish):
        L, server = self.layout, self.server
        tools = ["podman", "systemctl", "ssh", "openssl", "loginctl"]
        tools += ["firewall-cmd", "sudo", "ip"] if publish or self.m["firewall"] else []
        missing = [tool for tool in tools if not shutil.which(tool)]
        if missing:
            raise Refused("missing command(s): " + ", ".join(missing))
        for image in (units.PROMETHEUS, units.GRAFANA):
            if sh("podman", "image", "exists", image, check=False).returncode:
                raise Refused(f"image not preloaded (this tool never pulls): {image}")
        if server["certificate"] == "supplied":
            self.supplied_credentials = (
                credential_bytes(self.opts.cert_file, private=False),
                credential_bytes(self.opts.key_file, private=True),
            )
            problems = self.certificate_problems(
                7, self.opts.cert_file, self.opts.key_file
            )
            if problems:
                raise Refused("; ".join(problems))
        self.drift([*files, *self.m["files"]])
        objects = [("pod", L.prefix)] + [("volume", v) for v in L.volumes]
        objects += [
            ("container", unit[: -len(".service")]) for unit in L.services.values()
        ]
        objects += [("secret", name) for name in L.podman_secrets]
        for kind, name in objects:
            if owner(kind, name) not in (None, L.instance):
                raise Refused(
                    f"podman {kind} {name} exists but is not owned by {L.prefix}"
                )
        named = self.unit_files()
        query = ["-p", "LoadState", "-p", "FragmentPath", "-p", "SourcePath"]
        output = systemctl("show", *query, "-p", "DropInPaths", *named).stdout
        for (name, path), block in zip(
            named.items(), output.strip().split("\n\n"), strict=True
        ):
            props = dict(line.split("=", 1) for line in block.splitlines())
            ours = str(path) in (props["FragmentPath"], props["SourcePath"])
            if props["LoadState"] != "not-found" and not ours:
                raise Refused(f"unit {name} already exists outside this instance")
            if f"/{name}.d/" in props["DropInPaths"]:
                raise Refused(f"unit {name} has an unexpected drop-in override")
        listeners = [("127.0.0.1", server["port"], L.pod_unit)]
        listeners += [
            ("127.0.0.1", n["local_port"], L.tunnel(n["label"])) for n in self.nodes
        ]
        pod = L.quadlets / f"{L.prefix}.pod"
        lan = f"PublishPort={server['address']}:{server['port']}:"
        if publish:
            held = pod.exists() and lan in pod.read_text()
            listeners.append((server["address"], server["port"], held and L.pod_unit))
        for host, port, unit in listeners:
            if (
                not unit
                or systemctl("is-active", unit, check=False).stdout != "active\n"
            ):
                bindable(host, port)
        if publish:
            self.firewall_check()

    def firewall_check(self, require_rule=False):
        """Exact interface, zone, policies and direct rules; runtime and permanent.

        All firewalld reads use sudo -A: runtime reads can need authorization.
        """
        iface, zone, port = (self.server[k] for k in ("interface", "zone", "port"))
        if sudo("firewall-cmd", "--state", check=False).stdout.strip() != "running":
            raise Refused(
                "firewalld is not running (or not readable); refusing to publish"
            )
        addresses = sh("ip", "-4", "-o", "addr", "show", "dev", iface).stdout
        if f" {self.server['address']}/" not in addresses:
            raise Refused(f"{self.server['address']} is not assigned to {iface}")
        query = f"--get-zone-of-interface={iface}"
        if sudo("firewall-cmd", query, check=False).stdout.strip() != zone:
            raise Refused(f"{iface} is not in firewalld zone {zone} (runtime)")
        saved = sudo("firewall-cmd", "--permanent", query, check=False)
        text = (saved.stdout + saved.stderr).strip()
        if (saved.returncode, text) != (0, zone) and not (
            saved.returncode and text == "no zone"
        ):
            raise Refused(f"{iface} permanent zone is not {zone}: {text}")
        recorded = self.m["firewall"] and self.m["firewall"]["rule"] == self.rule()
        ours = canonical(self.rule()) if recorded else None
        allowed = ipaddress.IPv4Network(self.server["allow_from"])
        for where in ("runtime", "permanent"):
            base = ["firewall-cmd", *(["--permanent"] if where == "permanent" else [])]
            known = {}

            def service_opens(name, base=base, known=known):
                if name not in known:
                    info = parse(sudo(*base, f"--info-service={name}").stdout)[0]
                    tcp = "tcp" in info.get("protocols", []) or info.get("includes")
                    tcp = tcp or any(
                        p.endswith("/tcp") for p in info.get("source-ports", [])
                    )
                    known[name] = bool(tcp) or covers(info.get("ports", []), port)
                return known[name]

            fields, rules = parse(sudo(*base, f"--zone={zone}", "--list-all").stdout)
            problems = exposure(fields, rules, port, service_opens, ours)
            if (
                require_rule
                and ours
                and ours not in {canonical(rule) for rule in rules}
            ):
                problems.append("recorded rich rule is missing")
            if set(fields.get("interfaces", [])) - {iface}:
                problems.append(f"other interfaces {fields['interfaces']}")
            if fields.get("sources"):
                problems.append(f"source bindings {fields['sources']}")
            source_zones = {}
            for other in sudo(*base, "--get-zones").stdout.split():
                if other == zone:
                    continue
                other_fields, other_rules = parse(
                    sudo(*base, f"--zone={other}", "--list-all").stdout
                )
                sources = other_fields.get("sources", [])
                outside = False
                for source in sources:
                    try:
                        network = ipaddress.ip_network(source, strict=False)
                    except ValueError:
                        outside = True
                        break
                    if network.version == 4 and not network.subnet_of(allowed):
                        outside = True
                        break
                if not outside:
                    continue
                source_zones[other] = sources
                found = exposure(other_fields, other_rules, port, service_opens, None)
                problems += [
                    f"source zone {other} {sources}: {problem}" for problem in found
                ]
            for policy in sudo(*base, "--get-policies").stdout.split():
                info, policy_rules = parse(
                    sudo(*base, f"--info-policy={policy}").stdout
                )
                ingress = set(info.get("ingress-zones", []))
                if {"ANY", zone} & ingress and "HOST" in info.get("egress-zones", []):
                    found = exposure(info, policy_rules, port, service_opens, None)
                    problems += [f"policy {policy}: {p}" for p in found]
                if "HOST" in info.get("egress-zones", []):
                    for other, sources in source_zones.items():
                        if other not in ingress:
                            continue
                        found = exposure(info, policy_rules, port, service_opens, None)
                        problems += [
                            f"source zone {other} {sources}, policy {policy}: {p}"
                            for p in found
                        ]
            for kind in ("rules", "passthroughs"):
                if sudo(*base, "--direct", f"--get-all-{kind}").stdout.strip():
                    problems.append(f"direct {kind} (not evaluated)")
            if problems:
                raise Refused(
                    f"firewalld {zone} ({where}) conflicts: {'; '.join(problems)}"
                )

    def rule(self):
        s, source = self.server, ipaddress.IPv4Network(self.server["allow_from"])
        return (
            f'rule family="ipv4" source address="{source}" destination '
            f'address="{s["address"]}" port port="{s["port"]}" protocol="tcp" accept'
        )

    def certificate_problems(self, days, cert=None, key=None):
        cert, key, problems = cert or self.layout.cert, key or self.layout.key, []
        text = sh(
            "openssl", "x509", "-noout", "-ext", "subjectAltName", "-in", cert
        ).stdout
        wanted = {self.server["address"], "127.0.0.1"}
        missing = wanted - set(re.findall(r"IP Address:([\d.]+)", text))
        if missing:
            problems.append(f"certificate lacks IP SAN(s) {', '.join(sorted(missing))}")
        if sh(
            "openssl",
            "x509",
            "-noout",
            "-checkend",
            days * 86400,
            "-in",
            cert,
            check=False,
        ).returncode:
            problems.append(f"certificate expires within {days} days")
        public = sh("openssl", "x509", "-noout", "-pubkey", "-in", cert).stdout
        if public != sh("openssl", "pkey", "-pubout", "-in", key).stdout:
            problems.append("certificate does not match its private key")
        return problems

    # -- verification ----------------------------------------------------------
    def api(self, url, path, auth=True, data=None):
        password = auth and self.layout.password.read_text().strip()
        return fetch(url + path, self.layout.cert, password, data)

    def check_server(self, url, full, wait=None):
        """Retry endpoint checks while Grafana starts; a wrong certificate is final."""
        deadline = time.monotonic() + (WAIT["grafana"] if wait is None else wait)
        while True:
            try:
                return self.endpoint(url, full)
            except (OSError, ValueError, RuntimeError) as error:
                reason = getattr(error, "reason", None)
                if isinstance(reason, ssl.SSLCertVerificationError):
                    raise Refused(f"{url}: TLS identity check failed") from error
                if time.monotonic() > deadline:
                    raise Refused(f"{url}: {error}") from error
            time.sleep(WAIT["poll"])

    def endpoint(self, url, full):
        """Health and refusal of anonymous access; full adds sign-in checks."""
        status, _, body = self.api(url, "api/health", auth=False)
        if status != 200 or json.loads(body).get("database") != "ok":
            raise Refused(f"Grafana health returned {status}")
        if self.api(url, "api/user", auth=False)[0] != 401:
            raise Refused("anonymous access is not refused")
        if not full:
            return
        for path, what in (
            ("api/user", "admin sign-in"),
            ("api/dashboards/uid/host-metrics", "dashboard"),
            ("api/datasources/uid/hmos-prom/health", "Prometheus data source"),
        ):
            if self.api(url, path)[0] != 200:
                raise Refused(f"{what} check failed")
        password = self.layout.password.read_text().strip()
        login = json.dumps({"user": "admin", "password": password}).encode()
        status, headers, _ = self.api(url, "login", auth=False, data=login)
        cookies = " ".join(headers.get_all("Set-Cookie") or []).lower()
        if status != 200 or "secure" not in cookies:
            raise Refused("browser sign-in did not set a secure cookie")

    def query(self, expr):
        url = self.layout.urls(self.server, False)[0]
        path = "api/datasources/proxy/uid/hmos-prom/api/v1/query?"
        status, _, body = self.api(url, path + urllib.parse.urlencode({"query": expr}))
        if status != 200:
            raise Refused(f"Prometheus query failed through Grafana ({status})")
        return json.loads(body)["data"]["result"]

    def health(self, labels, *, since=None):
        """{label: [problems]} from fresh samples, identity, collectors, series."""
        c = self.site["collection"]
        limit = 2 * c["scrape_interval_seconds"] + c["scrape_timeout_seconds"]

        def by_instance(expr, value):
            return {r["metric"].get("instance"): value(r) for r in self.query(expr)}

        up = by_instance('up{job="node"}', lambda r: r["value"][1])
        samples = by_instance(
            'timestamp(up{job="node"})', lambda r: float(r["value"][1])
        )
        oldest = max(time.time() - limit, since or 0)
        names = by_instance(
            "node_uname_info", lambda r: r["metric"].get("nodename", "")
        )
        failed = self.query("node_scrape_collector_success == 0")
        present = self.query(
            'count by (instance, __name__) ({__name__=~"' + "|".join(REQUIRED) + '"})'
        )
        report = {}
        for node in (n for n in self.nodes if n["label"] in labels):
            label, problems = node["label"], []
            if up.get(label) != "1":
                problems.append("not scraped: check the tunnel, route and exporter")
            else:
                if samples.get(label, 0) < oldest:
                    problems.append("stale samples")
                if not same_host(names.get(label), node["expected_host"]):
                    problems.append(f"IDENTITY MISMATCH: reports {names.get(label)!r}")
                mine = [
                    r["metric"]
                    for r in failed + present
                    if r["metric"].get("instance") == label
                ]
                problems += [
                    f"collector failing: {m['collector']}"
                    for m in mine
                    if "collector" in m
                ]
                have = {m.get("__name__") for m in mine}
                problems += [
                    f"missing series: {name}" for name in REQUIRED if name not in have
                ]
            report[label] = problems
        return report

    def wait_health(self, labels, *, since=None):
        c = self.site["collection"]
        span = 2 * c["scrape_interval_seconds"] + c["scrape_timeout_seconds"] + 30
        deadline = time.monotonic() + min(WAIT["subjects"], span)
        while True:
            try:
                report = self.health(labels, since=since)
            except (OSError, ValueError, RuntimeError) as error:
                report = {label: [f"query failed: {error}"] for label in labels}
            if not any(report.values()) or time.monotonic() > deadline:
                return report
            time.sleep(WAIT["poll"])

    # -- changes -----------------------------------------------------------------
    def converge(self, files, prune=True):
        """Write desired files, delete stale owned ones; return changed paths."""
        L, changed = self.layout, set()
        for path in (
            sorted(set(self.m["files"]) - set(map(str, files))) if prune else []
        ):
            self.delete(Path(path))
            changed.add(path)
        for path, (text, mode) in sorted(files.items()):
            data, old = text.encode(), digest(path)
            if old == sha(data):
                os.chmod(path, mode)
                continue
            self.m["files"][str(path)] = [sha(data), old]
            self.save()
            for parent in reversed(path.parents):
                if mode == units.MOUNTED and L.state in parent.parents:
                    parent.mkdir(exist_ok=True)
                    os.chmod(parent, 0o755)
            write(path, data, mode)
            changed.add(str(path))
        return changed

    def delete(self, path):
        if digest(path):
            path.unlink()
        self.m["files"].pop(str(path), None)
        self.save()

    def assets(self):
        """Password, TLS pair, Podman secrets and volumes; all kept on removal."""
        L, label = self.layout, f"{units.LABEL}={self.layout.instance}"
        for directory, mode in ((L.secrets, 0o700), (L.cert.parent, 0o755)):
            directory.mkdir(exist_ok=True)
            os.chmod(directory, mode)
        if not L.password.exists():
            write(L.password, secrets.token_urlsafe(24).encode(), 0o600)
        if self.server["certificate"] == "supplied":
            if self.supplied_credentials is None:
                raise Refused("supplied certificate files were not securely checked")
            for data, target, mode in (
                (self.supplied_credentials[0], L.cert, 0o644),
                (self.supplied_credentials[1], L.key, 0o600),
            ):
                if digest(target) != sha(data):
                    write(target, data, mode)
        elif not (L.cert.exists() and L.key.exists()):
            sans = (
                f"subjectAltName=IP:{self.server['address']},IP:127.0.0.1,DNS:localhost"
            )
            sh(
                "openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt",
                "ec_paramgen_curve:prime256v1", "-nodes", "-sha256", "-days", "397",
                "-subj", f"/CN={L.prefix}", "-keyout", L.key, "-out", L.cert,
                "-addext", sans, "-addext", "basicConstraints=critical,CA:FALSE",
                "-addext", "keyUsage=critical,digitalSignature",
                "-addext", "extendedKeyUsage=serverAuth",
            )  # fmt: skip
            os.chmod(L.key, 0o600)
            os.chmod(L.cert, 0o644)
        problems = self.certificate_problems(7)
        if problems:
            raise Refused("; ".join(problems))
        changed = self.m.get("cert") != digest(L.cert)
        self.m["cert"] = digest(L.cert)
        for name, source in L.podman_secrets.items():
            exists = owner("secret", name) is not None
            if exists and self.m["secrets"].get(name) == digest(source):
                continue
            self.m["secrets"][name] = digest(source)
            self.save()
            replace = ["--replace"] * exists
            sh("podman", "secret", "create", *replace, "--label", label, name, source)
            changed = True
        for volume in L.volumes:
            if owner("volume", volume) is None:
                self.m["volumes"] = sorted({*self.m["volumes"], volume})
                self.save()
                sh("podman", "volume", "create", "--label", label, volume)
        self.save()
        return changed

    def start(self, changed, assets_changed):
        """Reload and restart only what changed, then start every unit."""
        L, named = self.layout, self.unit_files()
        if any(str(path) in changed for path in named.values()):
            systemctl("daemon-reload")
        restart = {unit for unit, path in named.items() if str(path) in changed}
        if str(L.ssh_config) in changed:
            restart |= {L.tunnel(n["label"]) for n in self.nodes}
        if str(L.prometheus / "prometheus.yml") in changed:
            restart.add(L.services["prometheus"])
        if assets_changed or any(p.startswith(f"{L.provisioning}/") for p in changed):
            restart.add(L.services["grafana"])
        if L.pod_unit in restart:
            restart -= set(L.services.values())
        if restart:
            systemctl("restart", *sorted(restart))
        systemctl("start", *named)
        return restart

    def open_firewall(self):
        zone, rule = self.server["zone"], self.rule()
        self.m["firewall"] = {"zone": zone, "rule": rule}
        self.save()
        for extra in ([], ["--permanent"]):
            base = ["firewall-cmd", *extra, f"--zone={zone}"]
            sudo(*base, f"--add-rich-rule={rule}")
            if sudo(*base, f"--query-rich-rule={rule}", check=False).returncode:
                raise Refused("the firewall rule did not take effect")
        print(
            f"+ LAN access for {self.server['allow_from']} (runtime and permanent rule)"
        )

    def close_firewall(self):
        recorded = self.m.get("firewall")
        if recorded:
            for extra in ([], ["--permanent"]):
                base = ["firewall-cmd", *extra, f"--zone={recorded['zone']}"]
                sudo(*base, f"--remove-rich-rule={recorded['rule']}")
            self.m["firewall"] = None
            self.save()
            print("- LAN access withdrawn (runtime and permanent rule removed)")

    # -- actions -------------------------------------------------------------------
    def apply(self):
        L, publish = self.layout, self.opts.publish
        with locked(L.root):
            if self.m is None and L.state.exists() and any(L.state.iterdir()):
                raise Refused(f"{L.state} exists without a manifest")
            new = {"phase": "new", "files": {}, "secrets": {}, "volumes": []}
            self.m = self.m or {"format": 1, **new, "firewall": None, "linger": None}
            if self.m["phase"] == "removing":
                raise Refused("an interrupted remove must finish first: run remove")
            if self.m.get("updates"):
                raise Refused(
                    f"pending exporter update for {', '.join(self.m['updates'])}: "
                    "use update-exporter --verify or --cancel before apply"
                )
            if (
                "retained_subjects" in self.m
                and self.m["retained_subjects"] != self.managed_subjects()
            ):
                raise Refused(
                    "retained exporters require the same managed labels, hosts, "
                    "platforms and modes; reapply the original inventory first"
                )
            active = self.m["phase"] not in ("new", "removed")
            if active and self.m["topology"] != topology(self.site):
                raise Refused(
                    "topology changed: run remove with the applied inventory first; "
                    "use --keep-exporters when reconfiguring the same managed hosts"
                )
            ssh = self.ssh_text()
            wanted_ssh = sha(ssh.encode())
            recorded_ssh = self.recorded_ssh()
            if active and self.m["phase"] == "applied" and not recorded_ssh:
                raise Refused(
                    "the applied instance lacks a recorded SSH configuration; "
                    "restore its manifest from backup or remove it by hand"
                )
            if active and recorded_ssh and wanted_ssh != recorded_ssh:
                raise Refused(ROUTE_CHANGED)
            boot = self.server["startup"] == "boot"
            if boot and not lingering() and not self.opts.allow_linger:
                raise Refused("startup = boot needs lingering: add --allow-linger")
            files = self.files(publish, ssh)
            self.preflight(files, publish)
            L.state.mkdir(mode=0o700, exist_ok=True)
            os.chmod(L.state, 0o700)
            self.m.pop("retained_subjects", None)
            self.m.update(
                phase="applying",
                topology=topology(self.site),
                startup=self.server["startup"],
                ssh=wanted_ssh,
            )
            self.save()
            if not publish:
                self.close_firewall()
            changed = self.converge({L.ssh_config: files[L.ssh_config]}, prune=False)
            if digest(L.ssh_config) != wanted_ssh:
                raise Refused(
                    "installed SSH configuration does not match the approved route"
                )
            pending = self.manage("apply", self.nodes)
            if pending:
                return self.waiting(pending, "apply")
            changed |= self.converge(files)
            assets_changed = self.assets()
            if boot and not lingering():
                self.m["linger"] = "enabled"
                self.save()
                sh("loginctl", "enable-linger")
            restarted = self.start(changed, assets_changed)
            # A restarted Prometheus can serve a recent UP from its old WAL
            # before the first scrape at the new interval or on a new route.
            since = time.time() if restarted else None
            urls = L.urls(self.server, publish)
            self.check_server(urls[0], full=True)
            report = self.wait_health([n["label"] for n in self.nodes], since=since)
            if publish:
                if any(report.values()):
                    raise Refused(
                        "not publishing: every subject must be healthy with the "
                        "expected identity first"
                    )
                self.check_server(urls[1], full=False)
                self.open_firewall()
            self.m["phase"] = "applied"
            self.m["files"] = {path: [digest(Path(path))] for path in self.m["files"]}
            self.save()
        restarted = ", ".join(sorted(restarted)) or "none"
        print(
            f"Applied {L.prefix}: {len(changed)} file(s) changed; restarted: {restarted}"
        )
        return self.report(report, urls)

    def status(self):
        L = self.layout
        self.recorded(applied=False)
        problems = [f"phase {self.m['phase']}"] * (self.m["phase"] != "applied")
        for label in self.m.get("updates", {}):
            problems.append(
                f"{label}: pending exporter update; use update-exporter --verify"
            )
        recorded = self.m.get("firewall")
        ssh = self.ssh_text()
        recorded_ssh = self.recorded_ssh()
        if self.m["phase"] == "applied" and not recorded_ssh:
            problems.append(
                "manifest lacks the applied SSH configuration; restore it from "
                "backup or remove the instance by hand"
            )
        ssh_changed = bool(recorded_ssh and sha(ssh.encode()) != recorded_ssh)
        if ssh_changed:
            problems.append(
                "SSH settings or routes differ from the applied instance; "
                "remove it before applying the new route (remove --keep-exporters)"
            )
        files = self.files(bool(recorded), ssh)
        for path in sorted({*map(str, files), *self.m["files"]}):
            actual, wanted = digest(Path(path)), files.get(Path(path))
            if actual not in self.m["files"].get(path, []):
                problems.append(f"changed outside this tool: {path}")
            elif wanted is None or sha(wanted[0].encode()) != actual:
                if path == str(L.ssh_config) and ssh_changed:
                    continue
                problems.append(f"pending change (run apply): {path}")
        for unit in self.unit_files():
            state = systemctl("is-active", unit, check=False).stdout.strip()
            if state != "active":
                problems.append(f"{unit} is {state}")
        if self.server["startup"] == "boot" and not lingering():
            problems.append("startup = boot but lingering is off")
        if recorded:
            try:
                self.firewall_check(require_rule=True)
            except Refused as error:
                problems.append(str(error))
        problems += self.certificate_problems(30)
        urls, report = L.urls(self.server, bool(recorded)), {}
        try:
            for url in urls:
                self.check_server(url, full=url == urls[0], wait=0)
            report = self.health([n["label"] for n in self.nodes])
        except (OSError, ValueError, RuntimeError) as error:
            problems.append(str(error))
        for problem in problems:
            print(f"! {problem}")
        return self.report(report, urls) or int(bool(problems))

    def assisted(self, purpose):
        (label,) = self.opts.approve_host
        node = next(n for n in self.nodes if n["label"] == label)
        if node["mode"] != "assisted":
            raise Refused(
                f"{label} is {node['mode']}; {purpose} need an assisted subject"
            )
        return node

    def preview(self):
        """Exact package preview on one approved assisted subject; no changes."""
        L, node = self.layout, self.assisted("previews")
        with locked(L.root):
            config = L.root / f".{L.instance}-preview-ssh_config"
            write(config, self.ssh_text().encode(), 0o600)
            try:
                self.subjects.manage(node, config, L.instance, "preview")
            finally:
                config.unlink(missing_ok=True)
        return 0

    def update_exporter(self):
        L, node = self.layout, self.assisted("updates")
        label = node["label"]
        with locked(L.root):
            self.recorded()
            updates = self.m.setdefault("updates", {})
            if self.opts.verify or self.opts.cancel:
                if label not in updates:
                    raise Refused(f"{label}: no pending exporter update")
                if self.opts.cancel:
                    del updates[label]
                    self.save()
                    print(
                        f"{label}: handoff cancelled locally; no package changes undone"
                    )
                    return 0
            elif label in updates:
                raise Refused(
                    f"{label}: update already pending; use --verify or --cancel"
                )
            installed = digest(L.ssh_config)
            if not installed or installed not in self.m["files"].get(
                str(L.ssh_config), []
            ):
                raise Refused(f"{L.ssh_config} changed outside this tool")
            if installed != self.recorded_ssh() or installed != sha(
                self.ssh_text().encode()
            ):
                raise Refused(ROUTE_CHANGED)
            if not self.opts.verify:
                request = secrets.token_hex(16)
                try:
                    self.subjects.manage(
                        node,
                        L.ssh_config,
                        L.instance,
                        "update-exporter",
                        request=request,
                    )
                except self.subjects.HandoffRequired as needed:
                    updates[label] = request
                    self.save()
                    print(needed)
                    return self.waiting([label], "update-exporter --verify")
                raise Refused(f"{label}: missing administrator handoff")
            changed = self.subjects.verify_update(
                node, L.ssh_config, L.instance, updates[label]
            )
            report = self.wait_health([label], since=time.time())
            if not report[label]:
                del updates[label]
                self.save()
                print(
                    f"{label}: {'exporter updated' if changed else 'no package change'}"
                )
        return self.report(report, [])

    def remove(self):
        L, keep = self.layout, self.opts.keep_exporters
        with locked(L.root):
            self.recorded(applied=False)
            if self.m["phase"] in ("removing", "removed") and keep != (
                "retained_subjects" in self.m
            ):
                raise Refused(
                    "repeat remove with the original --keep-exporters choice; "
                    "reapply before changing the removal policy"
                )
            if self.m["phase"] != "removed":
                self.drift(self.m["files"])
                text = self.ssh_text()
                recorded_ssh = self.recorded_ssh()
                if not recorded_ssh:
                    raise Refused(
                        "manifest lacks the applied SSH configuration; restore it "
                        "from backup or remove the instance by hand"
                    )
                if sha(text.encode()) != recorded_ssh:
                    raise Refused(
                        "SSH settings or routes differ from the applied instance; "
                        "use the alias file that was applied"
                    )
                self.m.update(phase="removing", ssh=recorded_ssh)
                if keep:
                    self.m["retained_subjects"] = self.managed_subjects()
                self.save()
                self.close_firewall()
                named = {
                    unit: path
                    for unit, path in self.unit_files().items()
                    if str(path) in self.m["files"]
                }
                if named:
                    stopped = systemctl("stop", *reversed(named), check=False)
                    safe = {"inactive", "failed", "unknown"}
                    states = {
                        unit: systemctl("is-active", unit, check=False).stdout.strip()
                        for unit in named
                    }
                    live = {
                        unit: state
                        for unit, state in states.items()
                        if state not in safe
                    }
                    if live:
                        detail = (stopped.stderr or stopped.stdout).strip()[-300:]
                        suffix = f": {detail}" if detail else ""
                        raise Refused(f"owned services did not stop: {live}{suffix}")
                objects = [("pod", L.prefix)] + [
                    ("container", unit[: -len(".service")])
                    for unit in L.services.values()
                ]
                remaining = [
                    f"{kind} {name}"
                    for kind, name in objects
                    if owner(kind, name) is not None
                ]
                if remaining:
                    raise Refused(f"owned workloads did not stop: {remaining}")
                if named:
                    for path in named.values():
                        self.delete(path)
                    systemctl("daemon-reload")
                if not keep:
                    self.converge({L.ssh_config: (text, units.PRIVATE)}, prune=False)
                    pending = self.manage("remove", self.nodes)
                    if pending:
                        return self.waiting(pending, "remove")
                for path in list(self.m["files"]):
                    self.delete(Path(path))
                for top in (L.prometheus, L.provisioning):
                    for directory in sorted({top, *top.rglob("*")}, reverse=True):
                        with contextlib.suppress(OSError):
                            directory.rmdir()
                self.m["phase"] = "removed"
                self.m.pop("ssh", None)
                self.m.pop("updates", None)
                self.save()
            if self.m.get("linger") == "enabled":
                if not self.opts.allow_linger or self.linger_needed():
                    print("! lingering stays enabled; once no instance needs it, rerun")
                    choice = " --keep-exporters" if keep else ""
                    print(f"  remove{choice} with --allow-linger to restore it")
                else:
                    sh("loginctl", "disable-linger")
                    self.m["linger"] = None
                    self.save()
                    print("- lingering disabled (it was enabled by this instance)")
        if keep:
            print(
                "Kept exporters and ownership on the subjects; no subjects contacted."
            )
        print(f"Removed {L.prefix}. Kept history volumes {', '.join(L.volumes)},")
        print(
            f"Podman secrets {', '.join(L.podman_secrets)} and credentials in {L.state}"
        )
        return 0

    def linger_needed(self):
        for path in self.layout.root.glob("*/state.json"):
            other = json.loads(path.read_text())
            boot = other.get("startup") == "boot" and other.get("phase") != "removed"
            if boot and path != self.layout.manifest:
                return True
        return False

    def manage(self, action, nodes):
        """Subject side, one host at a time; returns labels awaiting a handoff."""
        handoff = getattr(self.subjects, "HandoffRequired", ())
        for node in nodes:
            print(f"* subject {node['label']} ({node['mode']}): {action}")
            try:
                self.subjects.manage(
                    node, self.layout.ssh_config, self.layout.instance, action
                )
            except handoff as needed:
                print(needed)
                return [node["label"]]
        return []

    def waiting(self, pending, action):
        print(f"! Waiting for the handoff on {pending[0]}; afterwards rerun {action}.")
        return 1

    def report(self, report, urls):
        for label, problems in report.items():
            print(("ok " if not problems else "FAIL ") + label)
            for problem in problems:
                print(f"  - {problem}")
        if urls:
            print("Private preview on this machine:")
            print(urls[0])
            if len(urls) > 1:
                print(f"LAN URL for {self.server['allow_from']}:")
                print(urls[1])
            print("Sign in as admin; the password is in this owner-only file:")
            print(self.layout.password)
            cert = self.layout.cert
            fingerprint = sh(
                "openssl", "x509", "-noout", "-fingerprint", "-sha256", "-in", cert
            )
            print(f"Certificate for clients to trust ({fingerprint.stdout.strip()}):")
            print(cert)
        return int(any(report.values()))


def dry_run(site, prometheus, instance):
    """Dry-run detail: names and file differences. Reads, never writes."""
    from hmos import dashboard

    layout = units.Layout(instance, Path.home())
    try:
        recorded = json.loads(layout.manifest.read_text())["files"]
    except FileNotFoundError:
        recorded = {}
    rendered = units.render(site, prometheus, dashboard.files(site), layout, False)
    lines = [f"Instance {layout.prefix}; private state {layout.state}"]
    for path, (text, _) in sorted(rendered.items()):
        actual = digest(path)
        mark = "=" if actual == sha(text.encode()) else "~" if actual else "+"
        if actual and actual not in recorded.get(str(path), []):
            mark = "! unmanaged, apply would refuse:"
        lines.append(f"{mark} {path}")
    lines.append(f"? {layout.ssh_config} (from --ssh-config at apply; not opened)")
    lines.append(f"+ volumes {', '.join(layout.volumes)} (kept on removal)")
    return lines


def main(action, site, prometheus, opts):
    os.umask(0o077)
    try:
        supported()
        from hmos import dashboard, subjects

        controller = Controller(site, prometheus, opts, subjects, dashboard)
        return getattr(controller, action.replace("-", "_"))()
    except (
        ImportError,
        OSError,
        ValueError,
        RuntimeError,
        subprocess.SubprocessError,
    ) as error:
        print(f"monitor: error: {error}", file=sys.stderr)
        return 1
