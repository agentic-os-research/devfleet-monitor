# SPDX-License-Identifier: GPL-3.0-only
"""Names, private paths and file contents for one monitoring instance.

Pure functions: nothing here reads or changes the system.
"""

import json
import re

PROMETHEUS = (
    "docker.io/prom/prometheus"
    "@sha256:a6f2ddb4d32d78318cb4b13444db5bc15121785be19b74599ae1067a9a20761c"
)
GRAFANA = (
    "docker.io/grafana/grafana"
    "@sha256:0dcf4655bb133fe9f477dadc16c89b28d3da234b4598221ea693c391ac0d68b2"
)
LABEL = "io.github.host-metrics-over-ssh.instance"
SLUG = re.compile(r"[a-z][a-z0-9]{0,11}")
SAFE_PATH = re.compile(r"/[A-Za-z0-9._/-]+")
RELATIVE = re.compile(r"(?:[A-Za-z0-9_-][A-Za-z0-9_.-]*/)*[A-Za-z0-9_-][A-Za-z0-9_.-]*")
HOME_BOARD = "boards/hosts.json"
GRAFANA_UID = 472
PRIVATE, MOUNTED = 0o600, 0o644


class Layout:
    """Resource names and paths owned by instance SLUG for one user."""

    def __init__(self, instance, home):
        if not isinstance(instance, str) or not SLUG.fullmatch(instance):
            raise ValueError(
                "--instance: 1-12 lowercase letters or digits, starting with a letter"
            )
        if instance == "project":
            raise ValueError("--instance: 'project' is reserved")
        p = self.prefix = f"hmos-{instance}"
        self.instance = instance
        self.root = home / ".local/state/host-metrics-over-ssh"
        self.state = self.root / instance
        if not SAFE_PATH.fullmatch(str(self.state)):
            raise ValueError("home path: use only letters, digits, '.', '_', '/', '-'")
        self.manifest = self.state / "state.json"
        self.secrets = self.state / "secrets"
        self.password = self.secrets / "grafana-admin-password"
        self.key = self.secrets / "tls.key"
        self.cert = self.state / "tls/cert.pem"
        self.prometheus = self.state / "prometheus"
        self.provisioning = self.state / "grafana"
        self.ssh_config = self.state / "ssh_config"
        self.quadlets = home / ".config/containers/systemd"
        self.units = home / ".config/systemd/user"
        self.pod_unit = f"{p}-pod.service"
        self.services = {k: f"{p}-{k}.service" for k in ("prometheus", "grafana")}
        self.volumes = [f"{p}-prometheus", f"{p}-grafana"]
        self.podman_secrets = {f"{p}-admin": self.password, f"{p}-tls-key": self.key}

    def tunnel(self, label):
        return f"{self.prefix}-tunnel-{label}.service"

    def urls(self, server, published):
        local = f"https://127.0.0.1:{server['port']}/"
        return [local, f"https://{server['address']}:{server['port']}/"][
            : 1 + bool(published)
        ]


def spans(ports):
    """Compress ports into pasta -T ranges without including unassigned ports."""
    ranges = []
    for port in sorted(ports):
        if ranges and port == ranges[-1][1] + 1:
            ranges[-1][1] = port
        else:
            ranges.append([port, port])
    return [str(a) if a == b else f"{a}-{b}" for a, b in ranges]


def render(site, prometheus, provisioning, layout, published):
    """Return {absolute path: (text, mode)} for every rendered file."""
    server, p, i = site["controller"], layout.prefix, layout.instance
    port, nodes = server["port"], sorted(site["subjects"], key=lambda n: n["label"])
    head = f"# Managed by devfleet-monitor instance {i}; local edits are refused.\n"
    unit = f"{head}[Unit]\nDescription=Devfleet Monitor {{}} ({p})\n"
    boot = site["controller"]["startup"] == "boot"
    install = "\n[Install]\nWantedBy=default.target\n" if boot else ""
    service = "\n[Service]\nRestart=on-failure\nRestartSec=30s\n"
    publish = [f"127.0.0.1:{port}:{port}"]
    if published:
        publish.append(f"{server['address']}:{port}:{port}")
    forward = ",".join(f"-T,{s}" for s in spans(n["local_port"] for n in nodes))
    files = {
        layout.quadlets / f"{p}.pod": (
            unit.format("pod")
            + f"\n[Pod]\nPodName={p}\nServiceName={p}-pod\nLabel={LABEL}={i}\n"
            + "ExitPolicy=continue\n"
            + f"Network=pasta:{forward}\n"
            + "".join(f"PublishPort={x}\n" for x in publish)
            + service
            + install,
            PRIVATE,
        ),
        layout.prometheus / "prometheus.yml": (
            json.dumps(prometheus, indent=2) + "\n",
            MOUNTED,
        ),
    }
    common = (
        f"Pod={p}.pod\nPull=never\nLabel={LABEL}={i}\nReadOnly=true\n"
        "NoNewPrivileges=true\nDropCapability=ALL\n"
    )
    tunnels = " ".join(layout.tunnel(n["label"]) for n in nodes)
    files[layout.quadlets / f"{p}-prometheus.container"] = (
        unit.format("Prometheus")
        + f"Wants={tunnels}\n\n[Container]\nContainerName={p}-prometheus\n"
        + f"Image={PROMETHEUS}\n{common}"
        + f"Volume={layout.prometheus}:/etc/hmos:ro,Z\nVolume={p}-prometheus:/prometheus:Z\n"
        + "Exec=--config.file=/etc/hmos/prometheus.yml --storage.tsdb.path=/prometheus"
        + " --web.listen-address=127.0.0.1:19090\n"
        + service
        + install,
        PRIVATE,
    )
    secret = f"type=mount,uid={GRAFANA_UID},gid=0,mode=0400,target=/run/secrets"
    environment = {
        "GF_SERVER_PROTOCOL": "https",
        "GF_SERVER_HTTP_PORT": port,
        "GF_SERVER_ROOT_URL": layout.urls(server, published)[-1],
        "GF_SERVER_CERT_FILE": "/etc/hmos-tls/cert.pem",
        "GF_SERVER_CERT_KEY": "/run/secrets/tls.key",
        "GF_SECURITY_ADMIN_USER": "admin",
        "GF_SECURITY_ADMIN_PASSWORD__FILE": "/run/secrets/admin-password",
        "GF_SECURITY_COOKIE_SECURE": "true",
        "GF_SECURITY_DISABLE_GRAVATAR": "true",
        "GF_AUTH_ANONYMOUS_ENABLED": "false",
        "GF_USERS_ALLOW_SIGN_UP": "false",
        "GF_ANALYTICS_REPORTING_ENABLED": "false",
        "GF_ANALYTICS_CHECK_FOR_UPDATES": "false",
        "GF_ANALYTICS_CHECK_FOR_PLUGIN_UPDATES": "false",
        "GF_ANALYTICS_FEEDBACK_LINKS_ENABLED": "false",
        "GF_NEWS_NEWS_FEED_ENABLED": "false",
        "GF_SNAPSHOTS_EXTERNAL_ENABLED": "false",
        "GF_PUBLIC_DASHBOARDS_ENABLED": "false",
        "GF_PLUGINS_PREINSTALL_DISABLED": "true",
        "GF_LOG_MODE": "console",
        "GF_DASHBOARDS_DEFAULT_HOME_DASHBOARD_PATH": "/etc/grafana/provisioning/"
        + HOME_BOARD,
    }
    files[layout.quadlets / f"{p}-grafana.container"] = (
        unit.format("Grafana")
        + f"\n[Container]\nContainerName={p}-grafana\nImage={GRAFANA}\n{common}"
        + f"User={GRAFANA_UID}\n"
        + f"Volume={layout.provisioning}:/etc/grafana/provisioning:ro,Z\n"
        + f"Volume={layout.cert.parent}:/etc/hmos-tls:ro,Z\n"
        + f"Volume={p}-grafana:/var/lib/grafana:Z\n"
        + f"Secret={p}-admin,{secret}/admin-password\n"
        + f"Secret={p}-tls-key,{secret}/tls.key\n"
        + "".join(f"Environment={k}={v}\n" for k, v in environment.items())
        + service
        + install,
        PRIVATE,
    )
    if HOME_BOARD not in provisioning:
        raise ValueError(f"dashboard files: missing {HOME_BOARD}")
    for relative, text in provisioning.items():
        if not isinstance(text, str) or not RELATIVE.fullmatch(relative):
            raise ValueError(f"dashboard files: unsafe entry {relative!r}")
        files[layout.provisioning / relative] = (text, MOUNTED)
    for node in nodes:
        files[layout.units / layout.tunnel(node["label"])] = (
            unit.format(f"tunnel to {node['label']}")
            + "StartLimitIntervalSec=0\n\n[Service]\nType=exec\n"
            + f"ExecStart=/usr/bin/ssh -NT -F {layout.ssh_config} -o BatchMode=yes"
            + " -o ExitOnForwardFailure=yes"
            + f" -L 127.0.0.1:{node['local_port']}:127.0.0.1:9100 {node['ssh_alias']}\n"
            + "Restart=always\nRestartSec=10s\nRestartSteps=5\nRestartMaxDelaySec=5min\n"
            + "NoNewPrivileges=yes\nUMask=0077\n",
            PRIVATE,
        )
    return files
