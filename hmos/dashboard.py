# SPDX-License-Identifier: GPL-3.0-only
"""Grafana provisioning files for the host metrics dashboard.

`files(site)` maps paths relative to /etc/grafana/provisioning to file text.
Provider and data source files are JSON, which is valid YAML. Each host gets
its own column of panels with literal PromQL matchers; host labels are never
regular expressions or Grafana variables. Panel IDs derive from the fixed
`local_port`, so adding or reordering hosts keeps every existing ID.
"""

import json
import re

PROVISIONING = "/etc/grafana/provisioning"
DATASOURCE = "datasources/hmos.yaml"
PROVIDER = "dashboards/hmos.yaml"
BOARD = "boards/hosts.json"
HOME = f"{PROVISIONING}/{BOARD}"
UID = "host-metrics"
SOURCE = {"type": "prometheus", "uid": "hmos-prom"}
PROMETHEUS_URL = "http://127.0.0.1:19090"
DEFAULT_INTERVAL = 30
COLUMNS = 4
LABEL = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,62}")
# Loopback, container, VM and tunnel devices come and go. An accelerated
# networking VF (enP<n>s<n>) repeats traffic counted on its synthetic NIC.
TRANSIENT = (
    "lo|veth.+|vnet.+|tap.+|tun.+|macvtap.+|docker.+|br-.+|virbr.+|cni.+"
    "|flannel.+|cali.+|lxc.+|podman.+|enP[0-9]+s[0-9]+"
)
NETWORK = f',device!~"{TRANSIENT}"'
FILESYSTEMS = ',fstype!~"tmpfs|ramfs|devtmpfs|overlay|squashfs|erofs|iso9660|fuse[.].+"'
IDLE = ',mode="idle"'
GAPS = "Gaps mean no sample (failed scrape or collector), never zero."
SECTIONS = (
    ("Health", (1, 2, 3, 4)),
    ("Load and CPU", (10, 11)),
    ("Processes", (12, 13)),
    ("Memory", (14, 15)),
    ("Disk", (16,)),
    ("Network", (17, 18)),
)


def _stat(
    title,
    description,
    expr,
    legend="",
    mappings=(),
    steps=((None, "text"),),
    **defaults,
):
    return {
        "type": "stat",
        "title": title,
        "description": description,
        "height": 4,
        "targets": [(expr, legend)],
        "options": {
            "colorMode": "background" if len(steps) > 1 or mappings else "none",
            "graphMode": "none",
            "justifyMode": "auto",
            "orientation": "auto",
            "reduceOptions": {"calcs": ["lastNotNull"], "fields": "", "values": False},
            "showPercentChange": False,
            "textMode": "value_and_name" if legend else "value",
            "wideLayout": True,
        },
        "defaults": {
            "unit": "none",
            "noValue": "No data",
            "mappings": [
                {
                    "type": "value",
                    "options": {
                        str(value): {"text": text, "color": color, "index": index}
                        for index, (value, text, color) in enumerate(mappings)
                    },
                }
            ]
            if mappings
            else [],
            "thresholds": {
                "mode": "absolute",
                "steps": [{"color": color, "value": value} for value, color in steps],
            },
            **defaults,
        },
    }


def _graph(title, description, targets, unit, **defaults):
    return {
        "type": "timeseries",
        "title": title,
        "description": f"{description} {GAPS}",
        "height": 8,
        "targets": targets,
        "options": {
            "legend": {
                "calcs": [],
                "displayMode": "list",
                "placement": "bottom",
                "showLegend": True,
            },
            "tooltip": {"mode": "multi", "sort": "none"},
        },
        "defaults": {
            "unit": unit,
            "noValue": "No data",
            "custom": {"spanNulls": False, "showPoints": "auto"},
            **defaults,
        },
    }


def _specs(label):
    def s(metric, extra=""):
        return f'{metric}{{job="node",instance="{label}"{extra}}}'

    def rate(metric):
        return f"rate({s(metric, NETWORK)}[$__rate_interval])"

    def used(total, free):
        return f"{s(total)} - {s(free)}"

    idle = f"rate({s('node_cpu_seconds_total', IDLE)}[$__rate_interval])"
    disk = s("node_filesystem_avail_bytes", FILESYSTEMS)
    directions = ("receive", "rx"), ("transmit", "tx")
    return {
        1: _stat(
            "scrape now",
            "Latest scrape through this host's SSH forward. A failure can mean"
            " an interrupted route, not a stopped machine.",
            s("up"),
            mappings=[(0, "Scrape failed", "red"), (1, "Scraped", "green")],
            noValue="No target",
        ),
        2: _stat(
            "last successful scrape",
            "Most recent successful scrape within the selected time range.",
            f"1000 * max_over_time(timestamp({s('up')} == 1)[$__range:$__interval])",
            unit="dateTimeFromNow",
            noValue="None in range",
        ),
        3: _stat(
            "failed collectors",
            "Node Exporter collectors that failed in the latest scrape.",
            f"sum(1 - {s('node_scrape_collector_success')})",
            steps=[(None, "green"), (1, "red")],
        ),
        4: _stat(
            "collectors",
            "Latest result of each Node Exporter collector.",
            s("node_scrape_collector_success"),
            "{{collector}}",
            [(0, "failed", "red"), (1, "ok", "green")],
        ),
        10: _graph(
            "load average",
            "1, 5 and 15 minute load averages.",
            [(s(f"node_load{m}"), f"{m}m") for m in (1, 5, 15)],
            "short",
            min=0,
        ),
        11: _graph(
            "CPU busy",
            "Average share of CPU time not idle.",
            [
                (f"100 * (1 - avg({idle}))", "busy"),
            ],
            "percent",
            min=0,
            max=100,
        ),
        12: _graph(
            "processes by state",
            "Total processes and processes in each state.",
            [
                (f"sum({s('node_processes_state')})", "total"),
                (s("node_processes_state"), "{{state}}"),
            ],
            "short",
            min=0,
        ),
        13: _graph(
            "running and blocked tasks",
            "Tasks running or blocked on I/O.",
            [
                (s("node_procs_running"), "running"),
                (s("node_procs_blocked"), "blocked"),
            ],
            "short",
            min=0,
        ),
        14: _graph(
            "RAM",
            "Used (total minus available) and available memory.",
            [
                (
                    used(
                        "node_memory_MemTotal_bytes", "node_memory_MemAvailable_bytes"
                    ),
                    "used",
                ),
                (s("node_memory_MemAvailable_bytes"), "available"),
            ],
            "bytes",
            min=0,
        ),
        15: _graph(
            "swap",
            "Used and free swap.",
            [
                (
                    used("node_memory_SwapTotal_bytes", "node_memory_SwapFree_bytes"),
                    "used",
                ),
                (s("node_memory_SwapFree_bytes"), "free"),
            ],
            "bytes",
            min=0,
        ),
        16: _graph(
            "available disk space",
            "Space available to unprivileged users on each real filesystem;"
            " several mounts of one device appear once.",
            [
                (f"max by (device, fstype) ({disk})", "{{device}} ({{fstype}})"),
            ],
            "bytes",
            min=0,
        ),
        17: _graph(
            "network traffic",
            "Bytes per second for each interface, never summed. Transient"
            " devices and accelerated networking VFs are excluded.",
            [
                (rate(f"node_network_{way}_bytes_total"), "{{device}} " + short)
                for way, short in directions
            ],
            "Bps",
            min=0,
        ),
        18: _graph(
            "network errors and drops",
            "Packets per second for each interface, never summed.",
            [
                (
                    rate(f"node_network_{way}_{kind}_total"),
                    f"{{{{device}}}} {short} {kind}",
                )
                for way, short in directions
                for kind in ("errs", "drop")
            ],
            "pps",
            min=0,
        ),
    }


def _panel(node, slot, spec, grid):
    instant = spec["type"] == "stat"
    return {
        "id": node["local_port"] * 100 + slot,
        "type": spec["type"],
        "title": f"{node['label']}: {spec['title']}",
        "description": spec["description"],
        "datasource": SOURCE,
        "gridPos": grid,
        "fieldConfig": {"defaults": spec["defaults"], "overrides": []},
        "options": spec["options"],
        "targets": [
            {
                "refId": chr(ord("A") + index),
                "datasource": SOURCE,
                "editorMode": "code",
                "expr": expr,
                "legendFormat": legend,
                "instant": instant,
                "range": not instant,
            }
            for index, (expr, legend) in enumerate(spec["targets"])
        ],
    }


def board(site):
    """Return the dashboard model for validated subjects, sorted by label."""
    labels, ports = set(), set()
    for node in site["subjects"]:
        label, port = node.get("label"), node.get("local_port")
        if not isinstance(label, str) or not LABEL.fullmatch(label):
            raise ValueError(f"subjects: unsafe dashboard label {label!r}")
        if type(port) is not int or not 1024 <= port <= 65535 or port in ports:
            raise ValueError(f"subjects.{label}.local_port: expected a unique port")
        if label.lower() in labels:
            raise ValueError(f"subjects.{label}: duplicate label")
        labels.add(label.lower())
        ports.add(port)
    if not labels:
        raise ValueError("subjects: list at least one named subject")
    hosts = sorted(site["subjects"], key=lambda node: node["label"])
    specs = {node["label"]: _specs(node["label"]) for node in hosts}
    width = 24 // min(len(hosts), COLUMNS)
    panels, y = [], 0
    for row, (title, slots) in enumerate(SECTIONS, 1):
        grid = {"h": 1, "w": 24, "x": 0, "y": y}
        panels.append(
            {"id": row, "type": "row", "title": title, "collapsed": False}
            | {"gridPos": grid, "panels": []}
        )
        y += 1
        for slot in slots:
            for start in range(0, len(hosts), COLUMNS):
                for column, node in enumerate(hosts[start : start + COLUMNS]):
                    spec = specs[node["label"]][slot]
                    grid = {"h": spec["height"], "w": width, "x": column * width}
                    panels.append(_panel(node, slot, spec, grid | {"y": y}))
                y += spec["height"]
    return {
        "annotations": {"list": []},
        "description": "Provisioned by devfleet-monitor. No data is not zero.",
        "editable": False,
        "graphTooltip": 1,
        "links": [],
        "panels": panels,
        "refresh": "1m",
        "schemaVersion": 41,
        "tags": ["devfleet-monitor"],
        "templating": {"list": []},
        "time": {"from": "now-6h", "to": "now"},
        "timepicker": {},
        "timezone": "browser",
        "title": "Devfleet Monitor",
        "uid": UID,
        "version": 1,
    }


def files(site):
    """Return provisioning file text keyed by path under PROVISIONING."""
    interval = site.get("collection", {}).get(
        "scrape_interval_seconds", DEFAULT_INTERVAL
    )
    if type(interval) is not int or interval <= 0:
        raise ValueError(
            "collection.scrape_interval_seconds: expected a positive integer"
        )
    datasource = {
        "name": "Prometheus (host metrics)",
        "type": SOURCE["type"],
        "uid": SOURCE["uid"],
        "orgId": 1,
        "access": "proxy",
        "url": PROMETHEUS_URL,
        "isDefault": True,
        "editable": False,
        "jsonData": {"timeInterval": f"{interval}s"},
    }
    provider = {
        "name": "host-metrics",
        "orgId": 1,
        "type": "file",
        "folder": "",
        "disableDeletion": True,
        "allowUiUpdates": False,
        "updateIntervalSeconds": 60,
        "options": {
            "path": f"{PROVISIONING}/{BOARD.rpartition('/')[0]}",
            "foldersFromFilesStructure": False,
        },
    }
    documents = {
        DATASOURCE: {"apiVersion": 1, "datasources": [datasource]},
        PROVIDER: {"apiVersion": 1, "providers": [provider]},
        BOARD: board(site),
    }
    return {path: json.dumps(doc, indent=2) + "\n" for path, doc in documents.items()}
