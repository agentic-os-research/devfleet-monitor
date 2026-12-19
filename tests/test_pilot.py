# SPDX-License-Identifier: GPL-3.0-only
import json
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
EXAMPLE = (ROOT / "examples/site.example.toml").read_text()
HEADER, A, B = EXAMPLE.split("[[subjects]]")
LONGEST = "n" * 63
NAMES = ("zone", "home"), ("label", "node-b"), ("ssh_alias", "builder")
NAMES += ("expected_host", "machine-b"), ("via", "gateway")
# Every numeric guard: example text, largest accepted value, next value.
LIMITS = [
    ("version = 1", "version = 1", "version = 2"),
    ("port = 3000", "port = 65535", "port = 65536"),
    ("local_port = 19101", "local_port = 65535", "local_port = 65536"),
    ('interface = "lab0"', f'interface = "{"i" * 15}"', f'interface = "{"i" * 16}"'),
    *[(f'{k} = "{v}"', f'{k} = "{LONGEST}"', f'{k} = "{LONGEST}n"') for k, v in NAMES],
    ("_seconds = 30", "_seconds = 9223372036", "_seconds = 9223372037"),
    ("_seconds = 10", "_seconds = 29", "_seconds = 30"),
    ("retention_days = 15", "retention_days = 106751", "retention_days = 106752"),
    ("retention_gib = 2", "retention_gib = 8589934591", "retention_gib = 8589934592"),
]
# Largest rendered values; tests/promtool_check.py checks them with promtool.
MAXIMUM = (
    EXAMPLE.replace("= 30\n", "= 9223372036\n")
    .replace("= 10\n", "= 9223372035\n")
    .replace("= 15\n", "= 106751\n")
    .replace("= 2\n", "= 8589934591\n")
    .replace("19101", "65535")
    .replace("node-b", LONGEST)
)


class Pilot(unittest.TestCase):
    def invoke(self, text, *args, ok=True):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "site.toml"
            path.write_text(text)
            result = subprocess.run(
                [ROOT / "monitor", *args, "--inventory", path],
                cwd=tmp,
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            self.assertEqual(list(Path(tmp).iterdir()), [path])
            self.assertEqual(path.read_text(), text)
        self.assertEqual(result.returncode, 0 if ok else 2, result.stderr)
        if not ok:
            self.assertFalse(result.stdout)
            self.assertNotIn("Traceback", result.stderr)
        return result.stdout if ok else result.stderr

    def render(self, text):
        return json.loads(
            self.invoke(text, "apply", "--dry-run", "--format", "prometheus")
        )

    def test_stable_mapping_for_one_two_and_five_hosts(self):
        more = [
            A.replace("node-a", f"node-{k}")
            .replace("machine-a", f"machine-{k}")
            .replace("workstation", f"pc-{k}")
            .replace("19100", str(19100 + k))
            for k in (2, 3, 4)
        ]
        for nodes in ([A], [A, B], [A, B, *more]):
            with self.subTest(count=len(nodes)):
                doc = self.render("[[subjects]]".join([HEADER, *nodes]))
                self.assertEqual(
                    doc, self.render("[[subjects]]".join([HEADER, *reversed(nodes)]))
                )
                targets = doc["scrape_configs"][0]["static_configs"]
                self.assertEqual(len(targets), len(nodes))
                self.assertIn(
                    {"targets": ["127.0.0.1:19100"], "labels": {"instance": "node-a"}},
                    targets,
                )
                self.assertNotIn("gateway", json.dumps(doc))

    def test_interval_defaults_override_and_boundary(self):
        omitted = EXAMPLE.replace("scrape_interval_seconds = 30", "")
        self.assertEqual(self.render(omitted), self.render(EXAMPLE))
        self.assertEqual(
            self.render(EXAMPLE.replace("= 30\n", "= 11\n"))["global"][
                "scrape_interval"
            ],
            "11s",
        )
        for value in ("10", "0", "-1", "true", "1.5"):
            self.invoke(EXAMPLE.replace("= 30\n", f"= {value}\n"), "check", ok=False)

    def test_each_guard_accepts_its_maximum_and_refuses_one_more(self):
        for before, largest, beyond in LIMITS:
            with self.subTest(largest):
                self.assertIn(before, EXAMPLE)
                self.render(EXAMPLE.replace(before, largest))
                self.invoke(
                    EXAMPLE.replace(before, beyond), "apply", "--dry-run", ok=False
                )

    def test_largest_values_render_in_prometheus_units(self):
        doc = self.render(MAXIMUM)
        self.assertEqual(
            doc["global"],
            {"scrape_interval": "9223372036s", "scrape_timeout": "9223372035s"},
        )
        self.assertEqual(
            doc["storage"]["tsdb"]["retention"],
            {"time": "106751d", "size": "8589934591GB"},
        )
        self.assertIn(
            {"targets": ["127.0.0.1:65535"], "labels": {"instance": LONGEST}},
            doc["scrape_configs"][0]["static_configs"],
        )

    def test_unsafe_or_ambiguous_inventory_is_blocked(self):
        for before, after in [
            ("node-b", "node-a"),
            ("builder", "workstation"),
            ("machine-b", "machine-a"),
            ("19101", "19100"),
            ("19100", "19090"),
            ("gateway", "builder"),
            ("builder", "-oForwardAgent=yes"),
            ("10.77.0.10", "0.0.0.0"),
            ("10.77.0.0/24", "0.0.0.0/0"),
            ("fedora-44", "fedora-45"),
            ("manual", "upgrade-all"),
            ("expected_host", "host"),
            ("version = 1", "version = true"),
        ]:
            with self.subTest(before=before):
                self.invoke(
                    EXAMPLE.replace(before, after), "apply", "--dry-run", ok=False
                )
        self.invoke(HEADER, "check", ok=False)
        self.invoke(EXAMPLE.replace('"10.77.0.10"', "true"), "check", ok=False)
        self.invoke(
            "collection = true\n"
            + HEADER.split("[collection]")[0]
            + "[[subjects]]"
            + A,
            "check",
            ok=False,
        )

    def test_no_live_apply_or_private_routes_in_summary(self):
        self.assertIn("requires --dry-run", self.invoke(EXAMPLE, "apply", ok=False))
        text = self.invoke(EXAMPLE, "apply", "--dry-run")
        self.assertIn("via jump", text)
        self.assertIn("direct", text)
        for private in ("10.77.", "gateway", "machine-b", "workstation"):
            self.assertNotIn(private, text)
