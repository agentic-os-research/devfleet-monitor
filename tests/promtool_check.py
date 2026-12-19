# SPDX-License-Identifier: GPL-3.0-only
"""Check rendered previews with the pinned Prometheus 3.17.0 promtool, offline.

Run from the repository root: python3 -B tests/promtool_check.py -v
Requires podman and the image already present; never pulls or uses a network.
"""

import json
import subprocess
import sys
import tomllib
import unittest

from test_pilot import EXAMPLE, MAXIMUM, ROOT

sys.path.insert(0, str(ROOT))

from hmos import dashboard

IMAGE = (
    "docker.io/prom/prometheus"
    "@sha256:a6f2ddb4d32d78318cb4b13444db5bc15121785be19b74599ae1067a9a20761c"
)
PROMTOOL = ["podman", "run", "--pull=never", "--rm", "--network=none", "-i"]
PROMTOOL += ["--entrypoint=/bin/promtool", IMAGE]


def run(command, text=""):
    result = subprocess.run(
        command, input=text, capture_output=True, text=True, timeout=60, check=False
    )
    return result.returncode, result.stdout + result.stderr


class Promtool(unittest.TestCase):
    def check(self, config):
        return run([*PROMTOOL, "check", "config", "/dev/stdin"], config)

    def render(self, inventory):
        command = [ROOT / "monitor", "apply", "--dry-run", "--format", "prometheus"]
        code, output = run([*command, "--inventory", "/dev/stdin"], inventory)
        self.assertEqual(code, 0, output)
        return output

    def test_image_is_prometheus_3_17_0(self):
        code, output = run([*PROMTOOL, "--version"])
        self.assertEqual(code, 0, output)
        self.assertIn("promtool, version 3.17.0 ", output)

    def test_rendered_example_and_largest_values_pass(self):
        for name, inventory in (("example", EXAMPLE), ("maximum", MAXIMUM)):
            with self.subTest(name):
                code, output = self.check(self.render(inventory))
                self.assertEqual(code, 0, output)
                self.assertIn("SUCCESS", output)

    def test_dashboard_queries_parse_after_grafana_substitution(self):
        panels = dashboard.board(tomllib.loads(EXAMPLE))["panels"]
        rules = []
        for panel in panels:
            for target in panel.get("targets", []):
                expr = (
                    target["expr"]
                    .replace("$__range", "6h")
                    .replace("$__interval", "30s")
                    .replace("$__rate_interval", "2m")
                )
                rules.append({"record": f"panel_{len(rules)}", "expr": expr})
        self.assertTrue(rules)
        config = {"groups": [{"name": "dashboard", "rules": rules}]}
        code, output = run(
            [*PROMTOOL, "check", "rules", "/dev/stdin"], json.dumps(config)
        )
        self.assertEqual(code, 0, output)

    def test_one_past_each_duration_and_size_guard_fails(self):
        # Matching limits also pin s, d and GB (2**30 bytes) to the inventory
        # units. The timeout guard is stricter: Prometheus allows timeout ==
        # interval. Ports and names are not limited by this parser.
        config = self.render(MAXIMUM)
        for largest, beyond, reason in (
            ("9223372036s", "9223372037s", "duration out of range"),
            ("106751d", "106752d", "duration out of range"),
            ("8589934591GB", "8589934592GB", "retention.size"),
        ):
            with self.subTest(beyond):
                self.assertIn(f'"{largest}"', config)
                code, output = self.check(config.replace(largest, beyond))
                self.assertEqual(code, 1, output)
                self.assertIn(reason, output)


if __name__ == "__main__":
    unittest.main()
