# Devfleet Monitor

Monitor Linux workstations and servers wherever SSH can reach them. Keep
the dashboard on your trusted LAN and the metrics ports off the network.

**Experimental, developed on Fedora 44 x86_64.** The skill helps you plan.
The separate `monitor` command previews and, with explicit approvals, applies
the plan. Before the rename to `devfleet-monitor`, the
[Fedora 44 acceptance run](ROADMAP.md#minimal-acceptance-lab) passed all
22 steps with two disposable guests and one local server.
Other distributions, releases, architectures and operating systems are
unproven. Contributions welcome.

## Try it with Copilot CLI

Review a complete checkout at a trusted revision. Install the **whole**
`devfleet-monitor` directory under `~/.copilot/skills/` (personal)
or `.github/skills/` (one project). A single `SKILL.md` URL omits the runner,
guides and examples. Do not overwrite an existing skill. For example, from
the root of a reviewed checkout, register a personal link:

```bash
skills="${COPILOT_HOME:-$HOME/.copilot}/skills"
mkdir -p "$skills" && ln -sT "$PWD" "$skills/devfleet-monitor"
copilot skill list --json
```

Check the active path, especially if there are duplicate names. A link
tracks edits to its source. Start a new session or use `/skills reload`.
Run `/devfleet-monitor`, then paste and customize the `/plan` starter
it gives you. See [a worked conversation](examples/start-here.md).
The companion planner is optional. Nothing is installed by invoking the skill.

## Try it without an agent

From the project root with Python 3.11+ (standard library only):

```bash
./monitor check --inventory examples/site.example.toml
./monitor apply --dry-run --inventory examples/site.example.toml
./monitor apply --dry-run --inventory examples/site.example.toml --format prometheus
```

No SSH, downloads, sudo, service changes or configuration writes. The last
command prints Prometheus configuration as JSON, a YAML-compatible format.
It is not a live target check. Use a private directory outside this checkout
for your own inventory. Labels appear on the dashboard; use neutral names.

```text
Trusted browser -> HTTPS Grafana -> private Prometheus
                                         |-- loopback -> SSH -> subject A
                                         `-- loopback -> SSH via jump -> subject B
```

Only Grafana should be accessible to approved clients. Each subject's Node
Exporter listens on loopback. SSH clients and a rootless Podman pod run on
the monitoring server. A failed scrape can mean an interrupted route, not
a powered-off machine. Prometheus has no backfill when the server sleeps.

## From preview to a working system

1. Make a private inventory and a dedicated SSH file. Follow the
   [subject guide](docs/subjects.md) to pin host identities and choose
   `existing`, `manual` or `assisted` separately for every machine. Only
   authorize machines you administer. Exporter updates are **not** an
   automatic part of installation.
2. Follow the [controller runbook](docs/controller.md) on the monitoring
   server. Review the package, certificate, port, service and firewall
   changes. Start privately and check one machine first. Do not copy
   example addresses into an actual firewall.
3. Confirm both the expected metrics and the dashboard's access controls.
   Keep monitoring credentials, TLS keys, local state and logs outside Git.
   Monitoring itself does not require Copilot or another model service.

Read the [decision guide and budget worksheet](docs/planning.md), [roadmap
and evidence gates](ROADMAP.md) and [contributor guide](CONTRIBUTING.md).

## Validate or extend it

The [disposable QEMU lab](docs/lab.md) uses your local Fedora 44 monitoring
server and two guest machines, not a third server VM. One guest also acts
as the jump host. This is an opt-in maintainer test, not a setup step for
users. It needs separate permission for the guests, isolated network,
test firewall rule and teardown. It is **not** run in public CI.

For agents and humans, [adding a configuration item](docs/agents/adding-a-configuration-item.md)
walks through a complete setting change. The [development roadmap](ROADMAP.md)
explains the evidence required to add a distribution or version.

## Development and review

GitHub Copilot CLI assisted with design, implementation, documentation,
tests and the Fedora lab. Separate AI sessions reviewed the code and
test evidence. Model identifiers are unlisted. AI review is not human
approval; no final human review of this snapshot has been recorded.

## License

Copyright (C) 2026 James Morris.

Devfleet Monitor is licensed under the [GNU General Public License](LICENSE),
version 3 only (**GPL-3.0-only**).

https://www.gnu.org/licenses/gpl-3.0.txt
