# Devfleet Monitor

**Devfleet Monitor is an agentic skill for Copilot CLI.** Install the skill,
then use it to build your own private monitor for Linux workstations and
servers reachable over SSH.

Tell Copilot which machines to monitor, how to reach them and who should
see the dashboard. It helps you choose a sampling interval and retention
period, plan each host's setup and preview the configuration offline.
The bundled `monitor` command applies the plan only with your explicit
approval. Once deployed, Prometheus collects metrics and Grafana displays
them on your trusted LAN without needing Copilot.

**Experimental, developed on Fedora 44 x86_64.** Before the rename to `devfleet-monitor`, the
[Fedora 44 acceptance run](ROADMAP.md#minimal-acceptance-lab) passed all
22 steps with two disposable guests and one local server.
Other distributions, releases, architectures and operating systems are
unproven. Contributions welcome.

## 1. Install the skill in Copilot CLI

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

## 2. Use the skill to design your monitor

Run `/devfleet-monitor`. It returns an editable `/plan` prompt and stops.
Customize the prompt and send it back. For example:

```text
/plan Use devfleet-monitor. Monitor my workstation directly and my build
server through a jump host. Show both on one dashboard on my laptop.
Keep 7 days of metrics. Plan offline and ask before connecting to anything.
```

See [a worked conversation](examples/start-here.md). The companion planner
is optional. Installing or invoking the skill does not deploy monitoring.

## 3. Preview the configuration

You can also use the bundled command without an agent.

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

## 4. Review and deploy your monitor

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
