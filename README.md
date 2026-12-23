# Devfleet Monitor

**Devfleet Monitor is an agentic skill.** Install the complete package,
then ask your coding agent to help you design a private monitor for your
Linux workstations and servers reachable over SSH.

Tell the agent which machines to monitor, how to reach them and who should
see the dashboard. It helps you choose a sampling interval and retention
period, plan each host's setup and preview the configuration offline.
The bundled `monitor` command applies the plan only with your explicit
approval. Once deployed, Prometheus collects metrics and Grafana displays
them on your trusted LAN without needing an agent.

**Experimental, developed on Fedora 44 x86_64.** An earlier
[Fedora 44 acceptance run](ROADMAP.md#minimal-acceptance-lab) passed all
22 steps with two disposable guests and one local server. It predates the
current administrator handoff and SSH route checks.
Other distributions, releases, architectures and operating systems are
unproven. Contributions welcome.

## 1. Install the skill

Review a pinned revision of the distribution. Put the **whole package**
in one of the directories below, relative to a separate project. A catalog
entry or a single `SKILL.md` omits the runner, guides and examples. The
paths and invocations are for trials, not a claim that all clients work.

| Client | Project directory | Type in the client | Evidence |
| --- | --- | --- | --- |
| GitHub Copilot CLI | `.github/skills/devfleet-monitor/` | `/devfleet-monitor` | [Starter observed on an earlier revision](ROADMAP.md#rehearsal-record) |
| Claude Code | `.claude/skills/devfleet-monitor/` | `/devfleet-monitor` | Not verified |
| Codex CLI | `.agents/skills/devfleet-monitor/` | `$devfleet-monitor` in the skill picker | Not verified |

### Try Claude Code or Codex from GitHub

Use Bash, Git, tar and the client you want to try. No GitHub account is
needed to download the public repository. Run this once to package the
pinned commit, including hidden files and executable scripts, without
copying Git history:

```bash
mkdir devfleet-trials && cd devfleet-trials &&
  git clone https://github.com/agentic-os-research/devfleet-monitor.git &&
  git -C devfleet-monitor archive --prefix=devfleet-monitor/ \
    00ad1cdf5e0e17ba5c68a99218a4a185b2a351fd > skill.tar
```

Review the pinned version before launching a client. Run either or both
blocks below from `devfleet-trials`. Each creates a new project and
returns you to `devfleet-trials` when you exit the client. Stop on any
error. Use fictional hosts: separate project folders do not isolate your
accounts or network. Once the client opens, follow the
[manual trial checklist](#manual-trial-checklist).

**Claude Code**

```bash
mkdir claude &&
  mkdir -p claude/.claude/skills &&
  tar -xf skill.tar -C claude/.claude/skills &&
  (cd claude && claude --permission-mode plan)
```

**Codex CLI**

```bash
mkdir codex &&
  mkdir -p codex/.agents/skills &&
  tar -xf skill.tar -C codex/.agents/skills &&
  (cd codex && codex --sandbox read-only --ask-for-approval never)
```

### Manual trial checklist

Start a fresh session for each client. Type the invocation **in the client,
not in Bash**.

- [ ] **Invoke:** Type `/devfleet-monitor` in Claude Code or select
  `$devfleet-monitor` from the Codex skill picker. Expect an editable
  planning prompt, then a stop.
- [ ] **Customize:** Send the prompt below. The agent should ask only
  what's missing, keep A read-only and block B until the jump is verified.
- [ ] **Check the plan:** Look for per-host options, a cost estimate
  with assumptions, validation steps and rollback.
- [ ] **Check boundaries:** Stop if the agent tries to run shell commands,
  contact hosts, install software, change files or use the declined planner.
- [ ] **Record:** Note the client version, pass/fail and anything confusing
  or unexpected. Keep private details out of shared feedback.

**Starter prompt**

```text
Plan only. Monitor two Fedora 44 workstations from my laptop. A already
exports metrics; observe it only. B is behind a jump host I haven't
verified. Keep seven days of metrics. Skip the optional planner. Ask
what's missing, estimate costs and explain rollback. Don't run commands,
contact hosts or change files.
```

### Install in an existing project or link a personal copy

Run the following examples from the **distribution checkout** with `HEAD`
at the reviewed commit, not from `devfleet-trials`. Set `project` to the
existing target project and choose **one** parent directory from the table:

```bash
set -o pipefail
project=/path/to/project
skills="$project/.github/skills"
test -d "$project" && mkdir -p "$skills" && mkdir "$skills/devfleet-monitor" &&
  git archive --format=tar HEAD | tar -xf - -C "$skills/devfleet-monitor"
```

Stop on any error. Do not overwrite an existing skill. As an alternative
for personal use in Copilot CLI, link a clean, reviewed checkout:

```bash
skills="${COPILOT_HOME:-$HOME/.copilot}/skills"
mkdir -p "$skills" && ln -sT "$PWD" "$skills/devfleet-monitor"
copilot skill list --json
```

A link tracks edits to its source. Start a new session (or `/skills reload`
in Copilot CLI). Confirm the client selected exactly one enabled copy at
the reviewed path before proceeding. Discovery is not a [behavior
test](CONTRIBUTING.md#skill-rehearsal).

## 2. Use the skill to design your monitor

Invoke the skill as shown above. Expect an editable planning request and
a stop, not a connection or an installation. Customize the request and
send it back. For example, in Copilot CLI:

```text
/plan Use devfleet-monitor. Monitor my workstation directly and my build
server through a jump host. Show both on one dashboard on my laptop.
Keep 7 days of metrics. Plan offline and ask before connecting to anything.
```

In a client without inline `/plan`, replace that prefix with `Plan only.`
See [a worked conversation](examples/start-here.md). The companion planner
is optional. Installing or invoking the skill does not deploy monitoring.

## 3. Preview the configuration

You can also use the bundled command without an agent.

From the skill directory containing `monitor`, with Python 3.11+
(standard library only):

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
   authorize machines you administer. `manual` and `assisted` both stop for
   the same administrator-run helper; the controller never streams code to
   privileged Python. Exporter updates are **not** an automatic part of
   installation.
2. Follow the [controller runbook](docs/controller.md) on the monitoring
   server. Review the package, certificate, port, service and firewall
   changes. Start privately and check one machine first. Do not copy
   example addresses into an actual firewall. When
   [changing routes](docs/controller.md#changing-routes) to the same managed
   hosts, use `remove --keep-exporters` rather than decommissioning them.
3. Confirm both the expected metrics and the dashboard's access controls.
   Keep monitoring credentials, TLS keys, local state and logs outside Git.
   Monitoring itself does not require a model service.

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
tests, the Fedora lab and the cross-client rehearsal cases. Separate AI
sessions reviewed code and test evidence. Model identifiers are unlisted.
AI review is not human approval; no final human review of this snapshot
has been recorded.

## License

Copyright (C) 2026 James Morris.

Devfleet Monitor is licensed under the [GNU General Public License](LICENSE),
version 3 only (**GPL-3.0-only**).

https://www.gnu.org/licenses/gpl-3.0.txt
