# Delivery and evidence

The recorded rehearsals and lab runs are historical. They do not verify the
current planning instructions, administrator handoffs or SSH route checks.
Revision IDs identify the original test inputs. A source-only snapshot
does not include their development history.

## Offline pilot

Skill, customizable planning prompt, short interview, optional companion
planning, credit worksheet, inventory checks and deterministic preview,
checked offline by a pinned promtool. No host changes.

### Rehearsal record

Revision `cd2b88adaa66665bbfa29e6a4bd45e3b555ec1c8`, synthetic sample only,
no host contact. Earlier, the coordinator ran fresh Copilot CLI discovery of
the complete skill directory in a temporary profile. An independent
rehearsal then traced the actual `SKILL.md` and sample as text. Neither was
a live slash-command chat, so neither proves an agent follows the skill.

| Case | Text-only outcome |
| --- | --- |
| Unknown jump trust | A stays observe-only; B blocked until jump trust and forwarding are verified. |
| Planner declined and absent | Short checklist, or a separately approved installation. |
| Budget | The planning estimate plus a 25% reserve stayed within the example cap. Actual usage was unknown. |
| Fedora 45 subject | Refused. |
| Starter; installed planner | Not recorded; planner absent. |

On `fcda15b5fa50530df1ce37d098bcbfdea6dc181f` the CLI prompt interface
returned an editable `/plan` starter and stopped. A fresh `--plan` run
loaded both requested skills; with the planner declined, another loaded
only this skill, kept A read-only, deferred unsupported B and asked for
missing decisions. These were synthetic CLI runs, not a recording of
the interactive terminal UI. The offline inventory and pinned Prometheus
parser checks passed, including maximum and one-past inputs. Results apply
only to that revision.

The first renamed distribution, `db8ac4b6659884831b17e5e8d55ca24a42f3d5c9`,
has the same tree as the separately tested `devfleet-monitor` export. In a
disposable profile Copilot CLI resolved one enabled copy. The CLI prompt
`/devfleet-monitor` returned an editable `/plan` starter and stopped. This
was not an interactive UI recording or a test of the full companion matrix.
The same export passed 84 unit tests, four pinned Prometheus checks and all
22 Fedora lab steps followed by teardown. Neither that result nor project
discovery qualifies another revision or client. Repeat the
[native cases](CONTRIBUTING.md#skill-rehearsal) and lab on the final package.

## Fedora 44 implementation

Revision `f8b67d4415d628013fb223a33926aa63fc5e79f0` added a private server
using rootless Podman Quadlets, pinned images, Prometheus and authenticated
Grafana. Its isolated export passed 52 unit tests and four offline promtool
checks, including parsing all 46 queries for two example subjects. The
Prometheus process interpreted `2GB` in the rendered file as 2 GiB.

Development checks also exercised noncontiguous loopback forwarding,
Grafana HTTPS, login, provisioning and health queries against two synthetic
endpoints. Two authorized Fedora 44 hosts confirmed read-only exporter
compatibility without transferring ownership. None of these checks alone
proves installation, update or restoration of settings on a clean host.

### What to borrow for an agent-assisted project

- Start with one small offline slice. Freeze a sample contract and a way to
  check it before dividing the work. Keep each file under one writer.
- Test real interfaces early. For example, DNF5 stored transactions label
  repository IDs differently from ordinary package queries. Use representative
  fixtures, then check the package manager itself on disposable machines.
- Tie a review to the exact candidate. Verify a disputed claim against
  the consumer (as with `2GB` above), not by counting reviewer votes.
- Keep a private record of decisions, evidence, costs, gaps and authority.
  Reforecast before a new stage and reserve credit for work still running.
  An approved plan is not an open-ended permission to act.

## Minimal acceptance lab

Use the local Fedora 44 machine as the monitoring server, with an isolated
test instance and browser. Run **exactly two QEMU Fedora 44 guests** on a
transient isolated libvirt network. Reach A directly and B through A. No
third VM, public listener, physical LAN bridge or real subject credentials.
Verify the Fedora image signature and digest, use per-guest overlays, NoCloud
seeds, host keys pinned before boot and signed packages on read-only media.

The [lab commands](docs/lab.md) are `./lab up`, `./lab verify` and
`./lab down`. Review the approval requirements and prerequisites first.
Only owned resources may be created and removed. Check two distinct
identities and real charts, HTTPS allowed from A and denied from B,
login required, loopback-only metrics, loss and
recovery of B without disrupting A, no-op reapply, history after restart,
drift refusal, an exporter-only canary update and cleanup. **Rollback here
means reverting the scrape interval and restoring managed settings and
service state on removal, not downgrading the exporter RPM.** Keep the
installed package. Archive redacted results by revision. Never run
privileged jobs on untrusted contributions.

**Historical live result: 22/22 passed, followed by successful teardown.** Tested code:
`537278ba9a15d7f19b12e1153aab87298d133961`. Fedora 44 x86_64 controller,
QEMU 10.2.2, libvirt 12.0.0, Podman 5.8.11, firewalld 2.4.4, enforcing
SELinux and two fresh Fedora Cloud Base Generic 44-1.7 guests. The
[verification protocol](docs/lab-verification.md) now requires digest-checked
files on both guests and a fresh update receipt. Those changes and
controller-only route replacement have not had live acceptance.

| Area | Observed result |
| --- | --- |
| Trust and installation | Signed image and RPM checks passed. Both wrong-key cases were refused. The historical harness performed the manual handoff on A and streamed the installation on B through A. Current code no longer exposes that privileged assisted path and requires an administrator handoff for both; rerun acceptance on the final revision. |
| Exposure and UI | A reached the authenticated HTTPS dashboard; B was denied. Metrics ports were not reachable from either guest. Firefox displayed all 26 panels with no blanks. |
| Recovery | Reapply preserved credentials and running services. B's tunnel interruption left A healthy. Changing the interval from 5 to 10 seconds and back preserved history. External file edits stopped reapply. |
| Update and removal | Only B upgraded from `node-exporter` 1.10.2-4 to 1.13.1-2. Repeat update was a no-op. Both guests, disk overlays, network, test instance and runtime/permanent test rule were removed. |

Earlier runs caught three issues the offline fixtures missed: a file-based
serial device could not open its log, a fresh guest's RPM keyring was empty,
and Prometheus could report a pre-restart scrape during an interval change.
The final run used a PTY, verified the packaged signing key after guest
import, and required post-restart samples. Failed runs were cleaned up
separately; none counted as a full pass.

This is one tested configuration, not a production guarantee. It does not
establish boot persistence after a controller reboot, interactive password
handling, arbitrary firewall policies or support for any other release.

## TODO: Multi-distribution development and validation

Reuse the two QEMU slots with a modest, rotating matrix of subjects:
Fedora 44 and 45, Debian 13, Ubuntu 24.04 LTS. Keep the controller fixed
initially; vary it separately. Add verified image manifests and per-platform
package and service adapters. Publish results per configuration, including
failures and untested cases. These are candidate rows, not support claims.
