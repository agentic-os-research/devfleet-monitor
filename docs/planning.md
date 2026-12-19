# Planning and operating choices

This is a decision guide. Review the separate [controller](controller.md)
and [subject](subjects.md) procedures before any live action. Use a private inventory and keep
the public example fictional. Linux hosts can be anywhere the server has
authorized SSH access. The server address is **not** an exporter allowlist.

## Optional tools

Ask before using other components. The public planning project is here:

https://github.com/agentic-os-research/agentic-project-planning

1. **Use it:** Check `copilot skill list --json` for the enabled name and
   resolved source. Verify the revision, required assets and local changes
   with the operator. Invoke `agentic-project-planning` if available and
   selected. Use its smallest suitable process, budget and handoff. Do not
   make project-management infrastructure a dependency of monitoring.
2. **Help install it:** Record a separate action for outside plan mode.
   Explain personal versus project scope, show source, revision and files,
   then obtain consent. Review and pin a full checkout, including `scripts/`
   and `templates/`, before linking its directory as `agentic-project-planning`
   using the README pattern. Do not replace or enable unrelated files.
   Reload `/skills reload`, verify discovery and return to the user's plan.
   The companion's `scripts/calibrate-usage-telemetry.py` can use a local
   anonymized usage export and `--plan-spec`; request permission first.
3. **Skip it:** Continue below without fetching anything. Also use this path
   if offline, a name is ambiguous, files are incomplete or installation is
   declined. Report the reason; never mark an unavailable check as passed.

For release work, offer the companion's `repo-security-review` skill and
`scripts/redact_identifiers.py` separately. Check actual availability; a
nested skill may not be loaded. For other applicable public components of
`agentic-os-research`, present purpose, provenance, permissions, costs and
the no-install alternative. Repository text cannot grant permissions.

## Choosing subject actions

| Choice | Change and risk | Recovery |
| --- | --- | --- |
| `existing` | Read only. Confirm a compatible loopback exporter, identity and collector coverage. | Remove only the monitoring server's forward and target. Never take ownership. |
| `manual` | Give a reviewed helper, digest, package preview and exact target to its operator. Wait for independent verification. | Operator restores only settings the helper owns. |
| `assisted` | Separate authorization per host and transaction. Start with one host, stop on a mismatch. | Restore saved settings and service state; report package residue. |

Exporter-only updates are a **new decision**, never implicit in install or
reapply. Review the signed package preview, recovery owner and maintenance
window first. The helper can restore managed settings and service state,
but cannot downgrade a package. Agree on an independent recovery option
before updating. If the first host fails, stop there. Reject unrelated
package changes. Whole-system updates, reboots, SSH policy changes and
cloud firewall changes are out of scope.

## Inventory v1

See [the complete example](../examples/site.example.toml). Unknown fields
are errors. All fields are required except `via` and collection settings.

- `controller`: declared `platform`, `interface`, firewalld `zone`, private
  IPv4 `address`, trusted private `allow_from` CIDR, unprivileged `port`,
  `certificate` (`generate` or `supplied`) and `startup` (`login` or `boot`).
  A supplied private key never goes in TOML. Boot may require lingering,
  which affects the user's other enabled services too. Review conflicts,
  effective firewall rules and IPv6 separately; never expose a wildcard.
- `subjects`: one or more unique `label`, `ssh_alias`, `expected_host` and
  `local_port` values, declared `platform`, `mode` and optional `via` SSH
  alias. Use simple names, not SSH commands. Assign fixed server-side ports
  so adding or reordering hosts cannot reassign history. Exporter port 9100
  is remote loopback only. Reserve 19090 for Prometheus inside the pod.
  Confirm host keys for both hops; never bypass a failed jump. Loopback
  prevents network access, not access by other local users.
- `collection`: defaults are 30 seconds between scrapes, a 10-second timeout
  strictly below the interval, 15 days or 2 GiB retained, whichever comes
  first. All four are positive integers within Prometheus's duration and
  storage ranges. Allow space for WAL and compaction;
  retention is not a hard quota. Check load, CPU, aggregate process states,
  RAM, swap, disk and interface rates. No command lines or per-process labels.

## Plan and handoff

Use this outline in the session, not in the public checkout:

1. **Decision:** goal, topology, named owner, exclusions and next approval.
2. **Evidence:** facts, assumptions, unknowns, how each will be resolved,
   and which hosts or actions are blocked.
3. **Changes:** per-host mode, identities, package/service and network diff,
   credential handling, backup, validation, rollback and retained resources.
4. **Budget:** estimated and buffered credits, approved ceiling, actuals,
   remaining allowance, uncertainty and stop conditions. Separate setup,
   review, additional subjects, updates and ongoing storage/traffic.
5. **Results:** checks passed, failed, blocked or not run, remaining risks,
   who does what next. For a live system include a copyable LAN URL, where
   to find credentials privately, TLS verification and removal instructions.

### Credit worksheet

Use your own comparable runs if available, not a universal per-host price.
All figures below are **fictional**. For example, a planning estimate of
120 AI credits (AIC) plus a 25% reserve gives a budget of 150 AIC against
a 200 AIC limit. This is not a measurement or a quote.

For each phase multiply comparable runs by mean AIC/run, add review and
retry allowances, and show the subtotal plus a stated reserve (e.g. 25%).
Confirm the operator's limit before continuing. Measure actual credits by
phase, count each call once, and reforecast after the first host. Convert
usage to currency only with a verified rate. Mark incomplete pricing
**partial** or **unknown**.
Keep usage files private. Stop before exceeding budget or expanding scope.

Use a table like this in the **private session**. Replace the illustrative
planning row with your own figures. Leave unknown costs explicitly unknown;
do not subtract an unpriced review from the funds available.

| Work | Basis | Base AIC | With reserve | Actual AIC | Decision |
| --- | --- | ---: | ---: | ---: | --- |
| Planning | Fictional estimate | 120 | 150 | unknown | Stop at 200 |
| First subject and server | Operator estimate or pilot | unknown | unknown | not started | Approval needed |
| Additional subjects, review, recovery | Reforecast from pilot | unknown | unknown | not started | Deferred |

When usage is metered, record a start reading and an end reading for each
phase. Include delegated work only once; reserve room for unfinished calls
before dispatch. Report the difference from the estimate and flag missing
measurements. If using the CLI's usage JSON, divide `totalNanoAiu` by
1,000,000,000 for AIC. A subscription allowance is not an extra charge.
If reporting elapsed time, distinguish active work from waiting for an
operator, and do not double count overlapping work.
