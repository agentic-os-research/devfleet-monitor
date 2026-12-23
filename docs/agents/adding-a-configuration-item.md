# Adding support for one configuration item

Use this for a new key, supported value, collector or platform. To add a
machine to an existing site, edit the **private inventory** instead; no
source change should be necessary.

## Start with a contract

Copy this prompt, replace the brackets, and keep the result in your session:

```text
Plan only: add support for [item] in [scope] to devfleet-monitor.
It solves [operator need]. Trace one comparable setting end to end.
Identify consumers, supported platforms, units, existing defaults, missing
evidence, and the smallest safe change. Propose tests and rollback. Show
the expected preview diff and credit limit before implementing. No access
to real machines, secrets, installed services or publication.
```

1. **Find the owner.** Is it a controller policy, a per-subject capability,
   a collection parameter, or a lab-only switch? Pick one canonical input.
   Record type, units, allowed values, default if omitted, interactions,
   support evidence and what happens when unsupported. Never turn a typo
   into a default. Escalate incompatible changes for a schema version and
   migration decision.
2. **Draw the change boundary.** List any new packages, privileges, network
   access, stored data and restart implications. Decide which choices need
   a fresh operator decision. Prefer references to owner-only credentials;
   do not accept secrets in TOML, CLI arguments or logs.
3. **Write a failing behavior test.** Use [the pilot tests](../../tests/test_pilot.py).
   Include absence, a valid override, both sides of a boundary, a wrong type
   and a conflicting setting. Check the *consumer's* output or effect, not
   just that parsing succeeds. A refusal must precede every side effect.
4. **Implement once.** Update `monitor`'s field contract and validation.
   Render from the normalized value. Check every consumer, not just the
   example. Keep output stable under subject reorder. Never edit generated
   units, a live Grafana dashboard or another user's installed copies.
5. **Make it discoverable.** Update [the example](../../examples/site.example.toml),
   [inventory reference](../planning.md#inventory-v1), skill questions,
   worked plan and release notes. Ask a new question only when the answer
   actually affects safety, cost or a user's requested behavior.
6. **Prove and report.** Run the [contributor checks](../../CONTRIBUTING.md).
   When a live consumer exists, test change, no-op reapply, drift refusal
   and revert on the isolated lab. Until then, label the scope **preview
   only**. Include the candidate revision and sanitized evidence.

## Worked trace: `collection.scrape_interval_seconds`

The operator wants faster charts without excessive scraping. The setting
belongs to collection, not SSH or the dashboard. In v1 the default is 30
seconds. Accept a positive integer strictly greater than the timeout. With
the default 10-second timeout, 11 is valid, 10 is invalid, and `true` is
not an integer setting. Omission must behave exactly like explicit `30`.

```toml
[collection]
scrape_interval_seconds = 15
scrape_timeout_seconds = 10
```

Replace the existing section in a private copy, then run:

```bash
./monitor check --inventory "$HOME/.config/devfleet-monitor/site.toml"
./monitor apply --dry-run --inventory "$HOME/.config/devfleet-monitor/site.toml" --format prometheus
```

Expect `global.scrape_interval` to change from `30s` to `15s`; the timeout,
target identity and tunnel ports must not change. Explain that this doubles
scrape frequency, not necessarily storage size. See `DEFAULTS`, `validate`,
`render` and `test_interval_defaults_override_and_boundary`.

**Live acceptance in the lab:** match the Grafana data source's
`timeInterval`, check rate windows and chart refresh, confirm the effective
Prometheus interval and fresh data on both hosts, and ensure no exporter
restart. Repeat unchanged, then restore `30` and verify previous history
remains. A successful renderer test alone proves none of this.

## When support is more than a key

| Kind | Additional evidence |
| --- | --- |
| New enum value | Existing values retain their behavior; unknowns fail; old inventories still render. |
| New collector | Verify availability, cost, label cardinality, privacy, missing-series behavior, exporter ownership and dashboard queries. No automatic privilege expansion. |
| New OS or runtime | Verify package provenance, service paths, firewall and mandatory access controls. Add a lab case and test the complete lifecycle before changing support claims. |

**Human review:** Can an operator tell what changes, decline it, see
failures, and undo it? Is every changed consumer covered? Send a concise
handoff: `item / supported scope / before -> after / approvals / evidence /
not run / rollback / cost versus budget`. Do not include site data.
