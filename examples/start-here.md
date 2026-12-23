# From an idea to a decision

[Invoke the skill in your client](../README.md#1-install-the-skill).
Edit its starter rather than filling out a long form. Here is a complete
second message (in Copilot CLI you can prefix it with `/plan`):

```text
Plan only. Use devfleet-monitor with its bundled examples/site.example.toml.
My local server should show both hosts side by side. One already exports
metrics; on the other I can run the installer myself. I don't know whether
the jump host permits forwarding. Plan offline. Offer optional tools.
```

**Example exchange**

- Agent: Use the optional project planner, get installation help, or keep
  the short checklist? What is the spending limit?
- Operator: Short checklist. Stop at 200 credits for planning.
- Agent: Is the entire proposed subnet trusted? Should monitoring start at
  boot? Who verifies host keys and whether the jump permits forwarding?
- Operator: Yes. Login only. I will, before anything connects.

**Resulting plan summary:** Owner and approver: the operator. Local HTTPS
dashboard for the selected subnet, login required, generated certificate
verified on each client. No boot changes. Read-only access to A; human
handoff for B via the existing jump. No automatic package updates. The
example addresses are not permission to connect.

**Evidence:** Operator statements: A exports metrics, B's installer is
operator-run, the subnet is trusted, login-only startup, 200-credit cap.
Observations: none; no host was contacted. Assumptions: example names,
ports and addresses stand in for a private inventory. Unknowns: host keys,
A's exporter coverage, and the jump's trust and forwarding for B.

| Part | Status | Verified before any live step | Rollback |
| --- | --- | --- | --- |
| node-a | Observe only (`existing`) | Operator: host key and identity; then approved read-only checks of the loopback exporter and metrics | Remove only the server's forward and target; never the exporter |
| node-b | **Blocked:** jump trust and forwarding unknown | Operator: jump and B host keys, forwarding; independent review of the helper and signed package preview before the operator runs it | Operator restores only settings the helper owns |
| Server | Proposed; LAN access withheld | Operator: certificate on each client, login, firewall zone, allowed clients | Nothing installed; no action authorized |
| Plan | Offline preview | Reviewer: preview matches the plan; live checks marked **not run** | Nothing changed |

**Proposed changes, not observations:**

```text
+ two independent SSH forwards, private Prometheus and authenticated Grafana
= node-a: retain existing exporter, verify identity and required metrics
? node-b: review signed package transaction and operator-run helper first
! withhold LAN access until TLS, authentication and firewall checks pass
```

**Fictional budget:** The [worksheet](../docs/planning.md#credit-worksheet)
uses 120 AI credits for planning plus a 25% reserve: 150 against the 200
cap. Actual usage is unknown, not zero. Stop before the cap or any scope
change.

**Example pilot handoff:** No machines changed; nothing to roll back. Offline
preview only. Next decision: authorize only the named read-only checks for
node-a, keep node-b blocked, or keep the plan offline. An eventual live
handoff must distinguish observed data from simulated results.
