# Lab verification (two guests, Fedora 44)

`hmos/lab_verify.py` is the acceptance check for the
[minimal acceptance lab](../ROADMAP.md#minimal-acceptance-lab).
The lab command owns the guests and their network. This module owns only the
checks and the controller-side cleanup. The historical 22-step pass and
teardown predate the staged-file and update checks below. They are **not**
acceptance of the current package.
The offline doubles in `tests/test_lab_verify.py` exercise the workflow.
A separate rootless container check exercised the real browser step using
two synthetic exporters, without a guest, external listener or firewall rule.

| Call | Made by | Result |
| --- | --- | --- |
| `verify(root)` | `lab verify --approve-lab` | `None` when every step passes, else `RuntimeError` |
| `remove(root)` | `lab down`, before it destroys the guests | `None` when nothing it created remains, else `RuntimeError` |

## Run directory

`root` is an absolute, private (0700) directory that you own. It holds these
files, written by the lab command and readable only by you:

- `site.toml` has `startup = "login"` and `certificate = "generate"`. The
  controller address is on an isolated bridge, and `allow_from` is guest A's
  address as a `/32`. It uses three distinct ports of 10000 or more, a 5 s
  scrape interval and a 3 s timeout. It has exactly two subjects, sorted.
  For each, label, `ssh_alias` and `expected_host` are all `node-a` or all
  `node-b`. `node-a` is `manual`; `node-b` is `assisted` via `node-a`.
- `aliases` is accepted by `subjects.ssh_config()`. Its keys and known hosts
  are inside `root`.
- `ssh.conf` is exactly `subjects.ssh_config(site, root/aliases)`. Every
  guest command uses `ssh -F root/ssh.conf`; no other SSH settings are read.
- `instance` contains the slug: `lab` plus at most nine lowercase letters
  or digits.

The verifier adds `verify.json` (its claim and phase) and `dashboard.png`.
Temporary files (`wrong-key/`, `browser/`, `site-interval.toml`,
`drift-backup`) are removed when their step ends, even on failure.

## Accepted steps

Each step prints `HMOS-LAB PASS STEP: detail` or `HMOS-LAB FAIL STEP: reason`.
The first failure stops the run. A full pass ends with
`HMOS-LAB OK 22 steps passed for hmos-SLUG`. All `monitor` calls use this
checkout's `monitor` by absolute path.

| Step | What must hold |
| --- | --- |
| `inputs` | Run directory, files, site shape, aliases, `ssh.conf` and slug as above. Not root. |
| `bridge` | The interface is a bridge that holds the controller address and has no default route. Both guests are on its network. |
| `fresh` | No state, unit file, loaded unit or Podman object exists for `hmos-SLUG`. Then `verify.json` is written, before any change. |
| `offline` | `monitor check` passes. `apply --dry-run` lists only new files. The Prometheus preview matches `site.toml`. Nothing is created. |
| `guests` | Identity, read-only `/mnt/hmos`, and `hmos.repo` as the only active `.repo` file: `fedora` from `file:///mnt/hmos/base`, `updates` from `file:///mnt/hmos/empty`, signature checks enabled, no network URL. Disabled originals are retained. No exporter is installed. |
| `wrong-key` | `monitor preview` refuses with `Host key verification failed`, using an isolated copy of the aliases where node-a, then node-b, has only the other guest's host key. |
| `handoff-a` | The first `monitor apply --publish` stops with node-a's handoff, whose digest matches `hmos/exporter.py`. It does not reach node-b. |
| `install-a` | The disposable lab administrator stages, verifies and runs the helper file for node-a's preview and apply. Then node-a is complete. |
| `existing` | `subjects.manage()` in `existing` mode accepts node-a and refuses node-b, which has no exporter. Neither guest's owner, package, settings or exporter invocation changes. |
| `preview-b` | `monitor preview` for node-b returns the administrator handoff. The disposable lab administrator runs the preview, which lists `node-exporter`; nothing is installed. |
| `apply` | `apply --publish` stops for node-b's handoff. After the disposable lab administrator runs the helper, the rerun reports both subjects `ok` and prints the LAN URL. |
| `health` | `monitor status` reports no problems. Through Grafana, both labels are up, report distinct expected node names and have the required series. No collector fails. |
| `listeners` | On the controller, the tunnels listen on `127.0.0.1` only, and Grafana on `127.0.0.1` and the lab address only. Ports 19090 and 9100 have no listener off loopback. |
| `endpoint` | On both URLs, TLS is pinned to the instance certificate. Health is ok, anonymous access gets 401 and admin sign-in works. |
| `lan` | From node-a, HTTPS works and its certificate fingerprint matches. node-b is denied. Neither guest reaches 19090, 9100, a tunnel port or the other guest's 9100. |
| `browser` | Headless Playwright Firefox, with a throwaway profile trusting only the instance certificate (`certutil -t C,,`), signs in. It shows every panel for both hosts, with no `No data`, `No target`, `None in range` or panel error. Requests to other origins are blocked and listed. |
| `reapply` | Another `apply` reports `0 file(s) changed; restarted: none`. Credentials, secret timestamps, unit invocations and guest exporters are unchanged. |
| `outage-b` | With only node-b's tunnel stopped, node-b goes down while node-a stays up, and `status` reports exactly that. After a start, node-b recovers. No other unit restarts. |
| `interval` | Scrape interval 10 s, then the same inventory reapplied, then 5 s again. Each change restarts only Prometheus and Grafana. Prometheus and the data source show the interval. A sample from before the change is still queryable. The pod, tunnels, credentials and exporters are unchanged. |
| `drift` | `prometheus.yml` is backed up, then edited. `apply` and `status` refuse it. The file is restored from the backup and `status` is ok. |
| `update-b` | `update-exporter` refuses node-a. On node-b only, switch `updates` to `file:///mnt/hmos/new`. For an upgrade and then a no-op, `--verify` must refuse before the handoff, then confirm that specific request after the administrator runs the staged preview and update. No controller reapply. The repeat must not restart the exporter. Node-a and its repository are untouched. |
| `remove` | `monitor remove` stops for node-a and then node-b handoffs. After both helper removals, the final rerun finishes. Units, pod, listeners and LAN access are gone, and both guests are released. |

Waits are bounded: 60 s for health and B's loss, 90 s for its recovery,
120 s for an interval change and for the dashboard. Each SSH command has a
timeout, and each `monitor` call allows at most 30 minutes.

## Safety rules

- No shell text comes from site data. Guest commands are fixed argument
  lists. Validated names and addresses are quoted with `shlex.join`, as in
  `subjects.py`. Only unprivileged read-only checks use Python on stdin.
- For each privileged guest operation, create `/root/hmos-SLUG` mode 0700
  (refuse if present), install `exporter.py` or `lab-guest.py` from the
  read-only medium as root:root mode 0644 and compare its SHA-256 with the
  reviewed checkout. Run only the matching file with `python3 -I`, empty
  stdin and the reviewed arguments. Remove only that file and the new
  directory on success or failure. Stop on a staging or cleanup failure.
- Lab-only privilege uses the disposable image's existing administrator
  policy for both subject handoffs and node-b's repository switch. The
  controller's firewall changes use separate host-side approval. No plain
  `sudo`, `-n` or `-S`, and no sudo policy is added.
- The admin password is read from its file only for API checks and the
  browser, which gets it on stdin. Failure excerpts are redacted and
  truncated.
- Controller changes use only exact `hmos-SLUG` names. Other instances,
  `~/.ssh`, global trust stores and firewalld rules that `monitor` does not
  own are never touched.

## Removal

`remove(root)` refuses when `hmos-SLUG` exists without a `verify.json` claim
for the same slug. It also refuses when the recorded manifest is for another
topology, records a path or firewall rule outside this instance, or a Podman
object carries another label. Otherwise it does the following:

1. Restores a `drift-backup` left by an interrupted run, if the manifest
   records its digest.
2. Unless the instance is already removed, runs the real `monitor remove`.
   This performs each guest's handoff once when asked, even after a failed
   `verify`.
3. Purges what `monitor remove` keeps: the labeled secrets and volumes, then
   `state.json`, the password, key and certificate, and their empty
   directories. Any other file in the state directory stops the purge
   before anything is deleted.

A second call finds nothing to remove and returns `None`. If `monitor
remove` cannot reach a guest, `remove` fails and the guests are kept.

## Recovery boundary

`interval` reverts a configuration change. `remove` checks the managed
services are released; the helper restores its settings backup and leaves
the installed package in place. `update-b` tests an upgrade and a no-op
repeat, **not a downgrade**. If the canary fails, stop expansion. Retain
the failure evidence and use `lab down` to discard the guest overlays.
Do not treat disposal of a test guest as package recovery on a real host.

## Interpreting the result

The tested policy rejected B's connection. A different policy might drop
packets instead. The check requires that B cannot connect; it does not
infer the cause solely from a timeout. The successful browser run does
not exercise the appearance of every possible panel error.

## Offline checks

```bash
python3 -B -m unittest tests.test_lab_verify -v
```

These tests prove only step order, markers, refusals and cleanup choices,
not real behaviour.
