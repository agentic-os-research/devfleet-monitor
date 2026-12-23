# Subjects: SSH access and the exporter helper

Operator and developer reference for the subject side of the Fedora 44
x86_64 runner. Other platforms are unproven. See the
[validation record](../ROADMAP.md) for the limits of the available evidence.

| Module | Role |
| --- | --- |
| `hmos/subjects.py` | Validates the alias file, renders SSH client configuration and runs one subject action through `manage()`. |
| `hmos/exporter.py` | Standalone single-file helper. It runs on the subject with Python 3.11+ and the standard library only. |

## SSH alias file

The operator writes and owns one explicit alias file outside the checkout.
This is not an `ssh_config` file. It is a small, strict subset. The runner
never reads `~/.ssh/config`, `/etc/ssh/ssh_config` or an agent.

For the [example inventory](../examples/site.example.toml), replace the
documentation addresses, user and paths below. `HostKeyAlias` is the
name under which the operator verified and stored that machine's public
host key, not a way to skip verification.

```text
Host workstation
  HostName 192.0.2.11
  User monitor
  IdentityFile /home/operator/.config/devfleet-monitor/id_ed25519
  HostKeyAlias machine-a
  UserKnownHostsFile /home/operator/.config/devfleet-monitor/known_hosts

Host gateway
  HostName 192.0.2.10
  Port 22
  User monitor
  IdentityFile /home/operator/.config/devfleet-monitor/id_ed25519
  HostKeyAlias gateway
  UserKnownHostsFile /home/operator/.config/devfleet-monitor/known_hosts

Host builder
  HostName fd00::b
  User monitor
  IdentityFile /home/operator/.config/devfleet-monitor/id_ed25519
  HostKeyAlias machine-b
  UserKnownHostsFile /home/operator/.config/devfleet-monitor/known_hosts
```

- The file must be a regular file you own, not a link and not writable by
  group or others. It must be ASCII with Unix newlines, end with a newline
  and not exceed 64 KiB.
- Comments occupy whole lines. Each other line is `Host ALIAS` or
  `Keyword value`, separated by spaces. `=`, quotes, trailing comments,
  patterns and repeated keywords are rejected.
- Allowed keywords: `HostName`, `Port` (optional, default 22), `User`,
  `IdentityFile`, `HostKeyAlias` and `UserKnownHostsFile`. Everything else
  is an error, including `ProxyJump`, `ProxyCommand`, `Include`, `Match`
  and any forwarding.
- Aliases and `HostKeyAlias` are simple names. Aliases must match the
  inventory spelling exactly. `HostName` is a DNS name or IP literal.
  It cannot start with `-`.
- Paths are absolute. They cannot contain `.` or `..` components, `~`, `%`,
  `$`, spaces or quotes. The identity file must be yours and private
  (`0600`). The known-hosts file must be yours and not writable by others.
  Both must be regular files. Record host keys from a trusted console;
  the runner never accepts a new key.

Jumps come **only** from the inventory's `via`. A jump alias needs its own
`Host` block and can also be a subject. Routes that loop are rejected.
Aliases that no subject uses are ignored.

`subjects.ssh_config(site, source)` returns the complete text for
`ssh -F GENERATED`. The controller writes it privately and passes its
absolute path to `manage()`. Each used alias receives its own values and
`ProxyJump none` or its inventory jump. A final `Host *` block enforces the
following for both hops and for any unlisted name:

- strict host keys with no global or default known-hosts files;
- key authentication only, with no agent, password or keyboard prompts;
- no agent or X11 forwarding;
- no `ControlPath`, local commands, escape character, TTY or tunnel device;
- `ExitOnForwardFailure`;
- bounded connect and keep-alive timeouts.

The generated file defines no forwards, and it does not set
`ClearAllForwardings`. Therefore the controller's single `-L` is the only
forward. With `-F`, Fedora's crypto-policy include is not read and
OpenSSH's compiled-in algorithms apply. For a jump, OpenSSH passes the same
`-F` file to the inner connection.

## `manage(node, config, instance, action)`

- `node`: one validated inventory subject.
- `config`: the absolute generated file.
- `instance`: a slug without `/`. The helper records it as the owner.
- `action`: `apply`, `remove` or `update-exporter`. The controller passes
  a request ID for an exporter update. There is also an
  optional `preview`: for an `assisted` subject it returns the administrator
  handoff for printing the package transaction without changing packages.

Errors are `ValueError`, `OSError`, `RuntimeError` or subprocess errors.
`HandoffRequired` is a `RuntimeError` that contains the operator's
instructions. The function never exits the process.

Every call first runs the helper's read-only `check` over SSH as the login
user. A mismatch stops before any change.

- **Platform:** Fedora 44, x86_64, enforcing SELinux.
- **Identity:** an expected FQDN must equal the node name. A short name must
  equal the node name or its first label. Matching ignores case. The same
  rule applies to the exporter's `node_uname_info`.
- **Completion:** `apply` counts as done only when all of these hold:
  - the instance owns the state, which is `active`;
  - the settings are unchanged;
  - the unit is active and enabled;
  - the owned `node-exporter` RPM is installed;
  - every listener is loopback;
  - the identity matches;
  - exactly the expected collectors succeed.
- **Metrics:** fetched from loopback with no proxy and no redirects.
- **SSH result:** a nonzero exit is a failure even when the output contains
  an `ok` marker.

| Mode | `apply` | `remove` | `update-exporter` |
| --- | --- | --- | --- |
| `existing` | Read-only check of a loopback-only exporter, identity and required collectors; reports missing collectors. | No contact; the controller drops only its forward and target. | Refused (`ValueError`). |
| `manual` | Return if already complete. Otherwise raise `HandoffRequired`. | Return when the helper no longer records ownership. Otherwise hand off. | Administrator runs and verifies locally; no controller update command for this mode. |
| `assisted` | Return if already complete. Otherwise use the same administrator handoff as `manual`. | Return when ownership is gone; otherwise hand off. | Hand off one request, then run `update-exporter --verify` for that label. |

For a route change to the same managed hosts, use
[`remove --keep-exporters`](controller.md#changing-routes). That path does
not call `manage()` on any subject. Plain removal releases ownership and
leaves the installed package behind.

Privileged streaming is deliberately disabled. A sudoers entry for this
shape would authorize arbitrary Python supplied on stdin, not only the
reviewed helper:

```text
sudo -A -- /usr/bin/python3 -I - ACTION EXPECTED_HOST INSTANCE
```

Do not create that rule, even with fixed arguments. The controller uses SSH
only for the unprivileged read-only check, then raises `HandoffRequired`.
The administrator stages the reviewed helper in a root-owned directory,
checks its digest and runs it locally as described below. The runner never
adds sudo policy.

**Manual handoff.** The handoff message contains the helper's current
SHA-256 digest:

```text
Copy hmos/exporter.py from the reviewed checkout to MACHINE as exporter.py.
sudo -A mkdir -m 0700 /root/hmos-INSTANCE      # stop if it already exists
sudo -A install -o root -g root -m 0644 exporter.py /root/hmos-INSTANCE/exporter.py
sudo -A sha256sum /root/hmos-INSTANCE/exporter.py    # must match the digest
sudo -A python3 -I /root/hmos-INSTANCE/exporter.py preview MACHINE INSTANCE
sudo -A python3 -I /root/hmos-INSTANCE/exporter.py ACTION MACHINE INSTANCE
sudo -A rm /root/hmos-INSTANCE/exporter.py && sudo -A rmdir /root/hmos-INSTANCE
```

- `mkdir` fails on an existing directory, so files in `/root` that the
  helper does not own are never overwritten.
- Without an askpass helper, run the same commands without `sudo -A` in an
  existing root shell. Never add a sudo rule for this.
- When run as root from a file, the helper refuses a file or directory that
  is not root-owned or is writable by others.
- Omit the preview for removal. For a controller-requested update append
  the supplied request ID after `INSTANCE` on the **update command only**.
  Keep that ID for retries of this handoff only. Use a new request for
  another update.

**Controller-requested updates** always hand off. The administrator runs
the checked file, then the operator follows the
[single-host verification procedure](controller.md#updating-one-exporter).
Do not use `apply` to confirm an update.

Remote helper output is capped at 1 MiB per stream. Control characters are
escaped before display, malformed JSON is refused and `ok` must be a JSON
boolean.

## Helper contract

```text
python3 -I exporter.py check|preview|apply|remove EXPECTED_HOST INSTANCE
python3 -I exporter.py update-exporter EXPECTED_HOST INSTANCE [REQUEST]
```

- `check` is read-only and needs no root. The other actions need root.
- The last stdout line is `HMOS-RESULT {json}` with `ok`, `message` and the
  status fields.
- Exit statuses: 0 done, 2 usage, 3 refused before an unsafe change,
  1 other failure.
- State is kept in `/var/lib/host-metrics-over-ssh`: `state.json` (0644),
  `lock` (0600) and `private/` (0700) for backups and stored transactions.
- A requested update records the 32-hex-digit request ID, installed
  package version and change result only after verifying the running
  exporter. `check` returns this receipt. The ID correlates the handoff;
  it is neither a credential nor proof against a dishonest subject.
- If the reply was lost, try controller verification first. Repeating the
  latest completed request rechecks the installation and running exporter,
  then returns the original result without starting a new transaction or
  restarting the service. Only the latest receipt is kept. Do not replay
  old instructions after another handoff or cancellation.
- Runs are serialized with a lock. The helper never sources text from
  the site.

**Signing prerequisite.** On a fresh Fedora Cloud installation, the release
key can be on disk but absent from `rpmkeys --list`. DNF5's stored
transaction cannot prompt to import that key from the original repository.
Have the subject administrator verify and trust the packaged release key
before installing. Do not disable signature checks. The lab prepares its
own guests; the deployment helper never changes a real subject's keyring.

**Install (`apply`).** If the package or
`/etc/default/prometheus-node-exporter` already exists without helper
state, the helper refuses. Use mode `existing` for that host. Otherwise the
helper runs:

```text
dnf5 -y --repo=fedora --repo=updates --setopt=gpgcheck=1 \
  --setopt=localpkg_gpgcheck=1 --setopt=install_weak_deps=False \
  install --store=PRIVATE_DIR node-exporter
```

with umask 022 only for DNF. A nonzero exit is a failure. A run that stores
no `transaction.json` counts as "no change" only when DNF prints
`Nothing to do`. Then the helper checks `transaction.json`:

- Each package entry must have `repo_id` exactly `@stored_transaction(fedora)`
  or `@stored_transaction(updates)`, and `package_path` exactly
  `./packages/NEVRA.rpm`.
- Allowed: one `Install`/`User` entry for `node-exporter` and at most five
  `Install`/`Dependency` entries.
- Refused: other actions (including `Downgrade`, `Reinstall`, `Remove` and
  `Reason Change`), unrelated packages, groups, environments, modules and
  unknown top-level keys.

The verified list goes to stderr. Then the helper runs
`dnf5 replay PRIVATE_DIR` with the same options. A stored transaction that
cannot be deleted is an error, not ignored.

**Configure before first start.** The helper checks the packaged unit:

- the fragment is in `/usr/lib/systemd/system`;
- only generic vendor `service.d` drop-ins are present;
- `User=prometheus`;
- `EnvironmentFile=/etc/default/prometheus-node-exporter`;
- `ExecStart=/usr/bin/prometheus-node-exporter $ARGS`;
- the files are root-owned and not writable by others;
- the binary belongs to the RPM;
- every flag appears in `--help`.

The original settings may contain only an empty `ARGS`. The helper backs
them up privately and writes this setting atomically. Then it runs
`restorecon`:

```text
ARGS='--web.listen-address=127.0.0.1:9100 --web.disable-exporter-metrics
      --collector.disable-defaults --collector.{loadavg,cpu,stat,processes,
      meminfo,netdev,netstat,sockstat,filesystem,uname}
      --collector.netdev.device-exclude=^(lo|veth.*|tap.*|tun.*|vnet.*|virbr.*|docker.*|br-.*|cni.*|podman.*)$'
```

The setting is one line in the file. Only then does the helper run
`systemctl enable --now`. It verifies all of the following:

- the main process runs as `prometheus`;
- every port 9100 listener is loopback;
- `node_uname_info` reports the expected host;
- exactly these collectors succeed;
- no `lo` interface series appear.

No process names are collected.

**Repeat, drift and interruption.** An unchanged `apply` writes, restarts
and installs nothing. A newer helper's settings replace only the content
the helper itself wrote, followed by one restart. If the settings were
edited, or the unit was stopped or disabled outside the helper, the helper
refuses. Progress is recorded in `state.json` as `installing`, `installed`,
`configured`, `active` or `updating`. A rerun resumes. A package that
appeared during the helper's own interrupted install is adopted without
a second transaction.

**`remove`.** This action withdraws only owned changes. It stops and
disables the service unless it was running or enabled before the helper
changed it. It restores the original settings and deletes the backups and
state. The RPM stays installed and is reported as residue. The
state directory and lock file also remain. The helper refuses in these
cases:

- the settings or backup were edited outside the helper;
- `private/` contains anything besides the helper's backup, temporary file
  or stored transaction. The helper never deletes that directory wholesale.

**`update-exporter`.** This works only on an installation that this
instance owns, is complete and has unchanged settings. The helper uses the
same signed `upgrade --store` preview. It accepts exactly one stored
`Upgrade`/`User` entry for the owned package. The only other allowed entry
is the `Replaced` older version, with `repo_id` `@System` and no package
path. New dependencies are refused. It runs `replay` with the same guards, checks the
unit again, restarts once and verifies. With no newer package it records
completion without changing the package or restarting the service.
There are no general or automatic OS upgrades. Canary one host,
using the lab media's earlier and newer RPMs. If an update fails, do not
proceed to another host. The operator must review the package and service
state before resuming. Removal restores managed settings and service
state only; **it does not downgrade or uninstall the RPM**.

## Evidence limits

The [Fedora 44 lab](../ROADMAP.md#minimal-acceptance-lab) exercised signed
installation, verification through a jump, an exporter-only upgrade, a
no-op repeat and removal with SELinux enforcing on an **earlier** revision.
It did not validate the current staged-file handoffs on both guests,
request-specific verification or interactive password handling. The
[current lab procedure](lab-verification.md) requires a fresh run.
