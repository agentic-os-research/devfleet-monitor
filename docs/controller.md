# Controller reference (Fedora 44)

The live controller runs one monitoring **instance** in your own account:
a rootless Podman pod with Prometheus and Grafana, and one supervised SSH
tunnel per subject. Consult the [validation record](../ROADMAP.md) before
using live commands. Start with a disposable test instance.

Nothing in `check` or `apply --dry-run` contacts a host, opens your SSH
settings, pulls an image, uses sudo or writes a file.

## Commands

```text
monitor check           --inventory SITE
monitor apply --dry-run --inventory SITE [--format summary|prometheus] [--instance SLUG]
monitor apply           --inventory SITE --instance SLUG --ssh-config ALIASES \
                        --approve-server --approve-host LABEL [--approve-host LABEL ...] \
                        [--publish] [--allow-linger] [--cert-file CERT --key-file KEY]
monitor status          --inventory SITE --instance SLUG --ssh-config ALIASES
monitor preview         --inventory SITE --instance SLUG --ssh-config ALIASES \
                        --approve-host LABEL
monitor update-exporter --inventory SITE --instance SLUG --ssh-config ALIASES \
                        --approve-server --approve-host LABEL [--verify|--cancel]
monitor remove          --inventory SITE --instance SLUG --ssh-config ALIASES \
                        --approve-server --approve-host LABEL [...] [--allow-linger] \
                        [--keep-exporters]
```

| Flag | Meaning |
| --- | --- |
| `--instance SLUG` | 1-12 lowercase letters or digits, starting with a letter; `project` is reserved. Names every resource `hmos-SLUG...`. Use a new slug for a test instance. |
| `--ssh-config FILE` | Your dedicated alias file (see [subjects](subjects.md)). Read only by live actions; never `~/.ssh/config`, never in a dry run. |
| `--approve-server` | Permits changes in your account on this machine. Required by `apply`, `update-exporter` and `remove`. |
| `--approve-host LABEL` | Repeat once per subject: exactly every inventory label for `apply` and `remove`; exactly one `assisted` subject for `preview` and `update-exporter`. |
| `--keep-exporters` | `remove` only. Take down the controller without contacting subjects or giving up managed exporters. Use for [route changes](#changing-routes). |
| `--verify`, `--cancel` | `update-exporter` only. Verify one pending handoff or cancel its local record, never both. |
| `--publish` | Allow the inventory's `allow_from` clients to reach Grafana on `address:port`, only once every subject is healthy. Without it, `apply` keeps (or returns) Grafana to loopback only, withdrawing an earlier rule first. |
| `--allow-linger` | Needed when `startup = "boot"` and lingering is off; also lets `remove` turn off lingering that this instance turned on. Ignored for `login`. |
| `--cert-file`, `--key-file` | Required together when `certificate = "supplied"`, refused otherwise. Both must be regular files owned by the controller user; the certificate must not be writable by other accounts and the private key must be owner-only. |
| `--dry-run`, `--format` | Offline preview. With `--instance`, also lists the instance's files as `+` new, `~` changed, `=` unchanged or `!` unmanaged (apply would refuse). |

`preview` connects to one approved `assisted` subject using a temporary
0600 copy of the generated SSH settings, verifies identity read-only and
returns the administrator handoff for a privileged DNF5 preview. The
controller never streams privileged Python. The administrator-run preview
can populate caches and helper state but does not install packages or start
services. It shows the transaction at that point, not a reservation of the
package versions. Review again if the repositories or installed packages
change. `apply --dry-run` stays offline.

Exit status: `0` success for the requested action; `1` refused, failed,
unhealthy subject or a pending human handoff; `2` usage or inventory error.
Errors name the conflicting file, unit, object, port or policy.

## Updating one exporter

1. Review the signed preview and obtain separate update approval for one
   `assisted` subject. Run `update-exporter` with that label. It records
   a pending request, prints the [administrator handoff](subjects.md#helper-contract)
   and exits 1. Keep the request ID in the helper command.
2. After the administrator completes the handoff, rerun the **same**
   `update-exporter` command with `--verify`. It checks that subject's
   ownership, health, request ID and installed version, then waits for a
   fresh scrape. It distinguishes an upgrade from a verified no-op. It does
   not reconfigure the controller, contact other subjects or change LAN access.
3. If verification fails, review the host and retry `--verify`. An old
   receipt or a healthy exporter alone is not confirmation. If abandoning
   the request, use the same command with `--cancel`. This clears only the
   local record; it neither contacts the host nor undoes a package change.

`status` reports pending updates. While one is pending, `apply` refuses
before changing anything. Do not use `apply` for update verification.

## What a live action needs

- Fedora 44 x86_64 controller, run as the unprivileged owner (not root).
- `podman`, `systemctl --user`, `ssh`, `openssl` and `loginctl`; with
  `--publish` also running firewalld, `ip` and `sudo` with an askpass helper
  (`SUDO_ASKPASS`). The only privileged commands are `sudo -A firewall-cmd`
  calls: every firewalld read during `apply` and `status` (even runtime
  reads can need authorization) and the one rich rule.
- Both images already present. The controller never pulls; fetching them
  is a separate, approved network action:

  ```bash
  podman pull docker.io/prom/prometheus@sha256:a6f2ddb4d32d78318cb4b13444db5bc15121785be19b74599ae1067a9a20761c
  podman pull docker.io/grafana/grafana@sha256:0dcf4655bb133fe9f477dadc16c89b28d3da234b4598221ea693c391ac0d68b2
  ```

## Resources owned by an instance

Devfleet Monitor keeps the original `host-metrics-over-ssh` state paths,
Podman ownership label and `hmos-` resource names. Keep existing key and
inventory paths. Do not edit the old name in generated SSH or exporter
settings: their checksums include the headers.

For an existing instance, the first approved `apply` after the rename
updates the dashboard and unit descriptions and restarts the monitoring
pod and SSH tunnels. Review the file changes with `apply --dry-run` and
the existing `--instance` first.

| Resource | Where |
| --- | --- |
| Private state, mode 0700 | `~/.local/state/host-metrics-over-ssh/SLUG/` |
| Manifest (journal, hashes, original state) | `.../SLUG/state.json` |
| Generated SSH settings, 0600 | `.../SLUG/ssh_config` |
| Admin password, TLS key (0600, in 0700 `secrets/`) | `.../SLUG/secrets/grafana-admin-password`, `tls.key` |
| Mounted read-only copies (0644 files, 0755 directories) | `.../SLUG/prometheus/`, `.../SLUG/grafana/` (provisioning), `.../SLUG/tls/cert.pem` |
| Quadlets, 0600 | `~/.config/containers/systemd/hmos-SLUG.pod`, `hmos-SLUG-prometheus.container`, `hmos-SLUG-grafana.container` |
| Tunnel units, 0600 | `~/.config/systemd/user/hmos-SLUG-tunnel-LABEL.service` |
| Services | `hmos-SLUG-pod`, `hmos-SLUG-prometheus`, `hmos-SLUG-grafana`, `hmos-SLUG-tunnel-LABEL` |
| Podman objects, labeled `io.github.host-metrics-over-ssh.instance=SLUG` | pod `hmos-SLUG`; volumes `hmos-SLUG-prometheus`, `hmos-SLUG-grafana`; secrets `hmos-SLUG-admin`, `hmos-SLUG-tls-key` |
| Lock serializing all changes | `~/.local/state/host-metrics-over-ssh/.lock` |

The pod uses `Network=pasta:-T,PORTS`, forwarding only the subjects'
`local_port` values (contiguous ports become one range) to host loopback,
and publishes `127.0.0.1:port`, plus `address:port` when published.
Prometheus listens on `127.0.0.1:19090` inside the pod only. Each tunnel
runs `/usr/bin/ssh -NT -F .../ssh_config -o BatchMode=yes -o
ExitOnForwardFailure=yes -L 127.0.0.1:LOCAL_PORT:127.0.0.1:9100 ALIAS`,
restarting with back-off up to five minutes, with no alternative route.

## Apply, in order

1. Refuse before changes: unsupported platform, held lock, interrupted
   removal, pending update, changed topology or SSH route, missing linger
   approval, missing tools or images, invalid supplied certificate, any
   existing file at an owned path without a matching recorded hash, a
   same-named Podman object, unit or
   unit-specific drop-in not owned by this instance, a port held by another
   process and, with `--publish`, any firewall conflict (below).
2. Record the phase and intended SSH configuration hash together, then
   withdraw the LAN rule if not publishing.
3. Install the SSH settings and run the subject side one host at a time.
   A `manual` or incomplete `assisted` subject's handoff, or an identity or
   exporter failure, stops the run before any later subject and before the
   stack is launched. After the operator runs the helper, rerun `apply`: it
   verifies and continues.
4. Write changed files only; generate or copy credentials; create missing
   secrets and volumes; enable lingering if approved and needed.
5. `daemon-reload` only if a unit changed; restart only units whose inputs
   changed; start everything.
6. Verify the loopback endpoint: TLS against the instance certificate,
   Grafana health, anonymous access refused, admin sign-in, a `Secure`
   session cookie, the dashboard and the data source. Then each subject:
   `up`, sample age at most two intervals plus the timeout (and a fresh
   scrape per host after a restart, not just replayed history),
   `node_uname_info` nodename equal to `expected_host`, no failing
   collector and the load, CPU, memory, filesystem and network series.
7. With `--publish`, only if every subject passed step 6 and the queries
   themselves succeeded: verify the LAN endpoint (TLS, health, anonymous
   refusal), then add one runtime and one permanent rule:
   `rule family="ipv4" source address="ALLOW_FROM" destination address="ADDRESS" port port="PORT" protocol="tcp" accept`.
   Otherwise no rule is added, `apply` exits 1 and you rerun it later; a
   rule from an earlier healthy run stays until `apply` without
   `--publish` or `remove` withdraws it.

A failed tunnel never stops the other tunnels. Checks that send the admin
password never follow HTTP redirects.

## Changing routes

Reapplying an unchanged inventory changes nothing and restarts nothing.
Changing only `[collection]` rewrites the Prometheus configuration and the
data source and restarts those two containers. Changing anything else
(subjects, aliases, ports, address, zone, certificate mode, startup) is a
topology change. Keep the old inventory **and** alias file. If the generated
SSH settings change, even under the same alias, `status` reports the change
and `apply` and update verification refuse it.

For a new route to the **same managed hosts**:

1. Finish any pending update. With the old inventory, alias file and all
   usual approvals, run `remove --keep-exporters`. The dashboard and
   tunnels stop and LAN access is withdrawn. Exporters, subject ownership,
   history and credentials survive. **Plain `remove` is for decommissioning.**
2. Verify the new route and host keys independently. Reapply the same
   instance with the new inventory and aliases, with fresh approvals and
   `--publish` only if LAN access is still intended. Managed labels,
   expected hosts, platforms and modes must match the retained set.
3. To abandon the change, reapply the original configuration. If a new
   `apply` already started, first finish it or use `remove --keep-exporters`
   with its recorded inputs. To decommission retained exporters, reapply
   before doing a full removal.

After interruption, retry with the same inputs and removal choice. The
recorded route is pinned even if writing the SSH file was interrupted.

## Firewall policy checked before publishing

The interface must be active in `zone`, and permanently either in `zone`
or reported as exactly `no zone` (on either output stream) for a
NetworkManager or libvirt binding such as a transient isolated bridge with
a custom zone. In both runtime and permanent configuration:

- the zone has no other interface, no source binding and a `default`,
  `DROP` or `REJECT` target;
- no port range, protocol, TCP source port, forward or service (resolved
  with `--info-service`; included services count as open) admits the port;
- every IPv4 rich rule that accepts is provably elsewhere: an explicit
  other port, a resolved service, a non-TCP protocol or ICMP. Blanket,
  source-port and forward-port rules are conflicts. IPv6 rules are
  ignored because only IPv4 is published;
- policies from `ANY` or the zone into `HOST` pass the same tests
  (Fedora's IPv6 neighbour-discovery policy does);
- another source-bound zone that includes IPv4 clients outside `allow_from`
  must not admit the port directly or through a policy into `HOST`;
- there are no direct rules or passthroughs at all.

The instance's own rule is recognized only when it is recorded in the
manifest and matches exactly after address canonicalization (firewalld
prints a `/32` as a bare address). An identical unrecorded rule is a
conflict. `allow_from` may be a single `/32`. The controller never reloads
firewalld or changes other rules; anything it cannot classify is refused.

## Status

`status` is read-only. It reports drift and pending changes, inactive units,
lingering missing for `boot`, the complete runtime and permanent firewall
assessment used by publish, certificate expiry within 30 days, the endpoint
checks and per-subject health. Then it prints, each on its own line, the
private preview URL, the LAN URL when published, the password file and the
certificate with its SHA-256 fingerprint for clients to verify. It never
prints the password.

## Startup

With `boot`, every Quadlet has `[Install] WantedBy=default.target`, which
Quadlet's generator applies; nothing is `systemctl enable`d. Lingering is
required and turned on only with `--allow-linger`, which affects all of
your user services. Lingering that was already on is shared and never
turned off. With `login`, no unit has an `[Install]` section: `apply`
starts the services, but nothing starts them at boot. They can outlive
logout if the user manager stays running, for example because another
service needs lingering. After a fresh login, run `apply` again if needed.
Tunnels start with Prometheus. Neither mode has been verified on a reboot.

## Certificates

`generate` creates a P-256 self-signed certificate valid for 397 days with
`IP:ADDRESS`, `IP:127.0.0.1` and `DNS:localhost`, not a CA. A supplied
certificate must match its key and name both `ADDRESS` and `127.0.0.1` as
IP SANs. Its source certificate must be an owned regular file not writable
by other accounts; its source key must be an owned, owner-only regular file.
Links are refused, and the controller copies the bytes from the checked file
descriptor. `apply` refuses a certificate expiring within 7 days. To renew a
generated one, move `secrets/tls.key` and `tls/cert.pem` aside and rerun
`apply`; clients must then trust the new fingerprint.

Check the SHA-256 fingerprint over a trusted channel before signing in.
The controller also uses the stored admin password to verify Grafana. If
you rotate it in Grafana, update the private password file to match before
running `status` or `apply`. Changing just the bootstrap file will not
reset an existing database. Never put the password in command history.

## Removal and purge

`remove` refuses if an owned file was edited or if the SSH settings
generated from `--ssh-config` differ from those applied (use the same
alias file and routes). It then withdraws LAN access, stops and deletes
only the unit files recorded in the manifest after every owned service and
Podman workload is confirmed stopped, runs the subject side one host at a
time unless `--keep-exporters` was chosen (a handoff stops it; rerun
`remove` afterwards), deletes
the remaining owned files, and restores lingering only with
`--allow-linger` when this instance turned it on and no other boot
instance needs it. It keeps the history volumes,
Podman secrets, password, key and certificate. Full removal restores
managed subject settings but **leaves the RPM installed and unowned**.
The helper will not adopt it on another `apply`. Use `existing` only for
an independently configured, running loopback exporter. Otherwise have the
administrator review the package before a new installation. A purge is
a separate operator decision. Back up anything you need, confirm that the instance
is removed and check each volume and secret's ownership label before
removing individual resources. Never delete the shared state root.

## Security notes

- Loopback ports keep the network out, not other local users: one could
  bind a free tunnel port first. Identity checks catch accidents, not a
  determined local impostor. Use a single-user controller.
- Secrets travel only as files and Podman secrets (UID 472, mode 0400),
  never in arguments, logs or output. HTTPS checks ignore proxy settings.
- Grafana runs with anonymous access, sign-up, analytics, update checks,
  news, external snapshots, public dashboards and plugin pre-installation
  disabled, a read-only root filesystem, no capabilities and
  `no-new-privileges`. Only IPv4 is published.

## Offline checks

```bash
python3 -B -m unittest tests.test_controller -v
```

The tests use fake host commands, fake HTTPS responses and a temporary
home, plus `quadlet -dryrun` and `systemd-analyze --user verify` on the
rendered units when available. They prove ordering, refusals and idempotence
of the controller logic, not that Podman, pasta, firewalld or Grafana behave
as expected; that is the lab's job.
