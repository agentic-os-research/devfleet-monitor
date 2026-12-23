# Acceptance lab (Fedora 44, two guests)

`./lab` creates, checks and tears down a disposable lab for
the [acceptance gate](../ROADMAP.md#minimal-acceptance-lab):
exactly **two transient QEMU/KVM guests** on `qemu:///system`, with this
Fedora 44 x86_64 machine as the monitoring server. There is no controller VM.
**The recorded Fedora 44 pass predates staged handoffs and update receipts.**
Offline tests are not a substitute for the
[22 acceptance steps](lab-verification.md). A successful `verify` must
still be followed by `down`; capture its outcome separately.

```text
this machine (bridge .1, disposable monitor instance)
   |-- SSH directly ----> node-a (.2): manual subject and ProxyJump
   `-- SSH via node-a --> node-b (.3): assisted-labelled subject, admin handoff
```

## Usage

Review the exact candidate before authorizing it. You need QEMU/KVM,
system libvirt with its network driver, `cloud-localds`, `qemu-img`,
`genisoimage`, `createrepo_c`, GnuPG and `gpgv`, Fedora's RPM tools and
release key, OpenSSH, SELinux enforcing, `ip` and firewalld. Verify the
[controller prerequisites](controller.md#what-a-live-action-needs), including
both preloaded images. The browser step additionally needs NSS `certutil`
and Playwright with Firefox available to the same Python interpreter.
Do not run on a busy or shared server without a separate lab approval.
`lab up` records its CPU affinity and applies it to both guest definitions.
On a shared machine, run it under `taskset -c` with an agreed list of
processors. This does not reserve processors or restrict unrelated services.

```bash
./lab up     --approve-lab --artifacts DIR [--allow-download] [--state-dir DIR]
./lab verify --approve-lab --root RUN [--state-dir DIR]
./lab down   --approve-lab --root RUN [--state-dir DIR] [--keep-root] [--controller-removed]
```

| Flag | Meaning |
| --- | --- |
| `--approve-lab` | Required by every command: permits `sudo -A` libvirt, image-directory and firewalld changes for this lab only. |
| `--artifacts DIR` | Private (0700, yours) folder holding the pinned inputs below. |
| `--allow-download` | Separate consent to fetch only *missing* pinned inputs over HTTPS into `DIR`. Without it nothing is downloaded. |
| `--state-dir DIR` | Base for run directories; default `~/.local/state/hmos-lab`. |
| `--root RUN` | The run directory `up` printed: `BASE/labXXXXXX`. |
| `--keep-root` | Keep the private run directory after a clean `down`. |
| `--controller-removed` | You removed the lab's monitoring instance by hand after the verifier's removal failed. |

Exit status `0` success, `1` refused or failed, `2` usage, `130` interrupted.
Run as your normal account with `SUDO_ASKPASS` set; the host launcher uses
`sudo -A -- COMMAND` with a fixed allowlist (`virsh`, `firewall-cmd`,
`install`, `mkdir`, `rm`, `rmdir`, `qemu-img`). It never uses plain, `-S` or
`-n` sudo and never runs the controller as root.

## Pinned inputs

Place these in `--artifacts` (or allow the download):

| File | Source |
| --- | --- |
| `Fedora-Cloud-44-1.7-x86_64-CHECKSUM` | `https://dl.fedoraproject.org/pub/fedora/linux/releases/44/Cloud/x86_64/images/` |
| `Fedora-Cloud-Base-Generic-44-1.7.x86_64.qcow2` | same; SHA-256 `28680fe5b371a5a82ebf43a31926e086a168e59949d03969c5093e7071f90b7f` |
| `node-exporter-1.10.2-4.fc44.x86_64.rpm` | Fedora 44 release (`base`) |
| `node-exporter-1.13.1-2.fc44.x86_64.rpm` | Fedora 44 updates (`new`); fetch it while still published |

Before anything boots, `up` checks that the packaged key
`/etc/pki/rpm-gpg/RPM-GPG-KEY-fedora-44-primary` has fingerprint
`36F612DCF27F7D1A48A835E4DBFCF71C6D9F90A6`, dearmors it privately, verifies the
checksum file with `gpgv` (a `VALIDSIG` by that key is required), requires the
signed and pinned hashes to agree with the image, and requires a standalone
QCOW2 (no backing or data file). Both RPMs are copied, checked with
`rpmkeys --checksig` against a private key database holding only that key,
and must have the exact name-version-release-arch. Nothing is installed on
this machine. The copy that boots is hashed again after installation.

## What `up` does

1. **Preflight, read-only:** unprivileged user; Fedora 44 x86_64; tools and
   key present; `/dev/kvm`; SELinux enforcing; `sudo -A virsh` reaches
   `qemu:///system`; firewalld running; zone `block` is not the default and
   has no interface or source (runtime and permanent); no domain, network,
   bridge, image directory or monitor instance with this run's names.
2. **Choose** a random slug `labXXXXXX`, a free private `/28` from
   `10.231.0.0/16` (no overlap with local addresses or routes), and three free
   high ports from 20000-31999 (controller port, two tunnel ports).
3. **Write** the private run directory (0700): `instance`, `state.json`,
   `site.toml`, `aliases`, `ssh.conf` (from `subjects.ssh_config`), the
   throwaway login key and pinned `known_hosts` in `ssh/`, and seeds and
   verified media in `work/`. `monitor check` validates `site.toml`.
4. **Create**, recording each step: `/var/lib/libvirt/images/hmos-SLUG/`
   (root-owned base copy 0444, two fresh overlays, two NoCloud seeds 0600,
   repository medium 0644), the transient network
   `hmos-SLUG-net` on bridge `hmSLUG` (no forward, DHCP or DNS; libvirt binds
   it to zone `block` at runtime only), then transient domains
   `hmos-SLUG-node-a` and `hmos-SLUG-node-b` with UUIDs generated for this run.
5. **Verify each guest** within 15 minutes: SSH that accepts only the
   seeded host key (see Guests), cloud-init `done` without errors,
   `uname -n`, cloud-init instance ID, SELinux `Enforcing`, the read-only
   ISO 9660 medium at `/mnt/hmos`, the exact `/etc/yum.repos.d/hmos.repo` and
   no other enabled `.repo` file.

Any failure or `SIGINT`/`SIGTERM`/`SIGHUP` during `up` runs the teardown
below and keeps the run directory for diagnosis (`lab down` deletes it).
Each guest and the network count as owned only after their creation command
succeeded and was recorded in `state.json`.

### Guests

Fedora Cloud Base Generic 44-1.7, 2 vCPU, 2 GiB, static addresses from the
seed. Login is the image's default `fedora` account with the throwaway key;
no password, no new sudo rule, root login disabled. Its existing cloud-image
sudo access is the test administrator.

The fresh cloud image ships the Fedora signing key but has an empty RPM
keyring. Each guest imports its own packaged Fedora 44 primary key during
cloud-init. The lab checks the fingerprint before proceeding. The workstation
keyring is unchanged, and package verification stays enabled during replay.

**Identity pinning uses the seed, not the serial console.** Each guest's
ED25519 host key is generated on this machine, delivered only in that guest's
private NoCloud seed (root-owned, 0600) and written to the run's
`known_hosts` before boot. SSH refuses any other key, so no key is learned
over the network or read from the console. The serial device uses a PTY,
not a writable file in the image directory. This trusts the seed and the image's cloud-init, not an
independent console observation. `hmos.repo` defines only `fedora` (`file:///mnt/hmos/base`) and
`updates` (`file:///mnt/hmos/empty`), both `gpgcheck=1` with the Fedora 44
key; other repository files are renamed `*.hmos-disabled`. The medium also
holds `file:///mnt/hmos/new`, so DNF5 works disconnected.

Keep the same reviewed checkout for `up`, `verify` and `down`. The medium
also carries `exporter.py` and the lab repository-switch script, outside
the RPM repositories. The guest administrator stages each in a new
root-owned directory and verifies its digest before running it. A stale
medium or existing staging directory stops verification; do not replace
or reuse it. See [the verification protocol](lab-verification.md#safety-rules).

## Verifier contract

`lab verify` calls `hmos.lab_verify.verify(root)`; `lab down` calls
`hmos.lab_verify.remove(root)` first if `verify` ever started, and stops with
the guests intact if it raises. Both get the absolute run directory and
return `None` or raise `RuntimeError`. The verifier uses `monitor` with
`site.toml`, `ssh.conf` (`ssh -F`), `aliases` and `instance`, owns the
monitoring instance and its per-run volumes and secrets, and alone switches
node-b's `updates` to `file:///mnt/hmos/new`. This module owns guests,
network, disks and the run directory.

## Teardown

`lab down` (and a failed `up`) first checks `RUN` before any command: a
private directory directly under the state base whose `instance` names it and
whose `state.json` has version 1, the same slug, a `/28` inside
`10.231.0.0/16`, three distinct ports in 20000-31999 and three distinct
UUIDs. Then:

1. if verification ever started, calls the verifier's removal and stops,
   guests intact, if it fails (see above);
2. inspects both guests and the network: each must be absent, or match
   **both** the recorded UUID and the generated name **and** be recorded as
   created. On failed lookup a successful full inventory must confirm
   absence. Foreign, unrecorded or uninspectable objects block destruction;
3. destroys the owned guests, then the network, by UUID, and inspects again;
4. drops the runtime zone `block` binding of the bridge it just destroyed,
   if one is left;
5. deletes the known image files and then the image directory, only when
   this run created the directory and no guest remains;
6. reports leftovers: the image directory, bridge and any controller files
   for the slug. Only when none remain does it delete `RUN`, after checking
   it again and that everything in it is yours.

It never queries or changes firewall rich rules: the controller journals its
own rule and `monitor remove` withdraws only that one; a pre-existing
identical rule is not the lab's.

### Supported recovery

- **Interrupted or failed `up`:** automatic teardown; rerun `lab down`
  for anything it reports.
- **Failed `verify`:** the lab stays up for inspection; `lab down` removes
  the monitoring instance through the verifier, then the guests.
- **Verifier removal fails:** nothing else is touched. Remove the instance
  by hand (below), then `lab down --controller-removed`.
- **Partial teardown:** rerun `lab down`; destroyed objects are recorded as
  gone, so it is idempotent.
- **Foreign, unrecorded or uninspectable object, a guest that survives
  `destroy`, or an invalid `RUN`:** the runner refuses that step; use manual
  cleanup. It does not adopt or repair state.

### Manual cleanup

Read `SLUG`, the three UUIDs and the subnet from `RUN/state.json`. Check
each object before removing it; skip anything that does not match.

```bash
./monitor remove --inventory RUN/site.toml --instance SLUG --ssh-config RUN/aliases \
  --approve-server --approve-host node-a --approve-host node-b
V="sudo -A virsh --connect qemu:///system"
$V domname NODE-A-UUID      # must print hmos-SLUG-node-a; likewise node-b
$V domuuid hmos-SLUG-node-a # must print NODE-A-UUID; likewise node-b
$V destroy NODE-B-UUID
$V destroy NODE-A-UUID
$V net-name NETWORK-UUID    # must print hmos-SLUG-net
$V net-uuid hmos-SLUG-net   # must print NETWORK-UUID
$V net-destroy NETWORK-UUID
D=/var/lib/libvirt/images/hmos-SLUG    # only after both guests are gone
sudo -A rm -f -- $D/base.qcow2 $D/media.iso $D/node-a.qcow2 $D/node-b.qcow2 \
  $D/seed-node-a.iso $D/seed-node-b.iso
sudo -A rmdir -- $D
```

`rmdir` fails if anything else is in `$D`; leave such files alone. Do not
delete `RUN` by hand: once nothing remains, `./lab down --approve-lab --root
RUN` checks and deletes it. Then erase the instance's retained volumes and
secrets as described in
[the controller reference](controller.md#removal-and-purge).

## Limitations

- The signed, pinned packages sufficed with the tested image. Missing
  dependencies fail the transaction; do not silently enable online repos.
  A later mirror may no longer carry these versions. Supply verified local
  inputs instead of substituting a different package under the old name.
- The controller's publish step adds a permanent rule to zone `block`;
  `monitor remove` (through the verifier) withdraws it. The lab never
  removes a rule itself.
- One lab at a time per account (a lock), and zone `block` must be unused.
- Only this Fedora 44 x86_64 host and guest image are in scope.

## Offline checks

```bash
python3 -B -m unittest tests.test_lab -v
```

Fakes stand in for sudo, libvirt, firewalld, GnuPG and RPM: rendering,
input refusals, consent flags, state validation, exact UUID and name
ownership, unrecorded and foreign objects, failed inspection, disks kept
while a guest survives, no rule changes, refusal to delete an unowned run
directory, idempotent teardown and the verifier-first order. No guest, privilege,
SSH or download is involved.
