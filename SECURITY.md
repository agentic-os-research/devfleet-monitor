# Security and privacy

This is experimental, pre-production tooling. Fixes are best effort on
`main` only. The reference targets Fedora 44 x86_64 with Python 3.11+,
OpenSSH, systemd, firewalld and rootless Podman with Quadlet and pasta.
Consult the [evidence record](ROADMAP.md) for combinations actually tested.
Do not infer support for another system from the offline checks.

## Trust boundaries

- Review the origin, exact revision and full contents of any skill before
  using it. A prompt is not authorization. A command-line flag records an
  operator choice; it does not authenticate the approver.
- Inventory checks validate declarations, not host identity or connectivity.
  Confirm fingerprints out of band. The operator, controller account,
  dedicated SSH settings, trusted system tools, approved images and Fedora
  signing keys are part of the trust boundary. A compromised local account
  can alter its own state and checksums. Keep deployment state private.
- SSH encrypts the route; it cannot make a subject report truthful data.
  Metrics include host and device information. Loopback endpoints can still
  be read by other local users. Restrict dashboard clients and verify the
  certificate before signing in. Do not expose this setup on the internet.
- Service installation, package changes, firewall administration and
  lingering can outlive an interactive session. Review the exact operation,
  privilege and recovery path. Never grant general passwordless sudo to
  make automation convenient. Never grant a sudoers rule to an interpreter
  that reads its program from stdin. Keep SELinux enforcing.
- A supplied TLS certificate and private key must be regular files owned by
  the controller user. Keep the key owner-only and the certificate
  non-writable by other accounts; links are refused.
- Tests that run as the local user are not a sandbox. Only use reviewed
  code and images in an isolated lab for live checks. Never expose secrets
  or a privileged runner to an untrusted pull request. Review reports
  manually: automated redaction cannot recognize every private identifier.

## Reporting

On the distribution repository's **Security** tab, use **Report a
vulnerability** if available. Otherwise contact a maintainer through an
established private channel. If neither is available, open an issue titled
`Private contact requested` with **no technical details** and wait for a
verified private channel. Never post a report in an issue or pull request.
In private, use a synthetic example and identify the affected revision.
Do not attach inventories, credentials, addresses, transcripts or system logs.

Maintainers should acknowledge reports privately, reproduce on an isolated
setup, review a fix with a regression check and coordinate disclosure with
the reporter. Do not assume a private reporting channel is enabled or share
technical details in public before coordination.
