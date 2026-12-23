# SPDX-License-Identifier: GPL-3.0-only
"""Subject side: render strict SSH client configuration and run the exporter helper.

See docs/subjects.md for the alias file format, handoff and update semantics.
"""

import hashlib
import ipaddress
import json
import os
import re
import resource
import shlex
import signal
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

from . import exporter

HELPER = Path(__file__).with_name("exporter.py")
SSH = "/usr/bin/ssh"
PLATFORM = "fedora-44-x86_64"
NAME = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,62}")
PATH = re.compile(r"(/[a-zA-Z0-9_.@+-]+)+")
VALUES = {
    "HostName": re.compile(
        r"[a-zA-Z0-9][a-zA-Z0-9.-]{0,252}|[0-9a-fA-F:]*:[0-9a-fA-F:.]*"
    ),
    "Port": re.compile(r"[1-9][0-9]{0,4}"),
    "User": re.compile(r"[a-z_][a-z0-9_-]{0,31}"),
    "IdentityFile": PATH,
    "HostKeyAlias": NAME,
    "UserKnownHostsFile": PATH,
}
REQUIRED = ("HostName", "User", "IdentityFile", "HostKeyAlias", "UserKnownHostsFile")
ACTIONS = ("apply", "remove", "update-exporter", "preview")
OUTPUT_LIMIT = 1 << 20
STRICT = """\
Host *
  BatchMode yes
  StrictHostKeyChecking yes
  UserKnownHostsFile none
  GlobalKnownHostsFile none
  UpdateHostKeys no
  CheckHostIP no
  VerifyHostKeyDNS no
  HashKnownHosts no
  CanonicalizeHostname no
  PubkeyAuthentication yes
  IdentitiesOnly yes
  IdentityAgent none
  AddKeysToAgent no
  PasswordAuthentication no
  KbdInteractiveAuthentication no
  GSSAPIAuthentication no
  HostbasedAuthentication no
  ForwardAgent no
  ForwardX11 no
  ForwardX11Trusted no
  GatewayPorts no
  Tunnel no
  PermitLocalCommand no
  ControlMaster no
  ControlPath none
  ControlPersist no
  RequestTTY no
  EscapeChar none
  EnableEscapeCommandline no
  ExitOnForwardFailure yes
  ConnectTimeout 15
  ConnectionAttempts 1
  ServerAliveInterval 15
  ServerAliveCountMax 3
  LogLevel ERROR
"""


class HandoffRequired(RuntimeError):
    """A person must run the helper on the subject, then resume the controller."""


def _owned(info, where, forbidden):
    if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid():
        raise ValueError(f"{where}: must be a regular file (not a link) owned by you")
    if info.st_mode & forbidden:
        raise ValueError(f"{where}: mode {info.st_mode & 0o777:o} is too open")


def aliases(source):
    """Parse the explicit alias file: 'Host alias' blocks of allowlisted keywords."""
    fd = os.open(source, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as stream:
        _owned(os.fstat(stream.fileno()), source, 0o022)
        data = stream.read(65537)
    text = data.decode("ascii")
    if len(data) > 65536 or not text.endswith("\n") or re.search(r"[\r\0]", text):
        raise ValueError(
            f"{source}: expected ASCII lines with Unix newlines, at most 64 KiB"
        )
    hosts, block = {}, None
    for number, line in enumerate(text.splitlines(), 1):
        words, where = line.split(), f"{source}:{number}"
        if not words or words[0].startswith("#"):
            continue
        if len(words) != 2:
            raise ValueError(
                f"{where}: expected 'Keyword value' with no comments or '='"
            )
        key, value = words
        if key.lower() == "host":
            if not NAME.fullmatch(value) or value.lower() in map(str.lower, hosts):
                raise ValueError(
                    f"{where}: Host needs one unique simple alias, not a pattern"
                )
            block = hosts[value] = {}
            continue
        keyword = next((k for k in VALUES if k.lower() == key.lower()), None)
        if block is None or keyword is None or keyword in block:
            raise ValueError(
                f"{where}: {key} is not allowed here; use one each of "
                f"{', '.join(VALUES)} inside a Host block"
            )
        if (
            not VALUES[keyword].fullmatch(value)
            or "/./" in value + "/"
            or "/../" in value + "/"
        ):
            raise ValueError(f"{where}: unsafe or malformed {keyword} value")
        block[keyword] = value
    return hosts


def _host_block(alias, entry, jump, where):
    missing = [key for key in REQUIRED if key not in entry]
    if missing:
        raise ValueError(f"{where}: Host {alias} lacks {', '.join(missing)}")
    if not 1 <= int(entry.get("Port", "22")) <= 65535:
        raise ValueError(f"{where}: Host {alias} port is out of range")
    if ":" in entry["HostName"]:
        ipaddress.IPv6Address(entry["HostName"])
    _owned(os.lstat(entry["IdentityFile"]), entry["IdentityFile"], 0o077)
    _owned(os.lstat(entry["UserKnownHostsFile"]), entry["UserKnownHostsFile"], 0o022)
    lines = [f"Host {alias}", *(f"  {k} {entry[k]}" for k in REQUIRED[:1])]
    lines += [f"  Port {entry.get('Port', '22')}"]
    lines += [f"  {k} {entry[k]}" for k in REQUIRED[1:]]
    return "\n".join([*lines, f"  ProxyJump {jump or 'none'}"]) + "\n"


def ssh_config(site, source):
    """Return complete 'ssh -F' text for every subject alias and its jump hosts."""
    source = Path(source)
    if not source.is_absolute():
        raise ValueError(f"{source}: the alias file path must be absolute")
    defined = aliases(source)
    nodes = site.get("subjects") if isinstance(site, dict) else None
    if not isinstance(nodes, list) or not nodes:
        raise ValueError("site: no subjects to configure")
    via = {}
    for node in nodes:
        if not isinstance(node, dict) or "ssh_alias" not in node:
            raise ValueError("site: every subject needs an ssh_alias")
        for key in ("ssh_alias", "via"):
            if key in node and not (
                isinstance(node[key], str) and NAME.fullmatch(node[key])
            ):
                raise ValueError(f"subject {node.get('label')}: invalid {key}")
        via[node["ssh_alias"]] = node.get("via")
    for jump in [hop for hop in via.values() if hop]:
        via.setdefault(jump, None)
    for start in via:
        hop, seen = start, set()
        while hop:
            if hop in seen:
                raise ValueError(f"jump route from {start} loops through {hop}")
            seen.add(hop)
            hop = via.get(hop)
    blocks = []
    for alias in sorted(via):
        if alias not in defined:
            raise ValueError(
                f"{source}: no Host block for {alias} (aliases are case-sensitive)"
            )
        blocks.append(_host_block(alias, defined[alias], via[alias], source))
    header = (
        "# Generated by host-metrics-over-ssh; use only with ssh -F. Do not edit.\n"
    )
    return "\n".join([header, *blocks, STRICT])


def _limit_output():
    """Child-only file-size limit for captured SSH output."""
    _, hard = resource.getrlimit(resource.RLIMIT_FSIZE)
    wanted = OUTPUT_LIMIT + 1
    soft = wanted if hard == resource.RLIM_INFINITY else min(wanted, hard)
    resource.setrlimit(resource.RLIMIT_FSIZE, (soft, hard))


def _bounded_run(argv, stdin, timeout):
    """Run with bounded stdout and stderr, returning byte strings."""
    with tempfile.TemporaryFile() as stdout, tempfile.TemporaryFile() as stderr:
        proc = subprocess.run(
            argv,
            input=stdin,
            stdout=stdout,
            stderr=stderr,
            env={"PATH": "/usr/bin:/bin", "LC_ALL": "C.UTF-8"},
            timeout=timeout,
            check=False,
            preexec_fn=_limit_output,
        )
        stdout.seek(0)
        stderr.seek(0)
        out = stdout.read(OUTPUT_LIMIT + 1)
        err = stderr.read(OUTPUT_LIMIT + 1)
    overflow = (
        len(out) > OUTPUT_LIMIT
        or len(err) > OUTPUT_LIMIT
        or proc.returncode == -signal.SIGXFSZ
    )
    if overflow:
        err = f"remote output exceeded {OUTPUT_LIMIT} bytes".encode()
        return subprocess.CompletedProcess(argv, proc.returncode or 1, b"", err)
    return subprocess.CompletedProcess(argv, proc.returncode, out, err)


def _ssh(node, config, command, stdin, timeout):
    """Run one remote argv over the generated configuration."""
    argv = [SSH, "-F", str(config), "-T", "--", node["ssh_alias"], shlex.join(command)]
    return _bounded_run(
        argv,
        stdin,
        timeout,
    )


def _helper():
    info = HELPER.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid not in (0, os.getuid()):
        raise ValueError(f"{HELPER}: expected a regular file owned by you or root")
    if info.st_mode & 0o022:
        raise ValueError(f"{HELPER}: must not be writable by group or others")
    data = HELPER.read_bytes()
    return data, hashlib.sha256(data).hexdigest()


def _safe_text(value, limit=600):
    """Render untrusted text without active terminal control characters."""
    text = value if isinstance(value, str) else repr(value)
    return text[-limit:].encode("unicode_escape", "backslashreplace").decode("ascii")


def _result(node, action, proc):
    """Parse one bounded helper result and render remote errors inert."""
    lines = [
        x
        for x in proc.stdout.decode(errors="replace").splitlines()
        if x.startswith("HMOS-RESULT ")
    ]
    detail = _safe_text(proc.stderr.decode(errors="replace").strip())
    if not lines:
        raise RuntimeError(
            f"{node['label']}: SSH or helper failed (exit {proc.returncode}): {detail}"
        )
    try:
        result = json.loads(lines[-1].removeprefix("HMOS-RESULT "))
    except json.JSONDecodeError as error:
        raise RuntimeError(
            f"{node['label']}: helper returned malformed JSON"
        ) from error
    if not isinstance(result, dict) or type(result.get("ok")) is not bool:
        raise RuntimeError(f"{node['label']}: helper returned a malformed result")
    if action != "check" and detail:
        print(f"{node['label']}: {detail}", file=sys.stderr)
    if proc.returncode or not result["ok"]:
        message = _safe_text(result.get("message", detail))
        raise RuntimeError(
            f"{node['label']}: helper {action} stopped (exit {proc.returncode}): "
            f"{message}"
        )
    return result


def _call(node, config, instance, action):
    """Stream the helper for an unprivileged read-only check."""
    data, _ = _helper()
    command = ["/usr/bin/python3", "-I", "-", action, node["expected_host"], instance]
    return _result(node, action, _ssh(node, config, command, data, 300))


def handoff(node, instance, action, request=None):
    """Exact instructions for running the helper locally on the named machine."""
    if request is not None and (
        action != "update-exporter" or not exporter.UPDATE_REQUEST.fullmatch(request)
    ):
        raise ValueError("invalid exporter update request")
    _, digest = _helper()
    host, folder = node["expected_host"], f"/root/hmos-{instance}"
    run = f"sudo -A python3 -I {folder}/exporter.py"
    steps = [
        f"Copy hmos/exporter.py from the reviewed checkout to {host} as exporter.py.",
        f"sudo -A mkdir -m 0700 {folder}   # stop if it already exists",
        f"sudo -A install -o root -g root -m 0644 exporter.py {folder}/exporter.py",
        f"sudo -A sha256sum {folder}/exporter.py   # must print {digest}",
    ]
    if action != "remove":
        steps.append(
            f"{run} preview {host} {instance}   # review the signed package changes"
        )
    if action != "preview":
        suffix = f" {request}" if request else ""
        steps.append(
            f"{run} {action} {host} {instance}{suffix}   # exit 0 done, 3 refused, 1 failed"
        )
    steps.append(f"sudo -A rm {folder}/exporter.py && sudo -A rmdir {folder}")
    if action == "preview":
        steps.append("Review the preview; no controller-side change was made.")
    elif request:
        steps.append(
            "Rerun the same single-host controller command with "
            "update-exporter --verify, not apply."
        )
    elif action == "update-exporter":
        steps.append(
            "Check the helper's package result and verify the installed version."
        )
    else:
        steps.append(
            f"Rerun the controller {action} with the original options and approvals."
        )
    lines = [
        f"On {host} (inventory label {node['label']}), as an administrator.",
        "Without a sudo askpass helper, run the same commands without 'sudo -A'",
        "in an existing root shell. Do not add a sudo rule for this.",
    ]
    lines += [f"  {number}. {step}" for number, step in enumerate(steps, 1)]
    return "\n".join(
        [*lines, "Stop if the digest, identity or package preview is unexpected."]
    )


def _done(status, action):
    """Updates and previews always run; apply and remove may already be done."""
    if action == "remove":
        return status.get("owner") is None
    return action == "apply" and bool(status.get("complete"))


def _validate(node, config, instance, action):
    if action not in ACTIONS:
        raise ValueError(f"action: expected one of {', '.join(ACTIONS)}")
    if not isinstance(instance, str) or not NAME.fullmatch(instance):
        raise ValueError("instance: expected a simple slug without '/' or spaces")
    for key in ("label", "ssh_alias", "expected_host"):
        if not isinstance(node.get(key), str) or not NAME.fullmatch(node[key]):
            raise ValueError(f"subject: invalid {key}")
    if node.get("platform") != PLATFORM or node.get("mode") not in (
        "existing",
        "manual",
        "assisted",
    ):
        raise ValueError(f"subject {node['label']}: unsupported platform or mode")
    config = Path(config)
    if not config.is_absolute():
        raise ValueError(
            f"{config}: the generated SSH configuration path must be absolute"
        )
    _owned(os.lstat(config), config, 0o022)


def verify_update(node, config, instance, request):
    """Match a successful administrator handoff to the live installed package."""
    _validate(node, config, instance, "update-exporter")
    if (
        node["mode"] != "assisted"
        or not isinstance(request, str)
        or not exporter.UPDATE_REQUEST.fullmatch(request)
    ):
        raise ValueError("invalid pending exporter update")
    status = _call(node, config, instance, "check")
    receipt = status.get("update")
    if not (
        status.get("complete") is True
        and status.get("owner") == instance
        and status.get("last") == "update-exporter"
        and isinstance(receipt, dict)
        and receipt.get("request") == request
        and type(receipt.get("changed")) is bool
        and isinstance(status.get("nevra"), str)
        and status["nevra"]
        and receipt.get("nevra") == status["nevra"]
    ):
        raise RuntimeError(
            f"{node['label']}: exporter update not verified; check the administrator handoff"
        )
    return receipt["changed"]


def manage(node, config, instance, action, *, request=None):
    """Verify identity read-only, then observe or require an administrator handoff."""
    _validate(node, config, instance, action)
    mode = node["mode"]
    if mode == "existing":
        if action in ("update-exporter", "preview"):
            raise ValueError(f"{node['label']}: an existing exporter is never changed")
        if action == "apply":
            status = _call(node, config, instance, "check")
            missing = sorted(
                set(exporter.COLLECTORS) - set(status.get("collectors", []))
            )
            if (
                not status.get("loopback_only")
                or not status.get("identity_ok")
                or missing
            ):
                raise RuntimeError(
                    f"{node['label']}: existing exporter is not a loopback-only exporter for "
                    f"{node['expected_host']}; missing collectors: {missing or 'none'}"
                )
        return
    status = _call(node, config, instance, "check")
    if action == "update-exporter" and (
        status.get("owner") != instance
        or (status.get("complete") is not True and status.get("phase") != "updating")
    ):
        raise RuntimeError(
            f"{node['label']}: update requires an owned, complete exporter"
        )
    if _done(status, action):
        return
    raise HandoffRequired(handoff(node, instance, action, request))
