# SPDX-License-Identifier: GPL-3.0-only
"""Pinned Fedora lab inputs: signed checksum, base image and two signed RPMs.

Every check fails closed. `run(argv, timeout=...)` executes one fixed argv and
returns a CompletedProcess with text output; tests substitute a fake.
"""

import hashlib
import json
import os
import re
import shutil
import stat
from pathlib import Path

from .lab_render import MEDIA_LABEL, REPO_DIRS

KEY = Path("/etc/pki/rpm-gpg/RPM-GPG-KEY-fedora-44-primary")
FINGERPRINT = "36F612DCF27F7D1A48A835E4DBFCF71C6D9F90A6"
CHECKSUM = "Fedora-Cloud-44-1.7-x86_64-CHECKSUM"
IMAGE = "Fedora-Cloud-Base-Generic-44-1.7.x86_64.qcow2"
IMAGE_SHA256 = "28680fe5b371a5a82ebf43a31926e086a168e59949d03969c5093e7071f90b7f"
IMAGE_URL = (
    "https://dl.fedoraproject.org/pub/fedora/linux/releases/44/Cloud/x86_64/images/"
)
RPMS = {
    "base": "node-exporter-1.10.2-4.fc44.x86_64",
    "new": "node-exporter-1.13.1-2.fc44.x86_64",
}
RPM_URLS = {
    "base": "https://dl.fedoraproject.org/pub/fedora/linux/releases/44/Everything/x86_64/os/Packages/n/",
    "new": "https://dl.fedoraproject.org/pub/fedora/linux/updates/44/Everything/x86_64/Packages/n/",
}
SOURCES = {
    CHECKSUM: IMAGE_URL + CHECKSUM,
    IMAGE: IMAGE_URL + IMAGE,
    **{f"{nevra}.rpm": RPM_URLS[kind] + f"{nevra}.rpm" for kind, nevra in RPMS.items()},
}
CURL, GPG, GPGV = "/usr/bin/curl", "/usr/bin/gpg", "/usr/bin/gpgv"
QEMU_IMG, RPM, RPMKEYS = "/usr/bin/qemu-img", "/usr/bin/rpm", "/usr/bin/rpmkeys"
CREATEREPO, GENISOIMAGE = "/usr/bin/createrepo_c", "/usr/bin/genisoimage"
SUM_LINE = re.compile(r"SHA256 \(([^()\s]+)\) = ([0-9a-f]{64})")
REFUSED = ("NOKEY", "NOTTRUSTED", "BAD", "NOT OK", "MISSING")


def private_dir(path):
    """A directory you own that no one else can read or write, not a link."""
    info = os.lstat(path)
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid():
        raise ValueError(f"{path}: expected a directory (not a link) owned by you")
    if info.st_mode & 0o077:
        raise ValueError(f"{path}: mode {info.st_mode & 0o777:o}; use 0700")
    return Path(path)


def fetch(run, folder, allow_download):
    """Use pre-provisioned files; download missing ones only with explicit consent."""
    missing = [name for name in SOURCES if not (folder / name).exists()]
    if missing and not allow_download:
        urls = "\n".join(f"  {SOURCES[name]}" for name in missing)
        raise RuntimeError(
            f"{folder}: missing pinned input(s); place them there or rerun with "
            f"--allow-download:\n{urls}"
        )
    for name in missing:
        part = folder / f".{name}.part"
        part.unlink(missing_ok=True)
        print(f"Downloading {SOURCES[name]}", flush=True)
        run(
            [CURL, "--disable", "--fail", "--silent", "--show-error", "--location",
             "--proto", "=https", "--proto-redir", "=https", "--tlsv1.2",
             "--connect-timeout", "30", "--max-time", "3600",
             "--output", str(part), SOURCES[name]],
            timeout=3700,
        )  # fmt: skip
        os.replace(part, folder / name)
    for name in SOURCES:
        info = os.lstat(folder / name)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid():
            raise ValueError(f"{folder / name}: expected a regular file owned by you")


def sha256(path):
    digest = hashlib.sha256()
    with open(path, "rb") as stream:
        while chunk := stream.read(1 << 20):
            digest.update(chunk)
    return digest.hexdigest()


def parse_checksum(text):
    """SHA256 entries of the signed text; duplicates and malformed SHA256 lines fail."""
    sums = {}
    for line in text.splitlines():
        if not line.startswith("SHA256 "):
            continue
        match = SUM_LINE.fullmatch(line.strip())
        if not match or match[1] in sums:
            raise ValueError(f"{CHECKSUM}: malformed or repeated entry: {line!r}")
        sums[match[1]] = match[2]
    return sums


def signing_key(run, gnupg):
    """Dearmor the packaged Fedora 44 key privately after checking its fingerprint."""
    shown = run([GPG, "--batch", "--no-options", "--homedir", str(gnupg),
                 "--with-colons", "--show-keys", str(KEY)]).stdout  # fmt: skip
    primary = [
        line.split(":")[9]
        for previous, line in zip(shown.splitlines(), shown.splitlines()[1:])
        if previous.startswith("pub:") and line.startswith("fpr:")
    ]
    if primary != [FINGERPRINT]:
        raise RuntimeError(f"{KEY}: expected exactly the Fedora 44 key {FINGERPRINT}")
    keyring = gnupg / "fedora-44.gpg"
    run([GPG, "--batch", "--no-options", "--homedir", str(gnupg), "--dearmor",
         "--output", str(keyring), str(KEY)])  # fmt: skip
    return keyring


def verify_checksum(run, folder, work, keyring):
    """gpgv the clearsigned manifest; return the image hash it signs."""
    signed = work / "checksum.verified"
    status = run([GPGV, "--homedir", str(work / "gnupg"), "--keyring", str(keyring),
                  "--status-fd", "1", "--output", str(signed),
                  str(folder / CHECKSUM)]).stdout  # fmt: skip
    valid = [line.split() for line in status.splitlines() if "VALIDSIG" in line]
    if not valid or any(FINGERPRINT not in fields for fields in valid):
        raise RuntimeError(f"{CHECKSUM}: no valid signature by {FINGERPRINT}")
    sums = parse_checksum(signed.read_text(encoding="ascii"))
    if sums.get(IMAGE) != IMAGE_SHA256:
        raise RuntimeError(
            f"{CHECKSUM}: signed SHA-256 for {IMAGE} is not the pinned one"
        )
    return sums[IMAGE]


def verify_image(run, path):
    """Pinned hash and a standalone QCOW2 (no backing or external data file)."""
    if sha256(path) != IMAGE_SHA256:
        raise RuntimeError(f"{path}: SHA-256 differs from the signed pinned value")
    info = json.loads(
        run([QEMU_IMG, "info", "--output=json", str(path)], timeout=120).stdout
    )
    data = info.get("format-specific", {}).get("data", {})
    if (
        info.get("format") != "qcow2"
        or "backing-filename" in info
        or "data-file" in data
    ):
        raise RuntimeError(f"{path}: expected a standalone qcow2 base image")


def rpm_db(run, work):
    """A private RPM key database holding only the Fedora 44 key."""
    db = work / "rpmdb"
    db.mkdir(mode=0o700)
    defines = ["--define", f"_dbpath {db}", "--define", f"_keyringpath {db}/pubkeys/"]
    run([RPMKEYS, *defines, "--import", str(KEY)])
    return defines


def verify_rpm(run, defines, path, nevra):
    """Fedora 44 signature on header and payload, then the exact NEVRA."""
    out = run([RPMKEYS, *defines, "--checksig", "--verbose", str(path)])
    text = out.stdout + out.stderr
    suffixes = [
        found.lower()
        for found in re.findall(
            r"[Ss]ignature, key (?:ID|fingerprint):? ([0-9a-fA-F]{8,40}): OK", text
        )
    ]
    if (
        any(word in text for word in REFUSED)
        or not suffixes
        or not all(FINGERPRINT.lower().endswith(s) for s in suffixes)
    ):
        raise RuntimeError(
            f"{path.name}: not signed by the Fedora 44 key:\n{text.strip()}"
        )
    query = run([RPM, *defines, "-qp", "--queryformat",
                 "%{NAME}-%{VERSION}-%{RELEASE}.%{ARCH}", str(path)]).stdout  # fmt: skip
    if query.strip() != nevra:
        raise RuntimeError(
            f"{path.name}: package identity {query.strip()!r} != {nevra}"
        )


def build_media(run, folder, work):
    """Verified repositories and the reviewed lab scripts on read-only media."""
    from . import lab_verify, subjects

    defines = rpm_db(run, work)
    tree = work / "media"
    for name in REPO_DIRS:
        (tree / name).mkdir(parents=True, mode=0o755)
    (tree / "exporter.py").write_bytes(subjects._helper()[0])
    (tree / "lab-guest.py").write_bytes(lab_verify.GUEST.encode())
    for kind, nevra in RPMS.items():
        copy = tree / kind / f"{nevra}.rpm"
        shutil.copyfile(folder / f"{nevra}.rpm", copy)
        copy.chmod(0o644)
        verify_rpm(run, defines, copy, nevra)
    for name in REPO_DIRS:
        run([CREATEREPO, "--quiet", "--no-database", str(tree / name)], timeout=300)
    iso = work / "media.iso"
    run([GENISOIMAGE, "-quiet", "-input-charset", "utf-8", "-r", "-J",
         "-V", MEDIA_LABEL, "-o", str(iso), str(tree)], timeout=300)  # fmt: skip
    return iso
