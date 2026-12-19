# Copyright 2026 Keith Adler
# SPDX-License-Identifier: Apache-2.0

"""Approvals: what a person said a crate may do, and optionally their signature on it.

An approval binds by capability, not by text: a later version passes if it
may do no more. Signatures use `ssh-keygen -Y`, so any SSH key works and a
host lists whom it trusts in an allowed_signers file. Verification never
degrades: without ssh-keygen, or with a signature that doesn't verify, the
check refuses.
"""

from __future__ import annotations

import datetime as _dt
import json
import shutil
import subprocess
import tempfile
from pathlib import Path

from . import core

NAMESPACE = "rattle-frost-approval"


class SignatureError(Exception):
    pass


def payload(record: dict) -> bytes:
    """The bytes a signature covers: everything in the record but the signature."""
    body = {k: v for k, v in record.items() if k != "signature"}
    return json.dumps(body, sort_keys=True, separators=(",", ":")).encode()


def make(manifest: dict, by: str) -> dict:
    return {
        "format": "rattle-frost-approval/1",
        "approved_by": by,
        "approved_at": _dt.datetime.now(_dt.timezone.utc).isoformat(timespec="seconds"),
        "crate": manifest["crate"],
        "commit": manifest.get("commit"),
        "fingerprint": manifest["fingerprint"],
        "manifest": manifest,
    }


def _ssh_keygen() -> str:
    exe = shutil.which("ssh-keygen")
    if not exe:
        raise SignatureError("ssh-keygen isn't installed, so no signature can be made or checked")
    return exe


def sign(record: dict, key: str) -> dict:
    exe = _ssh_keygen()
    with tempfile.TemporaryDirectory() as d:
        msg = Path(d) / "approval"
        msg.write_bytes(payload(record))
        out = subprocess.run([exe, "-Y", "sign", "-f", key, "-n", NAMESPACE, str(msg)],
                             capture_output=True, text=True, timeout=60)
        if out.returncode != 0:
            raise SignatureError(f"signing failed: {out.stderr.strip()}")
        record["signature"] = (Path(d) / "approval.sig").read_text()
    return record


def verify(record: dict, allowed_signers: str, signer: str) -> None:
    sig = record.get("signature")
    if not sig:
        raise SignatureError("the approval isn't signed")
    exe = _ssh_keygen()
    with tempfile.TemporaryDirectory() as d:
        sig_file = Path(d) / "approval.sig"
        sig_file.write_text(sig)
        out = subprocess.run([exe, "-Y", "verify", "-f", allowed_signers, "-I", signer, "-n", NAMESPACE,
                              "-s", str(sig_file)], input=payload(record), capture_output=True, timeout=60)
        if out.returncode != 0:
            raise SignatureError(f"the signature doesn't verify for {signer}: "
                                 f"{out.stderr.decode(errors='replace').strip() or out.stdout.decode().strip()}")


def write(record: dict, path: str) -> None:
    Path(path).write_text(json.dumps(record, indent=1, sort_keys=True) + "\n")


def read(path: str) -> dict:
    record = json.loads(Path(path).read_text())
    if "manifest" not in record or "fingerprint" not in record:
        raise ValueError(f"{path} isn't a rattle-frost approval")
    return record
