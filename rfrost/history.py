# Copyright 2026 Keith Adler
# SPDX-License-Identifier: Apache-2.0

"""Linked, independently verifiable SSH approvals. One JSON record per line."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import tempfile
from pathlib import Path

from . import approvals, core, review

FORMAT = "rattle-frost-history/1"


class Refused(ValueError):
    pass


def _encode(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def digest(record):
    # Include the signature itself in the next link and in the external pin.
    return hashlib.sha256(_encode(record)).hexdigest()


def contract_index(crate):
    """Keep content digests, without copying function bodies into the log."""
    src = crate / "src"
    if not any(src.rglob("*.rt")):
        raise ValueError(f"no Rattle source under {src}")
    headers = {}
    for fn in core.read_functions(src):
        if "{" in fn.clauses:
            name = f"{Path(fn.file).relative_to(crate).as_posix()}::{fn.path}"
            headers.setdefault(name, []).append(fn.header)
    index = {name: digest(sorted(values)) for name, values in headers.items()}
    for path in sorted((crate / "specs").rglob("*.antt")):
        index[path.relative_to(crate).as_posix()] = hashlib.sha256(path.read_bytes()).hexdigest()
    return index


def _unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise Refused("duplicate field in history")
        result[key] = value
    return result


def _verify(record, signers, number, previous, crate):
    if not isinstance(record, dict) or not isinstance(record.get("signature"), str):
        raise Refused(f"entry {number}: signed approval required")
    signer = record.get("approved_by")
    if not isinstance(signer, str) or not signer.strip():
        raise Refused(f"entry {number}: missing signer")
    try:
        approvals.verify(record, signers, signer)
    except approvals.SignatureError as err:
        raise Refused(f"entry {number}: {err}") from err
    link = record.get("history")
    if (record.get("format") != "rattle-frost-approval/1" or not isinstance(link, dict)
            or link.get("format") != FORMAT or link.get("sequence") != number
            or "previous" not in link or link["previous"] != previous
            or not isinstance(link.get("contracts"), dict)):
        raise Refused(f"entry {number}: invalid history link")
    if record["crate"] != record["manifest"]["crate"] or (crate and record["crate"] != crate):
        raise Refused(f"entry {number}: crate mismatch")


def read(path, signers, expected=None):
    records = []
    head = None
    with path.open("rb") as stream:
        for number, line in enumerate(stream, 1):
            if not line.endswith(b"\n"):
                raise Refused(f"entry {number}: missing final newline in history")
            try:
                record = json.loads(line, object_pairs_hook=_unique)
                _verify(record, signers, number, head, records[0]["crate"] if records else None)
                head = digest(record)
            except Refused:
                raise
            except (ValueError, KeyError, TypeError, RecursionError) as err:
                raise Refused(f"invalid history entry {number}") from err
            records.append(record)
    if not records:
        raise Refused("empty history")
    if expected is not None and expected != head:
        raise Refused("history head does not match the trusted pin")
    return records


def append(path: Path, crate: Path, signer: str, key: str, signers: str,
           expected: str | None = None, label: str | None = None):
    if label is not None and (not label.strip() or not label.isprintable()):
        raise ValueError("expected a printable, nonempty release label")
    # Serialize cooperating writers across verification, signing and appending.
    lock = path.with_name(path.name + ".lock")
    try:
        lock.touch(exist_ok=False)
    except FileExistsError as err:
        raise Refused(f"history locked: {lock}") from err
    try:
        if path.is_symlink():
            raise Refused("refusing to append through a symlink")
        records = read(path, signers, expected) if path.exists() else []
        if not records and expected is not None:
            raise Refused("missing pinned history")
        crate = crate.resolve()
        if records and crate.name != records[0]["crate"]:
            raise Refused("history belongs to a different crate")
        contracts = contract_index(crate)
        record = approvals.make(core.build_manifest(crate), signer)
        previous = digest(records[-1]) if records else None
        number = len(records) + 1
        record["history"] = {"format": FORMAT, "sequence": number, "previous": previous,
                             "contracts": contracts, "label": label}
        approvals.sign(record, key)
        _verify(record, signers, number, previous, crate.name)
        # Keep the last verified file intact on a short write or failed sync.
        # Stage on the same filesystem so publication is atomic.
        with tempfile.TemporaryDirectory(dir=path.parent) as staging:
            pending = Path(staging) / "pending"
            with pending.open("xb") as stream:
                if records:
                    with path.open("rb") as source:
                        shutil.copyfileobj(source, stream)
                    shutil.copymode(path, pending)
                else:
                    pending.chmod(0o600)
                stream.write(_encode(record) + b"\n")
                stream.flush()
                os.fsync(stream.fileno())
            if records:
                os.replace(pending, path)
            else:
                os.link(pending, path)  # Never overwrite a file created while signing.
        return record
    finally:
        lock.unlink()


def contract_changes(old, new):
    changes = []
    for name in sorted(old.keys() | new.keys()):
        if old.get(name) != new.get(name):
            action = "added" if name not in old else "removed" if name not in new else "changed"
            changes.append(f"{action} {name}")
    return changes


def summary(records, pinned):
    rows = core.load_rows()
    entries = []
    previous = None
    for record in records:
        link = record["history"]
        changes, edits, removed = [], [], []
        if previous:
            changes = review.changes(previous["manifest"], record["manifest"], rows)
            removed = sorted(set(previous["manifest"]["foreign"]) - set(record["manifest"]["foreign"]))
            edits = contract_changes(previous["history"]["contracts"], link["contracts"])
        entries.append({
            "sequence": link["sequence"], "id": digest(record), "previous": link["previous"],
            "signer": record["approved_by"], "approved_at": record["approved_at"],
            "label": link["label"], "capabilities": record["manifest"]["capabilities"],
            "foreign": record["manifest"]["foreign"],
            "commit": record["commit"], "fingerprint": record["fingerprint"],
            "wider": [l for c in changes for l in review.describe_change(c, rows, True)],
            "narrower": [l for c in changes for l in review.describe_change(c, rows, False)]
                        + [f"{name}: removed foreign function" for name in removed],
            "contracts": edits, "contract_count": len(link["contracts"]),
        })
        previous = record
    return {"crate": records[0]["crate"], "head": entries[-1]["id"], "pinned": pinned,
            "entries": entries}


def render(data):
    lines = [f"{data['crate']}: signatures and links verified"]
    for entry in data["entries"]:
        commit = (entry["commit"] or "unknown")[:12]
        label = f" {entry['label']}" if entry["label"] else ""
        lines.append(f"#{entry['sequence']}{label} {entry['approved_at']} {entry['signer']} "
                     f"HEAD {commit} effects {entry['fingerprint']} contracts {entry['contract_count']}")
        if entry["sequence"] == 1:
            lines.extend(f"  baseline: {effect}" for effect in entry["capabilities"])
        elif not any(entry[key] for key in ("wider", "narrower", "contracts")):
            lines.append("  No capability or contract changes detected.")
        for key in ("wider", "narrower", "contracts"):
            lines.extend(f"  {key}: {change}" for change in entry[key])
    lines.append(f"History head: {data['head']}")
    if not data["pinned"]:
        lines.append("Unpinned: a missing tail cannot be detected. Compare with a trusted --expect-head.")
    return "\n".join(lines)
