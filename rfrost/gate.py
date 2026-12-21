# Copyright 2026 Keith Adler
# SPDX-License-Identifier: Apache-2.0

"""Combine trusted CI inputs and approval histories with source review."""

from __future__ import annotations

import json
import re
import tempfile
from pathlib import Path

from . import core, history, review


def _unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate gate field: {key}")
        result[key] = value
    return result


def load(path):
    config = json.loads(path.read_text(), object_pairs_hook=_unique)
    if (not isinstance(config, dict) or set(config) != {"allowed_signers", "crates"}
            or not isinstance(config["allowed_signers"], str) or not config["allowed_signers"]
            or not isinstance(config["crates"], dict) or not config["crates"]):
        raise ValueError("gate requires allowed_signers and a nonempty crates object")
    pins = {}
    for name, entry in config["crates"].items():
        rel = Path(name)
        if (rel.is_absolute() or ".." in rel.parts or rel.as_posix() != name
                or not isinstance(entry, dict) or set(entry) != {"history", "head"}
                or not isinstance(entry["history"], str) or not entry["history"]
                or not isinstance(entry["head"], str) or not re.fullmatch("[a-f0-9]{64}", entry["head"])):
            raise ValueError(f"invalid gate entry for {name!r}: expected relative crate path, history and head")
        pins[name] = (path.parent / entry["history"], entry["head"])
    return path.parent / config["allowed_signers"], pins


def resolve(top, rev):
    return review.git(top, "rev-parse", "--verify", "--end-of-options", f"{rev}^{{commit}}").strip()


def affected(files):
    """Use Git paths on both sides of moves, independent of the checkout."""
    for name, _ in files:
        path = Path(name)
        folder = {".rt": "src", ".antt": "specs"}.get(path.suffix)
        if folder:
            parent = next((p for p in path.parents if p.name == folder), None)
            if parent:
                yield parent.parent.as_posix()


class Sources:
    """Read exact tracked source blobs. Archive attributes cannot omit files."""

    def __init__(self, top, revision, rel):
        self.tmp = tempfile.TemporaryDirectory(prefix="rfrost-gate-")
        self.path = Path(self.tmp.name)
        self.manifest = None
        try:
            paths = [f":(literal){(Path(rel) / d).as_posix()}" for d in ("src", "specs")]
            listing = review.git(top, "ls-tree", "-r", "-z", revision, "--", *paths)
            for item in listing.split("\0"):
                if not item:
                    continue
                metadata, name = item.split("\t", 1)
                mode, kind, oid = metadata.split()
                if kind != "blob" or mode not in ("100644", "100755"):
                    raise ValueError(f"unsupported link or submodule in reviewed sources: {name}")
                if not name.endswith((".rt", ".antt")):
                    continue
                dest = self.path / Path(name).relative_to(rel)
                dest.parent.mkdir(exist_ok=True, parents=True)
                with dest.open("xb") as out:
                    out.write(review.git(top, "cat-file", "blob", oid, binary=True))
            if any((self.path / "src").rglob("*.rt")):
                self.manifest = core.build_manifest(self.path, core.load_rows())
        except BaseException:
            self.close()
            raise

    def close(self):
        self.tmp.cleanup()


def approval(rel, src, signers, pins, rows):
    if rel not in pins:
        return False, "No trusted history configured for this crate."
    if src.manifest is None:
        return False, "No tracked Rattle source at the review commit."
    path, head = pins[rel]
    try:
        latest = history.read(path, signers, head)[-1]
    except (OSError, ValueError) as err:
        return False, f"Could not verify pinned history: {err}"
    # The protected configuration binds the repository path to the history
    # digest, including for root crates checked out under a different name.
    if rel != "." and latest["crate"] != Path(rel).name:
        return False, "History belongs to a different crate."
    edits = history.contract_changes(latest["history"]["contracts"], history.contract_index(src.path))
    changes = review.changes(latest["manifest"], src.manifest, rows)
    wider = [line for c in changes for line in review.describe_change(c, rows, True)]
    detail = f"{latest['approved_by']} at {head[:12]}"
    if edits or wider:
        return False, f"Outside approval by {detail}: " + "; ".join(edits + wider)
    return True, f"Within pinned approval by {detail}."


def report(base, head, proof, approvals, results, allow_wider, policies, frozen):
    failures = sorted({r["ruleId"] for r in results if r["level"] == "error"
                       and not (allow_wider and r["ruleId"] == "RF001")})
    wider = sum(r["ruleId"] == "RF001" for r in results)
    quality = sum(r["ruleId"] in ("RF101", "RF102") for r in results)
    checks = [
        ("Proof job", "reported" if proof == head else "blocked" if proof else "missing",
         "CI supplied the reviewed commit." if proof == head else "Expected a successful job for " + head),
        ("Capability diff", "advisory" if allow_wider else "blocked" if "RF001" in failures else "pass",
         f"Widening findings against base: {wider}"),
        ("Contract quality", "blocked" if set(failures) & {"RF101", "RF102"} else "pass", f"New errors: {quality}"),
        ("Policy", "blocked" if "RF002" in failures else "pass" if policies else "not configured",
         f"Policy files: {len(policies)}"),
    ]
    if frozen:
        checks.append(("Frozen specs", "blocked" if "RF004" in failures else "pass", "Compared with base"))
    checks.extend((f"Approval for {rel}", "pass" if ok else "blocked", detail)
                  for rel, ok, detail in approvals)
    return {"format": "rattle-frost-decision/1", "base": base, "head": head,
            "proof_commit": proof, "proof_verified_by_frost": False, "policies": policies, "decision": "block" if failures else "pass",
            "blocking_rules": failures, "checks": [dict(check=c, status=s, detail=d) for c, s, d in checks],
            "findings": results}


def markdown(data):
    def escape(value):
        return value.replace("|", "\\|").replace("\n", " ").replace("<", "&lt;")
    lines = [f"### Decision: {data['decision'].upper()}\n", "| Check | Status | Detail |", "|---|---|---|"]
    for check in data["checks"]:
        lines.append("| " + " | ".join(escape(check[k]) for k in ("check", "status", "detail")) + " |")
    lines.append("\nThe proof status is supplied by CI. Frost checks the commit ID only.\n")
    return "\n".join(lines)
