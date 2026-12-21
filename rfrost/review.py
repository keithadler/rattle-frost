# Copyright 2026 Keith Adler
# SPDX-License-Identifier: Apache-2.0

"""Reviewing changes: git revisions, every crate a change touches, SARIF and Markdown.

`REV:PATH` names a crate as it was at a git revision, read with `git archive`
into a temporary folder, so nothing is checked out.
"""

from __future__ import annotations

from collections import Counter
import io
import json
import re
import subprocess
import tarfile
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

from . import challenge, contracts, core, quality

REV_SPEC = re.compile(r"^(?P<rev>[^:\s]+):(?P<path>.*)$")


def git(repo: Path, *args: str, binary: bool = False):
    out = subprocess.run(["git", "-C", str(repo), *args], capture_output=True, timeout=120)
    if out.returncode != 0:
        raise RuntimeError(f"git {' '.join(args)}: {out.stderr.decode(errors='replace').strip()}")
    return out.stdout if binary else out.stdout.decode()


def repo_root(start: Path) -> Path:
    return Path(git(start, "rev-parse", "--show-toplevel").strip())


class Snapshot:
    """A crate's folder as it was at REV, kept alive until closed."""

    def __init__(self, repo: Path, rev: str, rel: str):
        self.tmp = tempfile.TemporaryDirectory(prefix="rattle-frost-")
        data = git(repo, "archive", "--format=tar", rev, "--", rel, binary=True)
        with tarfile.open(fileobj=io.BytesIO(data)) as tar:
            safe = [m for m in tar.getmembers()
                    if not m.name.startswith("/") and ".." not in Path(m.name).parts
                    and (m.isfile() or m.isdir())]
            try:
                tar.extractall(self.tmp.name, members=safe, filter="data")
            except TypeError:  # Python without extraction filters
                tar.extractall(self.tmp.name, members=safe)
        self.path = Path(self.tmp.name) / rel
        commit = git(repo, "rev-parse", "--verify", f"{rev}^{{commit}}").strip()
        self.commit = commit

    def close(self):
        self.tmp.cleanup()


_snapshots: list[Snapshot] = []


def is_rev_spec(arg: str, cwd: Path | None = None) -> bool:
    if Path(arg).exists():
        return False
    m = REV_SPEC.match(arg)
    if not m:
        return False
    try:
        git(cwd or Path.cwd(), "rev-parse", "--verify", "--quiet", f"{m.group('rev')}^{{commit}}")
        return True
    except RuntimeError:
        return False


def manifest_of(arg: str, cwd: Path | None = None) -> dict:
    """A manifest from a crate folder, an approval or manifest JSON, or REV:PATH."""
    cwd = cwd or Path.cwd()
    p = Path(arg)
    if p.is_file() and p.suffix == ".json":
        data = json.loads(p.read_text())
        return data.get("manifest", data)
    if is_rev_spec(arg, cwd):
        m = REV_SPEC.match(arg)
        top = repo_root(cwd)
        rel = str((cwd / m.group("path")).resolve().relative_to(top)) if m.group("path") else "."
        snap = Snapshot(top, m.group("rev"), rel)
        _snapshots.append(snap)
        rows = core.load_rows(top / rel)
        manifest = core.build_manifest(snap.path, rows=rows)
        manifest["commit"] = snap.commit
        manifest["path"] = str(top / rel)
        manifest["revision"] = m.group("rev")
        return manifest
    return core.build_manifest(p)


def close_snapshots():
    while _snapshots:
        _snapshots.pop().close()


# ---------------------------------------------------------------------------
# Structured comparison.

@dataclass
class Change:
    scope: str             # "main", a table path, or a function
    gained: set = field(default_factory=set)
    lost: set = field(default_factory=set)
    note: str | None = None
    file: str | None = None
    line: int | None = None


def changes(old: dict, new: dict, rows: dict) -> list[Change]:
    out = []
    everything = set(core.Universe(rows).all)
    if old["program"]["kind"] != "library" or new["program"]["kind"] != "library":
        a, b = set(old["program"].get("atoms", [])), set(new["program"].get("atoms", []))
        if a != b:
            file, line = _split_where(new["program"].get("where"))
            out.append(Change("main", b - a, a - b, file=file, line=line))
    old_t, new_t = core.table_by_path(old), core.table_by_path(new)
    lines = {e["path"]: e.get("line") for e in new["table"]["entries"]}
    for path in sorted(set(old_t) | set(new_t)):
        a = core.resolve(path, old_t, everything) if old["table"]["present"] else everything
        b = core.resolve(path, new_t, everything) if new["table"]["present"] else everything
        if a != b:
            out.append(Change(path, b - a, a - b, file="specs/Allows.antt", line=lines.get(path)))
    old_out = {o["function"] for o in old["outside_table"]}
    for o in new["outside_table"]:
        if o["function"] not in old_out:
            file, line = _split_where(o["where"])
            out.append(Change(o["function"], note=f"now outside the table: {o['reason']}", file=file, line=line))
    for name in sorted(set(new["foreign"]) - set(old["foreign"])):
        out.append(Change(name, note="new foreign function, taken on trust"))
    return out


def _split_where(where: str | None) -> tuple[str | None, int | None]:
    if not where or ":" not in where:
        return where, None
    f, _, l = where.rpartition(":")
    return f, int(l) if l.isdigit() else None


def is_wider(c: Change) -> bool:
    return bool(c.gained) or bool(c.note)


def describe_change(c: Change, rows: dict, wider: bool = True) -> list[str]:
    if c.note:
        return [f"{c.scope}: {c.note}"]
    atoms = c.gained if wider else c.lost
    return [f"{c.scope}: {line}" for line in core.describe_atoms(atoms, rows)] if atoms else []


# ---------------------------------------------------------------------------
# Every crate a change touches.

def crate_of(path: Path, top: Path) -> Path | None:
    for parent in [path.parent, *path.parent.parents]:
        if parent == top.parent:
            return None
        src = parent / "src"
        if (parent / "specs" / "Allows.antt").exists() or (src.is_dir() and any(src.glob("*.rt"))):
            return parent
        if parent == top:
            return None
    return None


def _contracts(name: str, text: str) -> dict[str, list[core.Function]]:
    contracts = {}
    path = Path(name)
    src = next(parent for parent in path.parents if parent.name == "src")
    for fn in core.parse_functions(src, path, text):
        contracts.setdefault(fn.path, []).append(fn)
    return contracts


def changed_files(top: Path, base: str, head: str | None, crates: list[str] | None):
    """Compare both sides of renames, even when a whole crate disappeared."""
    roots = [Path(c) for c in crates or []]
    paths = [] if Path(".") in roots else [f":(literal){root}" for root in roots]
    args = ["diff", "--name-status", "-z", "--no-renames", base]
    if head:
        args.append(head)
    fields = iter(git(top, *args, "--", *paths).split("\0")[:-1])
    changed = {name: status for status, name in zip(fields, fields, strict=True)}
    if not head:
        extra = git(top, "ls-files", "--others", "--exclude-standard", "-z", "--", *paths)
        changed.update((name, "A") for name in extra.split("\0") if name)
    return sorted(changed.items())


def new_quality_findings(top, base, head, files):
    """Subtract pre-existing findings by function and message, ignoring line shifts."""
    for name, status in files:
        path = Path(name)
        if status == "D" or path.suffix != ".rt" or "src" not in path.parts:
            continue
        if status in ("T", "U") or (not head and (top / name).is_symlink()):
            raise ValueError(f"cannot check contract quality for {name}: file type change or conflict")
        src = next(parent for parent in path.parents if parent.name == "src")
        old = [] if status == "A" else quality.scan(src, name, git(top, "show", f"{base}:{name}"))
        existing = Counter((f.function, f.rule, f.message) for f in old)
        text = git(top, "show", f"{head}:{name}") if head else (top / name).read_text()
        for f in quality.scan(src, name, text):
            key = f.function, f.rule, f.message
            if existing[key]:
                existing[key] -= 1
            else:
                yield f


def changed_challenges(top, base, head, files):
    """Challenge edited headers, including a function whose last clause was removed."""
    for name, status in files:
        path = Path(name)
        if status == "D" or path.suffix != ".rt" or "src" not in path.parts:
            continue
        if status in ("T", "U") or (not head and (top / name).is_symlink()):
            raise ValueError(f"cannot challenge {name}: file type change or conflict")
        old = {} if status == "A" else _contracts(name, git(top, "show", f"{base}:{name}"))
        text = git(top, "show", f"{head}:{name}") if head else (top / name).read_text()
        for key, functions in _contracts(name, text).items():
            previous = old.get(key, [])
            headers = Counter(fn.header for fn in previous)
            had_contract = any("{" in fn.clauses for fn in previous)
            for fn in functions:
                if headers[fn.header]:
                    headers[fn.header] -= 1
                elif had_contract or "{" in fn.clauses:
                    yield challenge.analyze(fn, name)


def contract_changes(top, base, head, files, compare):
    for name, status in files:
        path = Path(name)
        action = {"A": "added", "D": "removed"}.get(status, "changed")
        if path.suffix == ".antt" and "specs" in path.parts:
            yield name, None, f"spec file {action}", ["unknown (external specification)"]
        elif path.suffix == ".rt" and "src" in path.parts:
            if status in ("T", "U") or (not head and (top / name).is_symlink()):
                yield name, None, "cannot compare contracts after file type change or conflict", ["unknown"]
                continue
            old = {} if status == "A" else _contracts(name, git(top, "show", f"{base}:{name}"))
            new = {}
            if status != "D":
                text = git(top, "show", f"{head}:{name}") if head else (top / name).read_text()
                new = _contracts(name, text)
            for key in sorted(old.keys() | new.keys()):
                before, after = old.get(key, []), new.get(key, [])
                old_headers = [fn.header for fn in before if "{" in fn.clauses]
                new_headers = [fn.header for fn in after if "{" in fn.clauses]
                if old_headers == new_headers:
                    continue
                kind = "removed" if not new_headers else "added" if not old_headers else "changed"
                details = []
                if compare:
                    if len(before) == len(after) == 1:
                        details = contracts.compare(before[0], after[0])
                    else:
                        details = ["unknown (missing or ambiguous function)"]
                yield name, after[0].line if after else None, f"contract {kind} for {key}", details


def changed_crates(top: Path, base: str, head: str | None) -> list[str]:
    args = ["diff", "--name-only", base] + ([head] if head else [])
    names = [n for n in git(top, *args).splitlines() if n.endswith((".rt", ".antt", "BUILD.bazel"))]
    crates = set()
    for n in names:
        c = crate_of(top / n, top)
        if c is None and head:
            # Deleted or not in the working tree: guess by folder shape.
            parts = Path(n).parts
            if "src" in parts:
                c = top.joinpath(*parts[:parts.index("src")])
            elif "specs" in parts:
                c = top.joinpath(*parts[:parts.index("specs")])
        if c is not None:
            crates.add(str(c.relative_to(top)))
    return sorted(crates)


# ---------------------------------------------------------------------------
# SARIF and Markdown.

RULES = [
    {"id": "RF104", "name": "ContractChallenge",
     "shortDescription": {"text": "Review a non-unique, inconsistent or unsupported contract"},
     "defaultConfiguration": {"level": "warning"}},
    {"id": "RF005", "name": "MissingProofEvidence",
     "shortDescription": {"text": "Missing or mismatched CI proof commit"},
     "defaultConfiguration": {"level": "error"}},
    {"id": "RF006", "name": "ApprovalRequired",
     "shortDescription": {"text": "The pinned history does not cover this crate"},
     "defaultConfiguration": {"level": "error"}},
    {"id": "RF001", "name": "WidenedCapability",
     "shortDescription": {"text": "A change lets code do more than before"},
     "fullDescription": {"text": "The new version may make system calls or take effects that the old "
                                 "version could not. Each is proved, so the build passes: a person has to "
                                 "decide whether the wider capability is wanted."},
     "defaultConfiguration": {"level": "error"}},
    {"id": "RF002", "name": "PolicyViolation",
     "shortDescription": {"text": "A policy rule doesn't hold"},
     "defaultConfiguration": {"level": "error"}},
    {"id": "RF004", "name": "FrozenSpecChanged",
     "shortDescription": {"text": "A frozen specification changed"},
     "defaultConfiguration": {"level": "error"}},
    {"id": "RF003", "name": "PolicyViolationFromSource",
     "shortDescription": {"text": "A policy rule about the source doesn't hold (not proved)"},
     "defaultConfiguration": {"level": "warning"}},
]


RULES.extend({"id": rule, "name": name, "shortDescription": {"text": title},
              "defaultConfiguration": {"level": level}}
             for rule, (name, title, level) in quality.RULES.items())


def sarif(results: list[dict]) -> dict:
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "rattle-frost", "version": core.VERSION,
                                "informationUri": "https://github.com/keithadler/rattle-frost",
                                "rules": RULES}},
            "results": results,
        }],
    }


def sarif_result(rule: str, message: str, uri: str | None, line: int | None) -> dict:
    level = next(r["defaultConfiguration"]["level"] for r in RULES if r["id"] == rule)
    r = {"ruleId": rule, "level": level, "message": {"text": message}}
    if uri:
        loc = {"physicalLocation": {"artifactLocation": {"uri": uri}}}
        if line:
            loc["physicalLocation"]["region"] = {"startLine": line}
        r["locations"] = [loc]
    return r
