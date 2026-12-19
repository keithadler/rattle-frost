# Copyright 2026 Keith Adler
# SPDX-License-Identifier: Apache-2.0

"""Business rules over what a crate may do, frost-style.

A policy is a text file of rules, one per line. Each rule may end with
`because "..."`, and that reason is printed when the rule fires.

    require main to be limited
    forbid the network                       because "this tool never talks to anything"
    forbid opening files in "parser"
    allow only the network in "greeting"
    forbid calls "unlinkat", "renameat2"
    forbid unrestricted paths except "tests"
    forbid foreign functions except "crc32"
    at most 2 unrestricted paths
    forbid unreadable limits
    require a table
    forbid unused allowances                  (read from source, not proved)
    forbid files "/etc/*"                     (read from source, not proved)
    forbid hosts "*"                          (read from source, not proved)
    forbid reading the environment "AWS_*"    (read from source, not proved)
    forbid computed paths                     (read from source, not proved)

Rules about capabilities are checked against what's proved. Rules marked
"read from source" are checked against what the source names, which no
proof covers, and their findings say so.
"""

from __future__ import annotations

import fnmatch
import hashlib
import os
import re
from dataclasses import dataclass, field
from pathlib import Path

from . import core

SITE_DIR = "/etc/rattle-frost/policy.d"

# Capability words, as a policy writes them, and the groups they name.
CAPABILITIES: dict[str, tuple[set[str], set[str]]] = {
    # name: (system-call groups, flags)
    "the network": ({"net"}, set()),
    "network": ({"net"}, set()),
    "opening files": ({"fs_open"}, set()),
    "changing files": ({"fs_write"}, set()),
    "file metadata": ({"fs_meta", "fs_read"}, set()),
    "writing": ({"write_fd"}, set()),
    "reading": ({"read_fd"}, set()),
    "starting processes": ({"run"}, set()),
    "changing privileges": ({"privilege"}, set()),
    "randomness": ({"random"}, set()),
    "sleeping": ({"time"}, set()),
    "clocks": ({"time"}, set()),
    "identity": ({"identity"}, set()),
    "descriptors": ({"fd"}, set()),
    "other system calls": ({"other"}, set()),
    "any system call": ({"*"}, set()),
    "system calls": ({"*"}, set()),
    "panics": (set(), {"panic"}),
    "heap aborts": (set(), {"heap_abort"}),
    "threads": (set(), {"spawn"}),
}


@dataclass
class Rule:
    text: str
    line: int
    source: str
    kind: str
    because: str | None = None
    capability: str | None = None
    calls: list = field(default_factory=list)
    path: str | None = None
    names: list = field(default_factory=list)
    count: int = 0


@dataclass
class Finding:
    rule: Rule
    message: str
    where: str | None = None
    proved: bool = True
    repair: str | None = None


class PolicyError(ValueError):
    pass


def _quoted(text: str) -> list[str]:
    return re.findall(r'"([^"]*)"', text)


def parse(text: str, source: str = "<policy>") -> list[Rule]:
    rules = []
    caps = "|".join(sorted((re.escape(c) for c in CAPABILITIES), key=len, reverse=True))
    for n, raw in enumerate(text.splitlines(), 1):
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        because = None
        bm = re.search(r'\s+because\s+"([^"]*)"\s*$', line)
        if bm:
            because, line = bm.group(1), line[:bm.start()].strip()
        r = lambda kind, **kw: Rule(raw.strip(), n, source, kind, because, **kw)  # noqa: E731
        m = re.fullmatch(r"require main to be (limited|total)", line)
        if m:
            rules.append(r("require_main", capability=m.group(1)))
            continue
        if line == "require a table":
            rules.append(r("require_table"))
            continue
        if line == "forbid unreadable limits":
            rules.append(r("forbid_unreadable"))
            continue
        if line == "forbid unused allowances":
            rules.append(r("forbid_unused"))
            continue
        if line == "forbid computed paths":
            rules.append(r("forbid_computed", capability="file"))
            continue
        if line == "forbid computed hosts":
            rules.append(r("forbid_computed", capability="host"))
            continue
        m = re.fullmatch(r"at most (\d+) unrestricted paths?", line)
        if m:
            rules.append(r("at_most_unrestricted", count=int(m.group(1))))
            continue
        m = re.fullmatch(r"forbid unrestricted paths(?: except (.+))?", line)
        if m:
            rules.append(r("forbid_unrestricted", names=_quoted(m.group(1) or "")))
            continue
        m = re.fullmatch(r"forbid foreign functions(?: except (.+))?", line)
        if m:
            rules.append(r("forbid_foreign", names=_quoted(m.group(1) or "")))
            continue
        m = re.fullmatch(r"forbid (files|hosts) (.+)", line)
        if m:
            rules.append(r("forbid_resource", capability=m.group(1)[:-1], names=_quoted(m.group(2))))
            continue
        m = re.fullmatch(r"forbid reading the environment (.+)", line)
        if m:
            rules.append(r("forbid_resource", capability="env", names=_quoted(m.group(1))))
            continue
        m = re.fullmatch(r'forbid calls (.+?)(?: in "([^"]*)")?', line)
        if m:
            rules.append(r("forbid", calls=_quoted(m.group(1)), path=m.group(2)))
            continue
        m = re.fullmatch(rf'forbid ({caps})(?: in "([^"]*)")?', line)
        if m:
            rules.append(r("forbid", capability=m.group(1), path=m.group(2)))
            continue
        m = re.fullmatch(rf'allow only ((?:(?:{caps}|calls (?:"[^"]*"(?:,\s*)?)+)(?:,\s*|\s+and\s+)?)+) in "([^"]*)"', line)
        if m:
            spec = m.group(1)
            calls = _quoted(spec)
            rest = re.sub(r'calls\s+(?:"[^"]*"(?:,\s*)?)+', ",", spec)
            names = [p.strip() for p in re.split(r",|\band\b", rest) if p.strip() in CAPABILITIES]
            rules.append(r("allow_only", names=names, calls=calls, path=m.group(2)))
            continue
        raise PolicyError(f"{source}:{n}: can't read this rule: {raw.strip()}")
    return rules


def load(paths: list[str], automated: bool = False) -> tuple[list[Rule], list[str]]:
    """Rules from the given files, plus every site policy. Returns (rules, digests applied)."""
    files = [Path(p) for p in paths]
    site = Path(os.environ.get("RATTLE_FROST_POLICY_DIR", SITE_DIR))
    if site.is_dir():
        files += sorted(site.glob("*.policy"))
    rules, applied = [], []
    for f in files:
        text = f.read_text()
        rules += parse(text, str(f))
        applied.append(f"{f} sha256:{hashlib.sha256(text.encode()).hexdigest()[:16]}")
    return rules, applied


def _atoms_matching(atoms: set[str], rule: Rule, rows: dict) -> set[str]:
    """The atoms in ATOMS that the rule's capability or calls name."""
    hit = set()
    if rule.calls:
        for a in atoms:
            if a.startswith("sys:") and a[4:].split("@")[0] in rule.calls:
                hit.add(a)
        for c in rule.calls:
            linux = rows.get(c, {}).get("linux")
            for a in atoms:
                if a.startswith("sys:") and rows.get(a[4:].split("@")[0], {}).get("linux") == linux \
                        and linux and c not in rows:
                    hit.add(a)
    if rule.capability in CAPABILITIES:
        groups, flags = CAPABILITIES[rule.capability]
        for a in atoms:
            if a.startswith("sys:"):
                linux = rows.get(a[4:].split("@")[0], {}).get("linux", a[4:])
                if "*" in groups or core.group_of(linux)[0] in groups:
                    hit.add(a)
            elif a in flags:
                hit.add(a)
    return hit


def _allowed_by(names: list[str], calls: list[str], atom: str, rows: dict) -> bool:
    if atom in ("map", "unmap", "futex", "heap_abort", "spawn", "panic"):
        return True  # allow only ... speaks of system calls
    row = atom[4:].split("@")[0]
    if row in calls:
        return True
    linux = rows.get(row, {}).get("linux", row)
    for n in names:
        groups, _ = CAPABILITIES[n]
        if "*" in groups or core.group_of(linux)[0] in groups:
            return True
    return False


def scope_atoms(manifest: dict, path: str | None, rows: dict) -> tuple[set[str], str]:
    """What code under PATH (or anywhere) may do, and where that comes from."""
    u = core.Universe(rows)
    everything = set(u.all)
    prog = manifest["program"]
    table = core.table_by_path(manifest)
    program_atoms = set(prog.get("atoms", [])) if prog["kind"] != "library" else None
    entries = {e["path"]: e for e in manifest["table"]["entries"]}
    if path is None:
        if program_atoms is not None:
            return program_atoms, f"main ({prog.get('where')})"
        atoms = set(manifest["table_atoms"])
        if manifest["unrestricted_paths"] or not manifest["table"].get("covers_whole_crate"):
            atoms = everything
        return atoms, "the crate's table"
    atoms = core.resolve(path, table, everything) if manifest["table"]["present"] else everything
    key = None
    for e in table:
        k = "" if e == "(whole crate)" else e
        if k == "" or path == k or path.startswith(k + "::"):
            if key is None or len(k) > len("" if key == "(whole crate)" else key):
                key = e
    where = f"specs/Allows.antt:{entries[key]['line']}" if key in entries else "no table entry"
    if program_atoms is not None and prog["kind"] in ("limited", "total"):
        atoms &= program_atoms
    return atoms, where


def check(manifest: dict, rules: list[Rule], rows: dict, analysis=None, automated: bool = False) -> list[Finding]:
    findings = []
    prog = manifest["program"]
    u = core.Universe(rows)

    def say(atoms):
        return "; ".join(core.describe_atoms(atoms, rows))

    for rule in rules:
        k = rule.kind
        if k == "require_main":
            if prog["kind"] == "library":
                findings.append(Finding(rule, "this is a library; it has no main"))
            elif rule.capability == "limited" and prog["kind"] not in ("limited", "total"):
                findings.append(Finding(rule, f"main has no limit this tool can read ({prog['kind']})",
                                        prog.get("where"),
                                        repair="give main a spec { λ run. limited_to (...) this-clauses run }"))
            elif rule.capability == "total" and prog["kind"] != "total":
                findings.append(Finding(rule, "main isn't #[total]", prog.get("where")))
        elif k == "require_table":
            if not manifest["table"]["present"]:
                findings.append(Finding(rule, "the crate has no specs/Allows.antt",
                                        repair='add specs/Allows.antt with a ("", no_more) entry'))
            elif not manifest["table"].get("covers_whole_crate"):
                findings.append(Finding(rule, 'the table has no "" entry, so unlisted code may do anything',
                                        "specs/Allows.antt", repair='add ("", no_more) to the table'))
        elif k == "forbid_unreadable":
            notes = [n for n in prog.get("notes", []) if "counted as anything" in n]
            if prog["kind"] == "io_contract":
                findings.append(Finding(rule, "main's IO contract can't be read as a limit", prog.get("where")))
            for n in notes:
                findings.append(Finding(rule, n, prog.get("where")))
            for e in manifest["table"]["entries"]:
                for n in e.get("notes", []):
                    findings.append(Finding(rule, f"{e['path']}: {n}", f"specs/Allows.antt:{e.get('line')}"))
        elif k == "forbid_unrestricted":
            for e in manifest["table"]["entries"]:
                if e["path"] in manifest["unrestricted_paths"] and e["path"] not in rule.names:
                    findings.append(Finding(rule, f"{e['path']} is unrestricted",
                                            f"specs/Allows.antt:{e.get('line')}",
                                            repair=f"replace {e['path']}'s allowance with calls_named [ ... ]"))
        elif k == "at_most_unrestricted":
            n = len(manifest["unrestricted_paths"])
            if n > rule.count:
                findings.append(Finding(rule, f"{n} paths are unrestricted: "
                                        + ", ".join(manifest["unrestricted_paths"][:8])))
        elif k == "forbid_foreign":
            for o in manifest["outside_table"]:
                if o["reason"].startswith("foreign") and o["function"] not in rule.names:
                    findings.append(Finding(rule, f"foreign function {o['function']} is taken on trust",
                                            o["where"]))
        elif k == "forbid":
            atoms, where = scope_atoms(manifest, rule.path, rows)
            hit = _atoms_matching(atoms, rule, rows)
            if hit:
                scope = f'in "{rule.path}"' if rule.path else "anywhere"
                why = ""
                if atoms >= set(u.all):
                    why = " (nothing limits it, so nothing proves it doesn't)"
                findings.append(Finding(rule, f"{scope} it may {say(hit)}{why}", where,
                                        repair=None if why else _repair_remove(hit, rule, where)))
        elif k == "allow_only":
            atoms, where = scope_atoms(manifest, rule.path, rows)
            extra = {a for a in atoms if not _allowed_by(rule.names, rule.calls, a, rows)}
            if extra:
                findings.append(Finding(rule, f'in "{rule.path}" it may also {say(extra)}', where,
                                        repair=_repair_remove(extra, rule, where)))
        elif k in ("forbid_unused", "forbid_resource", "forbid_computed"):
            if analysis is None:
                continue
            if k == "forbid_unused":
                for p, info in analysis.paths.items():
                    if info["unused"]:
                        findings.append(Finding(rule, f"{p} allows {', '.join(c[4:] for c in info['unused'])} "
                                                f"but no call in it matched them",
                                                f"specs/Allows.antt:{info['line']}", proved=False))
            elif k == "forbid_resource":
                for r in analysis.resources:
                    if r["kind"] == rule.capability and r["literal"] and \
                            any(fnmatch.fnmatchcase(r["value"], g) for g in rule.names):
                        findings.append(Finding(rule, f"{r['function']} names {r['kind']} {r['value']} "
                                                f"({r['call']})", r["where"], proved=False))
            else:
                for r in analysis.resources:
                    if r["kind"] == rule.capability and not r["literal"]:
                        findings.append(Finding(rule, f"{r['function']} computes a {r['kind']} at run time "
                                                f"({r['call']})", r["where"], proved=False))
    if automated:
        for f in findings:
            f.repair = None
    return findings


def _repair_remove(atoms: set[str], rule: Rule, where: str) -> str | None:
    calls = sorted({a[4:].split("@")[0] for a in atoms if a.startswith("sys:")})
    if not calls or len(calls) > 12:
        return None
    return (f"narrowest change: take {', '.join(calls)} out of the allowance at {where}. "
            f"Deleting this rule instead would allow all of it.")


def print_findings(findings: list[Finding], applied: list[str]) -> None:
    for a in applied:
        print(f"policy {a}")
    if not findings:
        print("ok: every rule holds")
        return
    print(f"REFUSED: {len(findings)} finding{'s' if len(findings) != 1 else ''}")
    for f in findings:
        tag = "" if f.proved else "  [read from source, not proved]"
        print(f"\n  {f.rule.source}:{f.rule.line}  {f.rule.text}{tag}")
        print(f"    {f.message}" + (f"  ({f.where})" if f.where else ""))
        if f.rule.because:
            print(f"    because: {f.rule.because}")
        if f.repair:
            print(f"    {f.repair}")


def starter(manifest: dict, rows: dict, analysis=None) -> str:
    """A policy that describes what a crate does today: the first step is never a blank file."""
    out = [f"# Starter policy for {manifest['crate']}, written by rattle-frost from what it may do today.",
           "# Tighten it; every rule that holds now will hold until a change widens the crate.", ""]
    prog = manifest["program"]
    if prog["kind"] in ("limited", "total"):
        out.append(f"require main to be {prog['kind']}")
    if manifest["table"]["present"] and manifest["table"].get("covers_whole_crate"):
        out.append("require a table")
    atoms, _ = scope_atoms(manifest, None, rows)
    for cap in ("the network", "opening files", "changing files", "starting processes",
                "changing privileges", "randomness"):
        if not _atoms_matching(atoms, Rule("", 0, "", "forbid", capability=cap), rows):
            out.append(f"forbid {cap}")
    foreign = manifest["foreign"]
    out.append("forbid foreign functions" + (" except " + ", ".join(f'"{f}"' for f in foreign) if foreign else ""))
    n = len(manifest["unrestricted_paths"])
    out.append(f"at most {n} unrestricted paths" if n else "forbid unrestricted paths")
    for e in manifest["table"]["entries"]:
        calls = sorted({a[4:] for a in e["atoms"] if a.startswith("sys:")})
        if calls and e["path"] not in manifest["unrestricted_paths"] and e["path"] != "(whole crate)":
            out.append(f'allow only calls {", ".join(chr(34) + c + chr(34) for c in calls)} in "{e["path"]}"')
    if analysis is not None:
        for kind, word in (("file", "files"), ("host", "hosts")):
            seen = sorted({r["value"] for r in analysis.resources if r["kind"] == kind and r["literal"]})
            if not seen:
                out.append(f'forbid {word} "*"')
    return "\n".join(out) + "\n"
