#!/usr/bin/env python3
"""rattle-frost: a frost-style capability layer over Rattle's proved limits.

Rattle proves what a program does. This reads the limits those proofs cover
and says them in plain words a reviewer can approve, compares two versions
by what they may do, and turns the result into a seccomp filter.

It reads source. It does not run Rattle or check a proof: a limit counts
only if the crate's build passes, and this tool assumes it does.

Commands:
  explain  CRATE [--json]               the manifest
  diff     OLD NEW                      what NEW may do that OLD may not (exit 3 if wider)
  approve  CRATE -o FILE --by NAME      record what CRATE may do today
  check    CRATE --approval FILE        refuse if CRATE now does more than approved (exit 3)
  seccomp  CRATE [--log]                a Docker/OCI seccomp profile from the proved limit
"""

from __future__ import annotations

import argparse
import datetime as _dt
import hashlib
import json
import os
import re
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path

HERE = Path(__file__).resolve().parent
EXIT_WIDER = 3

# ---------------------------------------------------------------------------
# Linux's table of calls, as Rattle names its rows.

CALLS_FILE = "logic/linux/calls/src/Calls.antt"
VETTED_RE = re.compile(r'\("([a-z0-9_]+)", Sysno\.([a-z0-9_]+), (any_arguments|tested)\)')


def parse_calls(text: str) -> dict[str, dict]:
    """The `vetted` list: every call name a limit may use, and its Linux call."""
    start = text.find("vetted =")
    end = text.find("abbrev pub allowed", start)
    rows = {}
    for m in VETTED_RE.finditer(text[start:end]):
        rows[m.group(1)] = {"linux": m.group(2).rstrip("_"), "arguments": m.group(3)}
    return rows


ROWS_FILE = "logic/linux/calls/src/Rows.antt"
ROW_RE = re.compile(r'row "([a-z0-9_]+)" Sysno\.([a-z0-9_]+) (\d+)')


def parse_rows(text: str) -> dict[str, dict]:
    """Rows.antt: the rows of Linux's table, including commands like `fcntl_getfd`."""
    return {m.group(1): {"linux": m.group(2).rstrip("_"), "arguments": "row"}
            for m in ROW_RE.finditer(text)}


def load_rows(crate: Path | None = None) -> dict[str, dict]:
    """Call names from the Rattle checkout that holds CRATE, else the bundled copy."""
    if crate is not None:
        for parent in [crate, *crate.parents]:
            calls, rows_file = parent / CALLS_FILE, parent / ROWS_FILE
            if calls.is_file() and rows_file.is_file():
                rows = parse_rows(rows_file.read_text())
                rows.update(parse_calls(calls.read_text()))
                if rows:
                    return rows
    return json.loads((HERE / "rows.json").read_text())["rows"]


# Effects that aren't system calls, in Rattle's own words.
FLAGS = {
    "panic": "panic (print a message to standard error and exit)",
    "heap_abort": "abort when the heap runs out",
    "map": "map and remap memory pages",
    "unmap": "unmap memory pages",
    "futex": "wait for and wake threads",
    "spawn": "start threads",
}
FLAG_ORDER = ["spawn", "panic", "heap_abort", "map", "unmap", "futex"]
# THREAT_MODEL_DETAILS.md: "a verdict ignores a ban on mapping, spawning or waiting".
VERDICT_IGNORES = frozenset({"spawn", "map", "unmap", "futex"})

# Plain-English groups for system calls. First match wins.
GROUPS: list[tuple[str, str, re.Pattern]] = [
    ("run", "start or signal other processes",
     re.compile(r"^(execve|execveat|fork|vfork|clone|clone3|kill|tkill|tgkill|pidfd_.*|ptrace|process_vm_.*|wait4|waitid)$")),
    ("fd", "close or duplicate descriptors",
     re.compile(r"^(close|close_range|dup|dup2|dup3|fcntl|poll|ppoll|select|pselect6|epoll_.*)$")),
    ("net", "use the network",
     re.compile(r"^(socket|socketpair|connect|bind|listen|accept|accept4.*|send.*|recv.*|shutdown|getsockname|getpeername|[gs]etsockopt.*)$")),
    ("write_fd", "write to open descriptors (a file, pipe, socket or terminal it already holds)",
     re.compile(r"^(write|writev|pwrite.*)$")),
    ("read_fd", "read from open descriptors",
     re.compile(r"^(read|readv|pread.*|preadv.*|lseek)$")),
    ("fs_write", "create, change or delete files",
     re.compile(r"^(creat|unlink.*|rename.*|mkdir.*|rmdir|link.*|symlink.*|truncate|ftruncate|fallocate|ch(mod|own).*|fch(mod|own).*|lch(own).*|utime.*|futimesat|setxattr.*|lsetxattr|fsetxattr|removexattr.*|lremovexattr|fremovexattr|mknod.*|copy_file_range|sendfile|splice|tee|sync.*|fsync|fdatasync)$")),
    ("fs_open", "open files",
     re.compile(r"^(open|openat|openat2|open_by_handle_at|name_to_handle_at)$")),
    ("fs_read", "list directories and read links or attributes",
     re.compile(r"^(readlink.*|getdents.*|getxattr.*|lgetxattr|fgetxattr|listxattr.*|llistxattr|flistxattr|cachestat)$")),
    ("fs_meta", "look at file metadata",
     re.compile(r"^(stat|lstat|fstat|newfstatat|statx|statfs|fstatfs|access|faccessat.*|file_getattr|getcwd)$")),
    ("fs_setattr", "change file attributes or its working directory",
     re.compile(r"^(file_setattr|chdir|fchdir|chroot|umask)$")),
    ("time", "read clocks or sleep",
     re.compile(r"^(nanosleep|clock_.*|gettimeofday|time|timer.*|alarm|setitimer|getitimer)$")),
    ("random", "read randomness",
     re.compile(r"^getrandom$")),
    ("identity", "read user, group or process identity",
     re.compile(r"^(get(e?[ug]id|res[ug]id|groups|pid|ppid|tid|pgid|pgrp|sid)|uname)$")),
    ("privilege", "change identity or privileges",
     re.compile(r"^(set(e?[ug]id|res[ug]id|re[ug]id|groups|fs[ug]id|sid|pgid)|capset|prctl.*|seccomp|landlock.*|unshare|setns|mount|umount2|pivot_root|personality|keyctl.*|add_key|request_key)$")),
]


def group_of(linux_name: str) -> tuple[str, str]:
    for key, words, pattern in GROUPS:
        if pattern.match(linux_name):
            return key, words
    return "other", "make other system calls"


# ---------------------------------------------------------------------------
# Effect sets. An atom is a flag, a row ("sys:openat"), or a row on one
# number ("sys:write@2"). Every reading is an upper bound: anything this
# can't read counts as "anything", never as nothing.

@dataclass
class Effects:
    atoms: frozenset = frozenset()
    notes: tuple = ()

    def __or__(self, other: "Effects") -> "Effects":
        return Effects(self.atoms | other.atoms, self.notes + other.notes)


class Universe:
    def __init__(self, rows: dict[str, dict]):
        self.rows = rows
        self.syscalls = frozenset(f"sys:{r}" for r in rows)
        self.all = self.syscalls | frozenset(FLAGS)

    def anything(self, note: str | None = None) -> Effects:
        return Effects(self.all, (note,) if note else ())


def tokenize(text: str) -> list[str]:
    return re.findall(r'"[^"]*"|\(|\)|∪|\[|\]|,|λ|\.|[A-Za-z_][\w.]*|\d+', text)


class EffectParser:
    """Reads the body of `limited_to (λ _ _. BODY) this-clauses run`."""

    WORDS = {
        "no_effects": lambda u: Effects(),
        "any_effects": lambda u: Effects(u.all),
        "system_calls": lambda u: Effects(u.syscalls),
        "panics": lambda u: Effects(frozenset({"panic"})),
        "spawns": lambda u: Effects(frozenset({"spawn"})),
        "futexes": lambda u: Effects(frozenset({"futex"})),
        "maps_pages": lambda u: Effects(frozenset({"map"})),
        "unmaps_pages": lambda u: Effects(frozenset({"unmap"})),
        "runs_out_of_heap": lambda u: Effects(frozenset({"heap_abort"})),
    }

    def __init__(self, text: str, universe: Universe):
        self.toks = tokenize(text)
        self.i = 0
        self.u = universe

    def peek(self):
        return self.toks[self.i] if self.i < len(self.toks) else None

    def take(self):
        tok = self.peek()
        self.i += 1
        return tok

    def parse(self) -> Effects:
        result = self.expr()
        if self.peek() is not None:
            return self.u.anything(f"couldn't read past '{self.peek()}'; counted as anything")
        return result

    def expr(self) -> Effects:
        left = self.term()
        while self.peek() == "∪":
            self.take()
            left = left | self.term()
        return left

    def term(self) -> Effects:
        tok = self.take()
        if tok is None:
            return self.u.anything("empty limit; counted as anything")
        if tok == "(":
            inner = self.expr()
            if self.take() != ")":
                return self.u.anything("unbalanced parentheses; counted as anything")
            return inner
        if tok == "all_but":
            inner = self.term()
            # A row on one number stays allowed in general: banning write on 2 still allows write.
            rows_kept = {a.split("@")[0] for a in inner.atoms if "@" in a}
            atoms = (self.u.all - inner.atoms) | frozenset(rows_kept)
            return Effects(atoms, inner.notes)
        if tok == "only_if":
            self.skip_condition()
            inner = self.term()
            return Effects(inner.atoms, inner.notes + ("conditional: only when a stated condition holds",))
        if tok == "panics_only_if":
            self.skip_condition()
            return Effects(self.u.all, ("panics_only_if allows every other effect",))
        if tok == "call_named":
            name = self.take()
            return self.row(name)
        if tok == "call_on":
            name = self.take()
            number = self.take()
            row = self.row(name)
            if not row.atoms or row.atoms == self.u.all:
                return row
            if number and number.isdigit():
                return Effects(frozenset({f"sys:{name.strip(chr(34))}@{number}"}))
            return Effects(row.atoms, (f"{name.strip(chr(34))} on a number chosen by the caller",))
        if tok == "unreadable_spec":
            return self.u.anything("a spec this tool can't read as a limit; counted as anything")
        if tok in self.WORDS:
            return self.WORDS[tok](self.u)
        return self.u.anything(f"unknown word '{tok}'; counted as anything")

    def row(self, quoted: str | None) -> Effects:
        if not quoted or not quoted.startswith('"'):
            return self.u.anything("call name isn't a literal; counted as anything")
        name = quoted.strip('"')
        if name not in self.u.rows:
            return self.u.anything(f"'{name}' isn't a row of the table; counted as anything")
        return Effects(frozenset({f"sys:{name}"}))

    def skip_condition(self):
        depth = 0
        while self.peek() is not None:
            tok = self.take()
            if tok == "(":
                depth += 1
            elif tok == ")":
                depth -= 1
                if depth <= 0:
                    return
            elif depth == 0:
                return


ALLOWANCE_BASE = {
    "no_more": frozenset(),
    "heap_aborts": frozenset({"heap_abort"}),
    "fallible_allocations": frozenset({"map", "unmap", "futex"}),
    "allocations": frozenset({"map", "unmap", "futex", "heap_abort"}),
}


def allowance_effects(text: str, u: Universe) -> Effects:
    text = text.strip()
    if text in ALLOWANCE_BASE:
        return Effects(ALLOWANCE_BASE[text])
    if text == "unrestricted":
        return Effects(u.all)
    m = re.fullmatch(r"calls_named\s*\[(.*)\]", text, re.S)
    if m:
        atoms = set(ALLOWANCE_BASE["allocations"])
        notes = []
        for name in re.findall(r'"([^"]+)"', m.group(1)):
            if name in u.rows:
                atoms.add(f"sys:{name}")
            else:
                return u.anything(f"'{name}' isn't a row of the table; counted as anything")
        return Effects(frozenset(atoms), tuple(notes))
    return u.anything(f"unknown allowance '{text}'; counted as anything")


# ---------------------------------------------------------------------------
# Reading a crate.

CLAUSE_WORDS = {"requires", "ensures", "spec", "always", "total_if", "panics_only_if",
                "canceled", "requires*", "ensures*"}


def strip_comments(text: str) -> str:
    text = re.sub(r"/\*.*?\*/", lambda m: re.sub(r"[^\n]", " ", m.group(0)), text, flags=re.S)
    return re.sub(r"//[^\n]*", "", text)


@dataclass
class Function:
    name: str
    file: str
    line: int
    attrs: list[str]
    clauses: str
    is_async: bool = False
    foreign: bool = False
    limit: str | None = None
    io: list[str] = field(default_factory=list)


def extern_ranges(text: str) -> list[tuple[int, int]]:
    ranges = []
    for m in re.finditer(r'extern\s+"C"\s*\{', text):
        depth, i = 1, m.end()
        while i < len(text) and depth:
            depth += {"{": 1, "}": -1}.get(text[i], 0)
            i += 1
        ranges.append((m.start(), i))
    return ranges


FN_RE = re.compile(r"(?m)^[ \t]*((?:#\[[^\]]*\][ \t]*\n[ \t]*)*)"
                   r"(?:pub(?:\([^)]*\))?\s+)?(?:const\s+)?(async\s+)?(?:unsafe\s+)?(?:extern\s+\"C\"\s+)?fn\s+(\w+)")


def signature_tail(text: str, start: int) -> str:
    """The text from a fn's name to its body's opening brace, or its `;`."""
    depth_paren = depth_brace = 0
    i = start
    last_words: list[str] = []
    word = ""
    while i < len(text):
        c = text[i]
        if c.isalnum() or c in "_*":
            word += c
        else:
            if word:
                last_words.append(word)
                last_words = last_words[-2:]
                word = ""
        if c in "([":
            depth_paren += 1
        elif c in ")]":
            depth_paren -= 1
        elif c == "{" and depth_paren == 0:
            if depth_brace == 0 and not any(w in CLAUSE_WORDS for w in last_words):
                return text[start:i]
            depth_brace += 1
            last_words = []
        elif c == "}" and depth_paren == 0:
            depth_brace -= 1
            last_words = []
        elif c == ";" and depth_paren == 0 and depth_brace == 0:
            return text[start:i]
        i += 1
    return text[start:]


def clause_body(clauses: str, keyword: str) -> list[str]:
    """Bodies of every `keyword [name] { ... }` clause."""
    found = []
    for m in re.finditer(rf"(?<![\w*]){re.escape(keyword)}(?:\s+\w+)?\s*\{{", clauses):
        depth, i = 1, m.end()
        while i < len(clauses) and depth:
            depth += {"{": 1, "}": -1}.get(clauses[i], 0)
            i += 1
        found.append(clauses[m.end():i - 1].strip())
    return found


def limit_body(spec: str) -> str:
    """BODY from `λ run. limited_to (λ _ _. BODY) ...` or `partial (λ _ _. BODY) ...`."""
    m = re.search(r"\b(?:limited_to|partial)\s*\(", spec)
    if not m:
        return "unreadable_spec"
    depth, i = 1, m.end()
    while i < len(spec) and depth:
        depth += {"(": 1, ")": -1}.get(spec[i], 0)
        i += 1
    inner = spec[m.end():i - 1].strip()
    lam = re.match(r"λ[^.]*\.", inner)
    return inner[lam.end():].strip() if lam else inner


def read_functions(src: Path) -> list[Function]:
    functions = []
    for path in sorted(src.rglob("*.rt")):
        raw = path.read_text(errors="replace")
        text = strip_comments(raw)
        externs = extern_ranges(text)
        for m in FN_RE.finditer(text):
            attrs = re.findall(r"#\[([^\]]*)\]", m.group(1) or "")
            tail = signature_tail(text, m.end())
            fn = Function(
                name=m.group(3), file=str(path), line=text.count("\n", 0, m.start(3)) + 1,
                attrs=attrs, clauses=tail, is_async=bool(m.group(2)),
                foreign=any(a <= m.start() < b for a, b in externs),
            )
            for spec in clause_body(tail, "spec"):
                fn.limit = limit_body(spec)
            for kw in ("always", "ensures", "requires"):
                for body in re.findall(rf"(?<![\w*]){kw}\s+io\s*\{{", tail):
                    fn.io.extend(f"{kw} io {{ {b} }}" for b in clause_body(tail, f"{kw} io"))
                    break
            functions.append(fn)
    return functions


def read_allowances(crate: Path) -> list[tuple[str, str]] | None:
    path = crate / "specs/Allows.antt"
    if not path.is_file():
        return None
    text = strip_comments(path.read_text().replace("--", "//"))
    m = re.search(r"allowances\s*=\s*\[(.*)\]", text, re.S)
    if not m:
        return []
    body = m.group(1)
    entries = []
    for em in re.finditer(r'\(\s*"([^"]*)"\s*,\s*', body):
        i, depth = em.end(), 0
        while i < len(body):
            c = body[i]
            if c in "([":
                depth += 1
            elif c in ")]":
                if depth == 0:
                    break
                depth -= 1
            i += 1
        entries.append((em.group(1), " ".join(body[em.end():i].split())))
    return entries


def git_commit(path: Path) -> str | None:
    try:
        out = subprocess.run(["git", "-C", str(path), "rev-parse", "HEAD"],
                             capture_output=True, text=True, timeout=10)
        return out.stdout.strip() or None
    except (OSError, subprocess.SubprocessError):
        return None


# ---------------------------------------------------------------------------
# The manifest.

def build_manifest(crate: Path) -> dict:
    crate = crate.resolve()
    rows = load_rows(crate)
    u = Universe(rows)
    src = crate / "src"
    functions = read_functions(src) if src.is_dir() else []
    mains = [f for f in functions if f.name == "main" and Path(f.file).name == "main.rt"
             and not f.foreign]
    is_program = bool(mains)

    program: dict = {"kind": "library"}
    if is_program:
        main = mains[0]
        attrs = set(a.split("(")[0].strip() for a in main.attrs)
        if main.limit is not None:
            eff = EffectParser(main.limit, u).parse()
            notes = list(eff.notes)
            # The program's verdict covers system calls, panics and the heap's abort only.
            unproved = (VERDICT_IGNORES - eff.atoms)
            if unproved:
                notes.append("The verdict ignores bans on mapping pages, threads and waits, "
                             "so those are listed as possible.")
            program = {"kind": "limited", "source": main.limit,
                       "atoms": sorted(eff.atoms | VERDICT_IGNORES), "notes": notes}
        elif "total" in attrs and not main.io:
            program = {"kind": "total", "source": "#[total]", "atoms": [],
                       "notes": ["main is total: it ends, never panics and does no IO"]}
        elif main.io:
            program = {"kind": "io_contract", "source": main.io, "atoms": sorted(u.all),
                       "notes": ["main's IO contract is an AnTT predicate that this tool can't "
                                 "translate. It may limit the calls tightly; a person has to read it."]}
        else:
            word = "#[unconfined]" if "unconfined" in attrs else "no limit"
            program = {"kind": "unlimited", "source": word, "atoms": sorted(u.all),
                       "notes": ["Nothing is proved about which calls main makes."]}
        program["where"] = f"{Path(main.file).relative_to(crate)}:{main.line}"

    entries = read_allowances(crate)
    table: dict = {"present": entries is not None, "entries": []}
    crate_atoms: set = set()
    unrestricted_paths = []
    if entries is not None:
        for path, allowance in entries:
            eff = allowance_effects(allowance, u)
            table["entries"].append({"path": path or "(whole crate)", "allowance": allowance,
                                     "atoms": sorted(eff.atoms), "notes": list(eff.notes)})
            if eff.atoms >= u.all:
                unrestricted_paths.append(path or "(whole crate)")
            else:
                crate_atoms |= eff.atoms
        table["covers_whole_crate"] = any(p == "" for p, _ in entries)

    outside = []
    for f in functions:
        reason = None
        if f.foreign:
            reason = "foreign: its contract is an axiom"
        elif f.is_async:
            reason = "async: the table passes over it"
        elif f.io and not (f.name == "main" and is_program):
            reason = "has an IO contract: the table passes over it"
        if reason:
            outside.append({"function": f.name, "where": f"{Path(f.file).relative_to(crate)}:{f.line}",
                            "reason": reason})

    manifest = {
        "tool": "rattle-frost 0.1",
        "crate": crate.name,
        "path": str(crate),
        "commit": git_commit(crate),
        "program": program,
        "table": table,
        "table_atoms": sorted(crate_atoms),
        "unrestricted_paths": unrestricted_paths,
        "outside_table": outside,
        "foreign": sorted(o["function"] for o in outside if o["reason"].startswith("foreign")),
    }
    manifest["capabilities"] = capability_summary(manifest, rows)
    manifest["fingerprint"] = fingerprint(manifest)
    return manifest


def effective_atoms(manifest: dict) -> set:
    """What the whole thing may do, as an upper bound, for diff and approvals."""
    prog = manifest["program"]
    if prog["kind"] in ("limited", "total", "io_contract", "unlimited"):
        atoms = set(prog["atoms"])
    else:
        atoms = set(manifest["table_atoms"])
        if manifest["unrestricted_paths"] or not manifest["table"]["present"] or \
                not manifest["table"].get("covers_whole_crate"):
            atoms.add("*unlisted")
    return atoms


def table_by_path(manifest: dict) -> dict[str, set]:
    return {e["path"]: set(e["atoms"]) for e in manifest["table"]["entries"]}


def resolve(path: str, table: dict[str, set], everything: set) -> set:
    """What a function under PATH may do, by the longest entry that contains it."""
    key = "" if path == "(whole crate)" else path
    best = None
    for entry in table:
        e = "" if entry == "(whole crate)" else entry
        if e == "" or key == e or key.startswith(e + "::"):
            if best is None or len(e) > len(best[0]):
                best = (e, table[entry])
    return set(best[1]) if best else everything


def fingerprint(manifest: dict) -> str:
    material = {
        "program": sorted(manifest["program"].get("atoms", [])),
        "table": {k: sorted(v) for k, v in sorted(table_by_path(manifest).items())},
        "foreign": manifest["foreign"],
        "outside": sorted(o["function"] + ":" + o["reason"] for o in manifest["outside_table"]),
    }
    return hashlib.sha256(json.dumps(material, sort_keys=True).encode()).hexdigest()[:16]


def describe_atoms(atoms, rows: dict) -> list[str]:
    atoms = set(atoms)
    lines = []
    all_sys = {f"sys:{r}" for r in rows}
    if all_sys <= atoms:
        lines.append("make ANY system call: files, network, processes, everything")
        atoms -= all_sys
        atoms = {a for a in atoms if not a.startswith("sys:")}
    groups: dict[str, tuple[str, list[str]]] = {}
    for atom in sorted(a for a in atoms if a.startswith("sys:")):
        row = atom[4:]
        fd = None
        if "@" in row:
            row, fd = row.split("@")
        linux = rows.get(row, {}).get("linux", row)
        key, words = group_of(linux)
        label = row if fd is None else f"{row} on descriptor {fd}" + \
            {"0": " (standard input)", "1": " (standard output)", "2": " (standard error)"}.get(fd, "")
        groups.setdefault(key, (words, []))[1].append(label)
    order = [g[0] for g in GROUPS] + ["other"]
    for key in order:
        if key in groups:
            words, calls = groups[key]
            lines.append(f"{words}: {', '.join(calls)}")
    for flag in FLAG_ORDER:
        if flag in atoms:
            lines.append(FLAGS[flag])
    if "*unlisted" in atoms:
        lines.append("do anything in code outside the crate's table")
    return lines or ["nothing beyond pure computation"]


def capability_summary(manifest: dict, rows: dict) -> list[str]:
    return describe_atoms(effective_atoms(manifest), rows)


def print_manifest(m: dict, rows: dict) -> None:
    out = []
    w = out.append
    w(f"rattle-frost manifest: {m['crate']}" + (f" @ {m['commit'][:10]}" if m.get("commit") else ""))
    w(f"fingerprint {m['fingerprint']}")
    w("")
    prog = m["program"]
    if prog["kind"] == "library":
        w("This is a library. Nothing is proved about a program until one links it;")
        w("what follows is the crate's own theorem, from specs/Allows.antt.")
    else:
        if prog["kind"] in ("limited", "total"):
            w(f"PROGRAM ({prog['where']}): proved of main, and carried to the executable")
        else:
            w(f"PROGRAM ({prog['where']}): nothing this tool can read limits main")
        if prog["kind"] == "limited":
            w(f"  limit: {prog['source']}")
        elif prog["kind"] == "io_contract":
            for clause in prog["source"]:
                w(f"  {' '.join(clause.split())[:200]}")
        elif prog["kind"] == "unlimited":
            w(f"  {prog['source']}: main has no limit")
        w("  It may:")
        for line in describe_atoms(prog["atoms"], rows):
            w(f"  - {line}")
        never = [FLAGS[f] for f in FLAG_ORDER if f not in prog["atoms"]]
        if prog["kind"] == "total":
            never = [FLAGS[f] for f in ("panic", "heap_abort")]
        if prog["kind"] in ("limited", "total") and never:
            w("  It never does these, and that is proved:")
            for line in never:
                w(f"  - {line}")
        for note in prog.get("notes", []):
            w(f"  note: {note}")
    w("")
    table = m["table"]
    if not table["present"]:
        if prog["kind"] in ("limited", "total"):
            w("CRATE TABLE: none (no specs/Allows.antt). main's limit above covers every call it makes.")
        else:
            w("CRATE TABLE: none (no specs/Allows.antt). Every function may do anything.")
    else:
        w(f"CRATE TABLE (specs/Allows.antt, {len(table['entries'])} entries):")
        if not table.get("covers_whole_crate"):
            w('  No "" entry, so a function under no listed path may do anything.')
        shown = [e for e in table["entries"] if e["allowance"] not in ("no_more",)]
        quiet = len(table["entries"]) - len(shown)
        for e in shown[:40]:
            w(f"  {e['path']}: {e['allowance']}")
        if len(shown) > 40:
            w(f"  ... and {len(shown) - 40} more")
        if quiet:
            w(f"  ({quiet} entries are no_more: pure computation)")
        w("  Under the table, its code may:")
        for line in describe_atoms(m["table_atoms"], rows):
            w(f"  - {line}")
        if m["unrestricted_paths"]:
            w(f"  Unrestricted: {', '.join(m['unrestricted_paths'][:12])}"
              + (" ..." if len(m["unrestricted_paths"]) > 12 else ""))
    if m["outside_table"]:
        w("")
        w("NOT COVERED BY THE TABLE:")
        for o in m["outside_table"][:30]:
            w(f"  {o['function']} ({o['where']}): {o['reason']}")
        if len(m["outside_table"]) > 30:
            w(f"  ... and {len(m['outside_table']) - 30} more")
    w("")
    w("WHAT THIS CANNOT TELL YOU:")
    w("  - Which files, paths, hosts or ports. Rattle's limits fix only a call's name and its")
    w("    number arguments, so \"open files\" means any file.")
    w("  - The runtime's own calls (memory, threads, startup, exit) are outside every limit.")
    w("  - Foreign functions are taken at their word.")
    w("  - Whether the build passed. A limit is proved only when the crate's proofs check.")
    if prog["kind"] == "library":
        w("")
        w("IN SHORT, code in this crate may:")
        for line in m["capabilities"]:
            w(f"  - {line}")
    print("\n".join(out))


# ---------------------------------------------------------------------------
# Diff, approvals, seccomp.

def load_any(arg: str) -> dict:
    p = Path(arg)
    if p.is_file() and p.suffix == ".json":
        data = json.loads(p.read_text())
        return data.get("manifest", data)
    return build_manifest(p)


def compare(old: dict, new: dict, rows: dict) -> tuple[list[str], list[str]]:
    """Every way NEW may do more than OLD, at the program and at each path of the table."""
    wider, narrower = [], []

    def note(a: set, b: set, where: str):
        if b - a:
            wider.extend(f"{where}: {line}" for line in describe_atoms(b - a, rows))
        if a - b:
            narrower.extend(f"{where}: {line}" for line in describe_atoms(a - b, rows))

    if old["program"]["kind"] != "library" or new["program"]["kind"] != "library":
        note(set(old["program"].get("atoms", [])), set(new["program"].get("atoms", [])), "main")
    old_t, new_t = table_by_path(old), table_by_path(new)
    everything = set(Universe(rows).all)
    for path in sorted(set(old_t) | set(new_t)):
        # Rattle's rule: the longest listed path that a function is in decides; none means anything.
        before = resolve(path, old_t, everything)
        after = resolve(path, new_t, everything)
        note(before, after, path)
    old_out = {o["function"]: o["reason"] for o in old["outside_table"]}
    for o in new["outside_table"]:
        if o["function"] not in old_out:
            wider.append(f"{o['function']}: now outside the table ({o['reason']})")
    for name in sorted(set(new["foreign"]) - set(old["foreign"])):
        wider.append(f"new foreign function taken on trust: {name}")
    for name in sorted(set(old["foreign"]) - set(new["foreign"])):
        narrower.append(f"no longer calls foreign function {name}")
    if old["program"]["kind"] != new["program"]["kind"]:
        line = f"main's limit changed from {old['program']['kind']} to {new['program']['kind']}"
        (wider if new["program"]["kind"] in ("unlimited", "io_contract") else narrower).append(line)
    return wider, narrower


def cmd_diff(args) -> int:
    old, new = load_any(args.old), load_any(args.new)
    rows = load_rows(Path(new["path"]))
    wider, narrower = compare(old, new, rows)
    if not wider and not narrower:
        print("Same capabilities. Whatever changed in the text, it can do nothing new.")
        return 0
    if wider:
        print("WIDER: the new version may also")
        for line in wider:
            print(f"  + {line}")
    if narrower:
        print("NARROWER: the new version may no longer")
        for line in narrower:
            print(f"  - {line}")
    return EXIT_WIDER if wider else 0


def automated(args) -> bool:
    return bool(getattr(args, "automated", False) or os.environ.get("RATTLE_FROST_AUTOMATED"))


def cmd_approve(args) -> int:
    if automated(args):
        print("refused: an unattended run can't approve its own capabilities.", file=sys.stderr)
        return EXIT_WIDER
    m = build_manifest(Path(args.crate))
    record = {
        "approved_by": args.by,
        "approved_at": _dt.datetime.now(_dt.timezone.utc).isoformat(timespec="seconds"),
        "commit": m.get("commit"),
        "fingerprint": m["fingerprint"],
        "manifest": m,
    }
    Path(args.output).write_text(json.dumps(record, indent=1, sort_keys=True) + "\n")
    print(f"approved {m['crate']} ({m['fingerprint']}) for {args.by}: {args.output}")
    for line in m["capabilities"]:
        print(f"  - {line}")
    return 0


def cmd_check(args) -> int:
    record = json.loads(Path(args.approval).read_text())
    now = build_manifest(Path(args.crate))
    rows = load_rows(Path(args.crate))
    wider, narrower = compare(record["manifest"], now, rows)
    if wider:
        print(f"REFUSED: {now['crate']} now may do more than {record['approved_by']} approved "
              f"on {record['approved_at'][:10]}:")
        for line in wider:
            print(f"  + {line}")
        print("A person has to approve again. This is never repaired automatically.")
        return EXIT_WIDER
    print(f"ok: within the approval by {record['approved_by']} ({record['fingerprint']})")
    for line in narrower:
        print(f"  narrower: {line}")
    return 0


# Calls the hosted runtime makes outside any limit. From THREAT_MODEL_DETAILS.md
# ("calls that its source doesn't show") plus what a static musl startup needs.
# NOT verified against a real Rattle binary: run with --log first.
RUNTIME_BASELINE = [
    "mmap", "munmap", "mremap", "madvise", "mprotect", "brk",
    "futex", "sched_yield", "clone3", "clone", "set_robust_list", "rseq", "set_tid_address",
    "rt_sigaction", "rt_sigprocmask", "rt_sigreturn", "sigaltstack",
    "arch_prctl", "prlimit64", "getrandom", "exit", "exit_group",
    "clock_gettime", "gettid", "tgkill", "getpid",
]


def cmd_seccomp(args) -> int:
    m = build_manifest(Path(args.crate))
    rows = load_rows(Path(args.crate))
    prog = m["program"]
    if prog["kind"] == "library":
        print("refused: a library has no program to confine.", file=sys.stderr)
        return 2
    atoms = set(prog["atoms"])
    if {f"sys:{r}" for r in rows} <= atoms:
        print("refused: main may make any system call, so there's nothing proved to enforce. "
              "Add a limit to main, or an IO contract this tool can read.", file=sys.stderr)
        return 2
    plain: dict[str, None] = {}
    on_fd: dict[str, set[int]] = {}
    widened = []
    for atom in sorted(a for a in atoms if a.startswith("sys:")):
        row = atom[4:]
        if "@" in row:
            row, fd = row.split("@")
            on_fd.setdefault(rows[row]["linux"], set()).add(int(fd))
            continue
        linux = rows[row]["linux"]
        if linux != row:
            widened.append(f"{row} allows all of {linux}")
        plain[linux] = None
    if "panic" in atoms:
        on_fd.setdefault("write", set()).add(2)
        plain.setdefault("pwritev2", None)
    syscalls = [{"names": sorted(set(RUNTIME_BASELINE) | set(plain)), "action": "SCMP_ACT_ALLOW"}]
    for name, fds in sorted(on_fd.items()):
        if name in plain:
            continue
        for fd in sorted(fds):
            syscalls.append({"names": [name], "action": "SCMP_ACT_ALLOW",
                             "args": [{"index": 0, "value": fd, "op": "SCMP_CMP_EQ"}]})
    profile = {
        "defaultAction": "SCMP_ACT_LOG" if args.log else "SCMP_ACT_ERRNO",
        "defaultErrnoRet": 1,
        "architectures": ["SCMP_ARCH_X86_64"],
        "syscalls": syscalls,
        "comment": {
            "generated_by": "rattle-frost 0.1",
            "crate": m["crate"], "commit": m.get("commit"), "fingerprint": m["fingerprint"],
            "from": f"main's proved limit: {prog.get('source')}",
            "runtime_baseline": "unverified list of the hosted runtime's own calls; run with --log first",
            "widened": widened,
        },
    }
    print(json.dumps(profile, indent=1))
    return 0


def cmd_explain(args) -> int:
    m = build_manifest(Path(args.crate))
    if args.json:
        print(json.dumps(m, indent=1, sort_keys=True))
    else:
        print_manifest(m, load_rows(Path(args.crate)))
    return 0


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="rattle-frost", description=__doc__.split("\n\n")[1],
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)
    e = sub.add_parser("explain", help="print the manifest")
    e.add_argument("crate")
    e.add_argument("--json", action="store_true")
    d = sub.add_parser("diff", help="compare two versions by what they may do")
    d.add_argument("old")
    d.add_argument("new")
    a = sub.add_parser("approve", help="record what a crate may do today")
    a.add_argument("crate")
    a.add_argument("-o", "--output", required=True)
    a.add_argument("--by", required=True)
    a.add_argument("--automated", action="store_true")
    c = sub.add_parser("check", help="refuse a crate that now does more than approved")
    c.add_argument("crate")
    c.add_argument("--approval", required=True)
    s = sub.add_parser("seccomp", help="a seccomp profile from main's proved limit")
    s.add_argument("crate")
    s.add_argument("--log", action="store_true", help="log instead of refusing (for a first run)")
    args = p.parse_args(argv)
    return {"explain": cmd_explain, "diff": cmd_diff, "approve": cmd_approve,
            "check": cmd_check, "seccomp": cmd_seccomp}[args.cmd](args)


if __name__ == "__main__":
    sys.exit(main())
