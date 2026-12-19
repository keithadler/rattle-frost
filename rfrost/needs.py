# Copyright 2026 Keith Adler
# SPDX-License-Identifier: Apache-2.0

"""What a crate's code seems to need, read from its source.

Rattle proves an upper bound: a function does no more than its table entry
allows. This works out the other side, from the source: which system calls
the code looks like it actually reaches, through which library call, and
which files, hosts and environment variables it names. That gives frost's
"approved but unused" signal and the narrowest allowance that would still
fit.

None of it is proved. It matches call sites against the standard library's
own table by name, so it can miss a call made through a trait object or a
closure, and it can credit a call to the wrong overload. The proof is what
decides; this is for review.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path

from . import core

STD_LIBS = ("std", "core", "alloc")

KEYWORDS = {
    "if", "while", "for", "match", "return", "loop", "Some", "Ok", "Err", "None", "Box",
    "fn", "let", "mut", "as", "in", "move", "unsafe", "async", "await", "where", "impl",
    "Self", "self", "super", "crate", "dyn", "ref", "else", "break", "continue", "sizeof",
}

# Macros that reach the printer, and where their text goes.
MACROS = {
    "println": ["sys:write@1"], "print": ["sys:write@1"],
    "eprintln": ["sys:write@2"], "eprint": ["sys:write@2"],
    "panic": ["panic"], "unreachable": ["panic"], "todo": ["panic"], "unimplemented": ["panic"],
    "assert": ["panic"], "assert_eq": ["panic"], "assert_ne": ["panic"],
}


@dataclass
class StdEntry:
    path: str
    atoms: frozenset
    kind: str            # "fn", "method", "type"
    name: str            # function, method or type name
    owner: str = ""      # type that a method belongs to
    modules: tuple = ()
    trait: str = ""      # set when the impl is a trait's


@dataclass
class Site:
    text: str
    line: int
    entries: list = field(default_factory=list)
    strength: str = "strong"


def _type_of_impl(segment: str) -> tuple[str, str]:
    """impl-Read-for-Stdin -> ("Stdin", "Read"); impl-File -> ("File", ""); impl-Printer-10 -> ("Printer", "")."""
    body = segment[len("impl-"):]
    body = re.sub(r"-\d+$", "", body)
    if "-for-" in body:
        trait, _, ty = body.partition("-for-")
        return ty.split("-")[0], trait.split("-")[0]
    return body.split("-")[0], ""


def std_index(crate: Path, u: core.Universe) -> list[StdEntry]:
    """The standard library's table entries that allow system calls or panics."""
    raw = None
    for parent in [crate, *crate.parents]:
        lib = parent / "library"
        if (lib / "std/specs/Allows.antt").is_file():
            raw = []
            for name in STD_LIBS:
                entries = core.read_allowances(lib / name) or []
                raw += [(f"{name}::{p}" if p else name, a) for p, a, _ in entries]
            break
    if raw is None:
        raw = [tuple(x) for x in json.loads((core.DATA / "std_index.json").read_text())["entries"]]
    out = []
    for path, allowance in raw:
        eff = core.allowance_effects(allowance, u)
        atoms = frozenset(a for a in eff.atoms if a.startswith("sys:"))
        # An unrestricted entry is generic code (BufRead::read_line): what it does depends on
        # the impl it's given, so it says nothing about any one call.
        if not atoms or atoms >= u.syscalls:
            continue
        segs = path.split("::")[1:]  # drop std/core/alloc
        if not segs:
            continue
        last = segs[-1]
        if last.startswith("impl-"):
            ty, trait = _type_of_impl(last)
            out.append(StdEntry(path, atoms, "type", ty, modules=tuple(segs[:-1]), trait=trait))
        elif len(segs) >= 2 and segs[-2].startswith("impl-"):
            ty, trait = _type_of_impl(segs[-2])
            out.append(StdEntry(path, atoms, "method", last, owner=ty, modules=tuple(segs[:-2]),
                                trait=trait))
        elif len(segs) >= 2 and segs[-2][:1].isupper():
            # A trait's provided method, as io::output::Write::write_all.
            out.append(StdEntry(path, atoms, "method", last, owner=segs[-2], modules=tuple(segs[:-2])))
        else:
            out.append(StdEntry(path, atoms, "fn", last, modules=tuple(segs[:-1])))
    return out


def bundle_std_index(rattle_root: Path, out: Path) -> int:
    lib = rattle_root / "library"
    entries = []
    for name in STD_LIBS:
        for p, a, _ in core.read_allowances(lib / name) or []:
            if a != "no_more":
                entries.append([f"{name}::{p}" if p else name, a])
    out.write_text(json.dumps({"source": "anthropics/rattle library/{std,core,alloc}/specs/Allows.antt",
                               "entries": entries}, indent=0))
    return len(entries)


PATH_CALL = re.compile(r"((?:[A-Za-z_]\w*::)+)([A-Za-z_]\w*)\s*(?:::\s*<[^<>()]*>)?\s*\(")
METHOD_CALL = re.compile(r"\.\s*([a-z_]\w*)\s*(?:::\s*<[^<>()]*>)?\s*\(")
BARE_CALL = re.compile(r"(?<![\w.:!])([a-z_]\w*)\s*\(")
MACRO_CALL = re.compile(r"\b([a-z_]\w*)!\s*[\(\[{]")


class Index:
    def __init__(self, entries: list[StdEntry]):
        self.by_method: dict[tuple[str, str], list[StdEntry]] = {}
        self.by_type: dict[str, list[StdEntry]] = {}
        self.by_fn: dict[str, list[StdEntry]] = {}
        self.by_method_name: dict[str, list[StdEntry]] = {}
        for e in entries:
            if e.kind == "method":
                self.by_method.setdefault((e.owner, e.name), []).append(e)
                self.by_method_name.setdefault(e.name, []).append(e)
            elif e.kind == "type":
                self.by_type.setdefault(e.name, []).append(e)
            else:
                self.by_fn.setdefault(e.name, []).append(e)

    def path_call(self, quals: list[str], name: str) -> tuple[list[StdEntry], str]:
        owner = quals[-1] if quals else ""
        if owner[:1].isupper():
            hits = self.by_method.get((owner, name))
            if hits:
                return hits, "strong"
            # A whole inherent impl (impl-File) covers its methods; a trait's impl doesn't cover
            # an inherent call like String::new.
            hits = [e for e in self.by_type.get(owner, []) if not e.trait]
            return hits, "likely"
        hits = [e for e in self.by_fn.get(name, []) if not quals or set(quals) & set(e.modules)]
        return hits, "strong"

    def bare_call(self, name: str) -> tuple[list[StdEntry], str]:
        hits = self.by_fn.get(name, [])
        return (hits, "likely") if 0 < len({e.path for e in hits}) <= 3 else ([], "")

    def method_call(self, name: str) -> tuple[list[StdEntry], str]:
        """`.name(` with an unknown receiver: kept when every candidate does the same calls, or few do."""
        hits = self.by_method_name.get(name, [])
        if not hits:
            return [], ""
        if len({e.atoms for e in hits}) == 1:
            return hits[:1], "possible"
        # Several impls do different calls: any of them could be the one, so all of them count.
        return (hits, "possible") if len({e.path for e in hits}) <= 16 else ([], "")


def call_sites(fn: core.Function, index: Index, local: set[str],
               local_counts: dict[str, int] | None = None) -> tuple[list[Site], list[tuple]]:
    """Library call sites in FN's body, and its calls to local functions as (qualifiers, name, kind)."""
    sites, callees = [], []
    body = fn.body
    base_line = fn.line + fn.clauses.count("\n")

    def line_at(i: int) -> int:
        return base_line + body.count("\n", 0, i)

    for m in PATH_CALL.finditer(body):
        quals = [q for q in m.group(1).split("::") if q]
        name = m.group(2)
        if name in local:
            callees.append((tuple(quals), name, "path"))
        if quals and quals[0] in ("self", "super", "crate", "Self"):
            continue
        hits, strength = index.path_call(quals, name)
        if hits:
            sites.append(Site(f"{'::'.join(quals)}::{name}", line_at(m.start()), hits, strength))
    for m in BARE_CALL.finditer(body):
        name = m.group(1)
        if name in KEYWORDS:
            continue
        if name in local:
            callees.append(((), name, "bare"))
            continue
        hits, strength = index.bare_call(name)
        if hits:
            sites.append(Site(name, line_at(m.start()), hits, strength))
    for m in METHOD_CALL.finditer(body):
        name = m.group(1)
        if name in local:
            callees.append(((), name, "method"))
        hits, strength = index.method_call(name)
        if hits:
            sites.append(Site(f".{name}", line_at(m.start()), hits, strength))
    for m in MACRO_CALL.finditer(body):
        if m.group(1) in MACROS:
            entry = StdEntry(f"{m.group(1)}!", frozenset(MACROS[m.group(1)]), "fn", m.group(1))
            sites.append(Site(f"{m.group(1)}!", line_at(m.start()), [entry], "strong"))
    return sites, callees


def _impl_type(impl: str | None) -> str | None:
    if not impl:
        return None
    return impl.split("-for-")[-1]


def resolve_local(caller: core.Function, call: tuple, by_name: dict) -> list:
    """The local functions a call can reach, as near as names show. Unclear calls link nothing."""
    quals, name, kind = call
    defs = [g for g in by_name.get(name, []) if g is not caller]
    if not defs:
        return []
    if kind == "path":
        owner = quals[-1] if quals else ""
        if owner == "Self":
            owner = _impl_type(caller.impl) or ""
        if owner[:1].isupper():
            return [g for g in defs if _impl_type(g.impl) == owner]
        mods = [q for q in quals if q not in ("self", "super", "crate")]
        if mods:
            return [g for g in defs if not g.impl and g.module.split("::")[-len(mods):] == mods]
        return [g for g in defs if not g.impl and g.module == caller.module] or (defs if len(defs) == 1 else [])
    if kind == "bare":
        same = [g for g in defs if not g.impl and g.module == caller.module]
        free = [g for g in defs if not g.impl]
        return same or (free if len(free) == 1 else [])
    # .name( with an unknown receiver: only when there's no doubt.
    return defs if len(defs) == 1 else []


def site_atoms(site: Site) -> set[str]:
    atoms = set()
    for e in site.entries:
        atoms |= e.atoms
    return atoms


@dataclass
class Analysis:
    functions: list
    sites: dict          # fn path -> [Site]
    needs: dict          # fn path -> set of atoms, through local callees too
    via: dict            # fn path -> {atom: [(site text, line, std path, strength, through)]}
    paths: dict          # table path -> {"allowed", "needed", "unused", "missing", "line"}
    resources: list


def analyse(crate: Path, manifest: dict | None = None) -> Analysis:
    crate = crate.resolve()
    rows = core.load_rows(crate)
    u = core.Universe(rows)
    index = Index(std_index(crate, u))
    src = crate / "src"
    functions = core.read_functions(src) if src.is_dir() else []
    functions = [f for f in functions if not f.foreign]
    local = {f.name for f in functions}
    by_name: dict[str, list[core.Function]] = {}
    for f in functions:
        by_name.setdefault(f.name, []).append(f)

    sites, own, edges = {}, {}, {}
    for f in functions:
        s, calls = call_sites(f, index, local)
        sites[f.path] = s
        own[f.path] = {}
        for site in s:
            for e in site.entries:
                for a in e.atoms:
                    own[f.path].setdefault(a, []).append((site.text, site.line, e.path, site.strength, None))
        edges[f.path] = sorted({g.path for c in calls for g in resolve_local(f, c, by_name) if g.path != f.path})

    # Close over local calls: a caller needs what its callees need.
    via = {k: {a: list(v) for a, v in d.items()} for k, d in own.items()}
    callers: dict[str, set[str]] = {}
    for f, callees in edges.items():
        for g in callees:
            callers.setdefault(g, set()).add(f)
    work = [g for g in via if via[g]]
    while work:
        g = work.pop()
        for f in callers.get(g, ()):
            grew = False
            for a, reasons in via[g].items():
                if a not in via[f]:
                    first = reasons[0]
                    via[f][a] = [(first[0], first[1], first[2], first[3], first[4] or g)]
                    grew = True
            if grew:
                work.append(f)
    needs = {k: set(v) for k, v in via.items()}

    manifest = manifest or core.build_manifest(crate)
    table = core.table_by_path(manifest)
    everything = set(u.all)
    paths = {}
    lines = {e["path"]: e.get("line") for e in manifest["table"]["entries"]}
    owner: dict[str, list] = {}
    for f in functions:
        owner.setdefault(_longest(f.path, table), []).append(f)
    for entry in manifest["table"]["entries"]:
        p = entry["path"]
        key = "" if p == "(whole crate)" else p
        allowed = {a for a in entry["atoms"] if a.startswith("sys:")}
        if set(entry["atoms"]) >= everything:
            allowed = {"*"}
        # Functions whose longest matching entry is this one.
        mine = owner.get(key, [])
        needed: set[str] = set()
        sure: set[str] = set()
        reasons: dict[str, list] = {}
        for f in mine:
            for a, rs in via[f.path].items():
                if a.startswith("sys:"):
                    row = a.split("@")[0]
                    needed.add(row)
                    if any(r[3] == "strong" for r in rs):
                        sure.add(row)
                    reasons.setdefault(row, []).extend((f.path, *r) for r in rs[:2])
        unused = sorted(allowed - needed) if "*" not in allowed else []
        # Only a strong match is worth calling a contradiction of the proof.
        missing = sorted(sure - allowed) if "*" not in allowed else []
        paths[p] = {"line": lines.get(p), "allowance": entry["allowance"], "functions": [f.path for f in mine],
                    "allowed": sorted(allowed), "needed": sorted(needed), "unused": unused,
                    "missing": missing, "reasons": reasons}
    return Analysis(functions, sites, needs, via, paths, find_resources(functions))


def _longest(fn_path: str, table: dict[str, set]) -> str | None:
    best = None
    for entry in table:
        e = "" if entry == "(whole crate)" else entry
        if e == "" or fn_path == e or fn_path.startswith(e + "::"):
            if best is None or len(e) > len(best):
                best = e
    return best


# ---------------------------------------------------------------------------
# Files, hosts and environment variables named in the source.

FILE_CALLS = re.compile(
    r"(?:File::(?:open|create|create_new)|fs::(?:read|read_to_string|write|remove_file|remove_dir|"
    r"remove_dir_all|create_dir|create_dir_all|read_dir|metadata|symlink_metadata|canonicalize|"
    r"set_permissions|copy|rename|hard_link|read_link)|\.open)\s*\(")
NET_CALLS = re.compile(r"(?:TcpStream::connect(?:_timeout)?|TcpListener::bind|UdpSocket::bind|"
                       r"\.connect|\.send_to|SocketAddr::from|lookup|look_up)\s*\(")
ENV_CALLS = re.compile(r"(?:env::)?(?:var|var_os|set_var|remove_var)\s*\(")
STRING = re.compile(r'^\s*&?\s*"((?:[^"\\]|\\.)*)"')
IP_TUPLE = re.compile(r"^\s*\(\s*\(?\s*\[\s*(\d+)\s*,\s*(\d+)\s*,\s*(\d+)\s*,\s*(\d+)\s*\]\s*,\s*([^)]+?)\s*\)")


def _first_arg(body: str, start: int) -> str:
    depth, i = 1, start
    while i < len(body) and depth:
        c = body[i]
        if c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
        elif c == "," and depth == 1:
            break
        i += 1
    return body[start:i]


def find_resources(functions: list) -> list[dict]:
    found = []
    for f in functions:
        base_line = f.line + f.clauses.count("\n")
        for kind, pattern in (("file", FILE_CALLS), ("host", NET_CALLS), ("env", ENV_CALLS)):
            for m in pattern.finditer(f.body):
                if kind == "env" and not re.match(r"(?:env::)?var", m.group(0)) and "set_var" not in m.group(0) \
                        and "remove_var" not in m.group(0):
                    continue
                if kind == "env" and "env::" not in m.group(0) and not re.search(r"\benv\b", f.body):
                    continue
                arg = _first_arg(f.body, m.end())
                value, literal = "<computed>", False
                sm = STRING.match(arg)
                if sm:
                    value, literal = sm.group(1), True
                elif kind == "host":
                    tm = IP_TUPLE.match(arg)
                    if tm:
                        port = tm.group(5)
                        value = ".".join(tm.group(i) for i in range(1, 5)) + ":" + \
                            (port if port.isdigit() else "<computed port>")
                        literal = True
                found.append({"kind": kind, "value": value, "literal": literal,
                              "call": m.group(0).rstrip("( "), "function": f.path,
                              "where": f"{Path(f.file).name}:{base_line + f.body.count(chr(10), 0, m.start())}"})
        if re.search(r"\benv::args\b|\bargs\(\)", f.body):
            found.append({"kind": "args", "value": "command-line arguments", "literal": True,
                          "call": "env::args", "function": f.path, "where": f"{Path(f.file).name}:{f.line}"})
    return found


# ---------------------------------------------------------------------------
# Printing.

def print_why(a: Analysis, rows: dict, call: str | None = None, suggest: bool = False) -> None:
    w = print
    w("WHY EACH ALLOWED CALL IS THERE (read from source; the proof decides)")
    for path, info in a.paths.items():
        if not info["allowed"] or info["allowed"] == ["*"] and not call:
            if info["allowed"] == ["*"]:
                w(f"\n{path} (Allows.antt:{info['line']}): unrestricted")
                if info["needed"]:
                    w(f"  its code seems to need only: {', '.join(c[4:] for c in info['needed'])}")
                    w(f"  allowance matching what was found: calls_named [ "
                      + ", ".join(f'"{c[4:]}"' for c in info["needed"]) + " ]")
            continue
        names = info["allowed"] if not call else [f"sys:{call}"]
        if call and f"sys:{call}" not in info["allowed"] and info["allowed"] != ["*"]:
            continue
        w(f"\n{path} (Allows.antt:{info['line']}): {info['allowance']}")
        for atom in names:
            if atom == "*":
                continue
            reasons = info["reasons"].get(atom, [])
            if reasons:
                fn, text, line, std, strength, through = reasons[0]
                via = f" via {through}" if through else ""
                w(f"  {atom[4:]}: {fn}{via} -> {text} (line {line}) -> {std}  [{strength}]")
            else:
                w(f"  {atom[4:]}: no call in this path matched it  <- check it; it may be unneeded, "
                  f"or reached through generic code")
        for atom in info["missing"]:
            w(f"  {atom[4:]}: needed by the source but NOT allowed; the proof should fail, "
              f"or the match is wrong")
        if suggest and info["unused"]:
            keep = [c[4:] for c in info["allowed"] if c not in info["unused"]]
            w(f"  allowance matching what was found: calls_named [ " + ", ".join(f'"{c}"' for c in keep) + " ]"
              if keep else "  allowance matching what was found: allocations")


def print_resources(a: Analysis) -> None:
    print("NAMED IN THE SOURCE (not proved: Rattle's limits can't fix a path or a host)")
    if not a.resources:
        print("  nothing: no file, host or environment variable is named in a call")
        return
    labels = {"file": "file", "host": "host", "env": "environment", "args": "arguments"}
    for r in a.resources:
        print(f"  {labels[r['kind']]:<12} {r['value']:<32} {r['call']} in {r['function']} ({r['where']})")
    computed = [r for r in a.resources if not r["literal"]]
    if computed:
        print(f"  {len(computed)} of these are computed at run time, so no reading of the source can "
              f"say where they point.")
