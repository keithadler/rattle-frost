# Copyright 2026 Keith Adler
# SPDX-License-Identifier: Apache-2.0

"""Conservative, source-only checks for hollow function contracts."""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

from . import core

RULES = {
    "RF101": ("TrivialPostcondition", "Postcondition adds no constraint", "error"),
    "RF102": ("ImpossiblePrecondition", "Precondition excludes every input", "error"),
    "RF103": ("MissingResultConstraint", "No visible result constraint", "warning"),
}


@dataclass(frozen=True)
class Finding:
    rule: str
    level: str
    file: str
    line: int
    function: str
    message: str

    def describe(self):
        return f"{self.file}:{self.line}: {self.level} {self.rule} {self.function}: {self.message}"


# Preserve line numbers and keep braces, keywords and 'result' in strings
# from influencing the source reader. Leave a token so "..." is never empty.
_LITERAL = re.compile(r'"(?:\\.|[^"\\])*"|//[^\n]*|/\*.*?\*/', re.S)
_CLAUSE = re.compile(r"(?<![\w*])(requires|ensures)\*?\s*\{")
_SELF = re.compile(r"([A-Za-z_]\w*)\s*(≡|≠|<|>)\s*\1")


def _mask(m):
    token = '"_"' if m[0].startswith('"') else " "
    return token + "\n" * m[0].count("\n")


def _clauses(tail):
    """Read only top-level ordinary clauses, skipping nested and IO blocks."""
    start = 0
    while (brace := tail.find("{", start)) >= 0:
        end = core.match_brace(tail, brace)
        if tail[end-1:end] != "}":
            return
        match = _CLAUSE.search(tail, start, brace + 1)
        if match:
            yield match[1], tail[brace+1:end-1].strip(), tail.count("\n", 0, match.start())
        start = end


def _constant(expr):
    # Do not simplify compound terms, infer types or evaluate source.
    inner = expr.lstrip("( \t\r\n").rstrip(") \t\r\n")
    if expr.count("(") == expr.count(")"):
        expr = inner
    if expr in ("⊤", "true"):
        return True
    if expr in ("⊥", "false"):
        return False
    match = _SELF.fullmatch(expr)
    if match:
        return match[2] == "≡"
    return None


def scan(src: Path, name: str, raw: str):
    functions = core.parse_functions(src, Path(name), _LITERAL.sub(_mask, raw))
    for fn in functions:
        def finding(rule, line, message):
            return Finding(rule, RULES[rule][2], name, line, fn.path, message)

        has_result = False
        trivial = False
        for kind, expr, offset in _clauses(fn.clauses):
            value = _constant(expr)
            if kind == "requires" and value is False:
                yield finding("RF102", fn.line + offset,
                              f"requires {{ {expr} }} rules out every input.")
            if kind == "ensures":
                has_result |= bool(re.search(r"\bresult\b", expr))
                if value is True:
                    trivial = True
                    yield finding("RF101", fn.line + offset,
                                  f"ensures {{ {expr} }} always holds. This clause constrains nothing.")

        # Only report return types we recognize, and defer custom specs.
        signature = fn.clauses.partition("{")[0]
        if (not trivial and not has_result
                and re.search(r"\)\s*->\s*(?:bool|[iu](?:8|16|32|64|128|size))\b", signature)
                and not re.search(r"\b(?:spec|ensures\*?\s+\w+)\s*\{", fn.clauses)):
            yield finding("RF103", fn.line, "No ordinary ensures clause mentions result. "
                          "Check whether the return value needs a guarantee.")


def check(crate: Path):
    src = crate / "src"
    if not src.is_dir():
        raise ValueError(f"expected Rattle sources under {src}")
    files = sorted(src.rglob("*.rt"))
    if not files:
        raise ValueError(f"no .rt files under {src}")
    return [f for path in files for f in scan(Path("src"), path.relative_to(crate).as_posix(), path.read_text())]


def render(findings, title="Contract quality"):
    lines = [f"{title} (source checks only)"]
    lines.extend(f.describe() for f in findings)
    errors = sum(f.level == "error" for f in findings)
    warnings = len(findings) - errors
    lines.append(f"{errors} error{'s' if errors != 1 else ''}, {warnings} warning{'s' if warnings != 1 else ''}")
    return "\n".join(lines)
