# Copyright 2026 Keith Adler
# SPDX-License-Identifier: Apache-2.0

"""Try small return expressions against one contract, without running its body."""

from __future__ import annotations

import itertools
from pathlib import Path

from . import contracts, core


def _literal(value):
    return str(value).lower()


def _inputs(env):
    return ", ".join(f"{k}={_literal(v)}" for k, v in env.items()) or "no arguments"


def _candidates(inputs, kind, common):
    # Include an actual common constant even if it isn't an obvious boundary.
    if kind == "bool":
        constants = [False, True]
    else:
        domain = contracts.DOMAINS[kind]
        constants = [0, 1, domain[-1]]
        if kind == "i8":
            constants.extend([-1, domain[0]])
        if common and not common.intersection(constants):
            constants.append(min(common))
    for value in constants:
        yield _literal(value), lambda env, v=value: v
    for name, typ in inputs.items():
        if typ == kind:
            yield name, lambda env, key=name: env[key]
            if kind != "bool":
                yield f"2*{name}", lambda env, key=name: 2 * env[key]


def _evaluate(fn):
    inputs, outputs, pre, post = contracts.parse(fn)
    if not outputs:
        raise contracts.Unsupported("expected an explicit bool, u8 or i8 return type")
    kind = outputs["result"]
    domains, results = contracts.bounded_domains(inputs, outputs, len(pre) + len(post))
    # At most 65,536 input/result pairs. Preserve domain order for witnesses.
    rows = []
    common = set(results)
    ambiguous = None
    impossible = None
    for values in itertools.product(*domains):
        env = dict(zip(inputs, values))
        if not all(test(env) for test in pre):
            continue
        allowed = []
        for value in results:
            env["result"] = value
            if all(test(env) for test in post):
                allowed.append(value)
        del env["result"]
        if not allowed and impossible is None:
            impossible = env
        if len(allowed) > 1 and ambiguous is None:
            ambiguous = {"inputs": env, "results": allowed[:2]}
        common.intersection_update(allowed)
        rows.append((env, set(allowed)))

    if not rows:
        return {"status": "empty_domain", "valid_inputs": 0}
    if impossible is not None:
        return {"status": "no_result", "valid_inputs": len(rows), "inputs": impossible}

    candidates = []
    for expression, compute in _candidates(inputs, kind, common):
        rejected, first = 0, None
        for env, allowed in rows:
            value = compute(env)
            if value not in allowed:
                rejected += 1
                if first is None:
                    first = {"inputs": env, "result": value,
                             "reason": "out_of_range" if value not in results else "postcondition"}
        candidates.append({"expression": expression, "rejected": rejected,
                           "survives": rejected == 0, "first_rejection": first})
    return {"status": "multiple" if ambiguous else "unique", "valid_inputs": len(rows),
            "ambiguity": ambiguous, "candidates": candidates}


def analyze(fn, file):
    try:
        details = _evaluate(fn)
    except contracts.Unsupported as err:
        # A partial enumeration must never yield a survivor.
        details = {"status": "unknown", "reason": str(err)}
    return {"function": fn.path, "file": file, "line": fn.line, **details}


def scan(crate: Path, function: str | None = None):
    src = crate / "src"
    if not src.is_dir() or not any(src.rglob("*.rt")):
        raise ValueError(f"no Rattle source under {src}")
    functions = core.read_functions(src)
    if function is not None:
        functions = [fn for fn in functions if fn.path == function]
        if len(functions) != 1:
            raise ValueError(f"expected one function named {function!r}, found {len(functions)}")
    else:
        functions = [fn for fn in functions if "{" in fn.clauses]
    return [analyze(fn, Path(fn.file).relative_to(crate).as_posix()) for fn in functions]


def report(crate, function=None):
    return {"format": "rattle-frost-challenge/1", "source_only": True, "proved": False,
            "functions": scan(crate, function)}


def summary(item):
    status = item["status"]
    if status == "unknown":
        return f"unknown ({item['reason']})"
    if status == "empty_domain":
        return "no valid inputs. No candidates evaluated."
    count = item["valid_inputs"]
    scope = f"{count} valid input" + ("" if count == 1 else "s")
    if status == "no_result":
        return f"no permitted result for {_inputs(item['inputs'])} ({scope})"
    allowed = [c["expression"] for c in item["candidates"] if c["survives"]]
    example = item["ambiguity"]
    if example:
        a, b = map(_literal, example["results"])
        detail = f"multiple results: {_inputs(example['inputs'])} permits both {a} and {b}"
    else:
        detail = "exactly one permitted result per input"
    return (f"{scope}, {detail}. "
            f"Allowed on every input: {', '.join(allowed) or 'none of the candidates'}.")


def render(data):
    lines = ["Contract challenges (source model only, no proof or execution)"]
    if not data["functions"]:
        lines.append("No inline contracts detected. Use --function to select a declaration.")
    for item in data["functions"]:
        lines.append(f"\n{item['file']}:{item['line']} {item['function']}")
        lines.append("  " + summary(item))
        for candidate in item.get("candidates", []):
            first = candidate["first_rejection"]
            if first is None:
                continue
            reason = " (out of range)" if first["reason"] == "out_of_range" else ""
            lines.append(f"  return {candidate['expression']}: rejected on "
                         f"{candidate['rejected']}/{item['valid_inputs']}, first "
                         f"{_inputs(first['inputs'])}, result={_literal(first['result'])}{reason}")
    return "\n".join(lines)
