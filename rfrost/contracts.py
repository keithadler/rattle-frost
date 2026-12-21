# Copyright 2026 Keith Adler
# SPDX-License-Identifier: Apache-2.0

"""Exhaustive comparison for a small, closed subset of inline contracts."""

import itertools
import math
import operator
import re

DOMAINS = {"bool": (False, True), "u8": range(256), "i8": range(-128, 128)}
OPS = {"≡": operator.eq, "≠": operator.ne, "<": operator.lt, ">": operator.gt,
       "≤": operator.le, "≥": operator.ge, "<=": operator.le, ">=": operator.ge}
SIGNATURE = re.compile(r"\(([^()]*)\)\s*(?:->\s*(bool|u8|i8)\b)?")
CLAUSE = re.compile(r"\s*(requires|ensures)\s*\{([^{}]*)\}")
ATOM = re.compile(r"(\w+)\s*(≡|≠|<=|>=|≤|≥|<|>)\s*(-?\w+)(?:\s*\*\s*([0-9]{1,3}))?")


class Unsupported(Exception):
    pass


def predicate(expr, types):
    if expr in ("⊤", "true", "⊥", "false"):
        return lambda env: expr in ("⊤", "true")
    m = ATOM.fullmatch(expr)
    if not m or m[1] not in types:
        raise Unsupported("unsupported expression")
    left, op, right, factor = m.groups()
    kind = types[left]
    if kind == "bool" and (op not in ("≡", "≠") or factor):
        raise Unsupported("unsupported Boolean comparison")
    if right in types and types[right] == kind:
        value = operator.itemgetter(right)
    elif kind == "bool" and right in ("true", "false"):
        value = lambda env: right == "true"
    elif kind != "bool" and re.fullmatch(r"-?[0-9]{1,3}", right) and int(right) in DOMAINS[kind]:
        value = lambda env: int(right)
    else:
        raise Unsupported("unknown operand or type mismatch")

    def test(env):
        rhs = value(env)
        if factor:
            rhs *= int(factor)
            if rhs not in DOMAINS[kind]:
                raise Unsupported("product outside the declared type")
        return OPS[op](env[left], rhs)
    return test


def parse(fn):
    tail = fn.clauses.strip()
    sig = SIGNATURE.match(tail)
    if not sig:
        raise Unsupported("unsupported signature")
    inputs = {}
    for param in sig[1].split(",") if sig[1].strip() else []:
        m = re.fullmatch(r"\s*([A-Za-z_]\w*)\s*:\s*(bool|u8|i8)\s*", param)
        if not m or m[1] in inputs or m[1] in ("result", "true", "false"):
            raise Unsupported("unsupported parameter")
        inputs[m[1]] = m[2]
    outputs = {"result": sig[2]} if sig[2] else {}
    pre, post = [], []
    pos = sig.end()
    while pos < len(tail):
        clause = CLAUSE.match(tail, pos)
        if not clause:
            raise Unsupported("unsupported clause or return type")
        if clause[1] == "requires":
            pre.append(predicate(clause[2].strip(), inputs))
        else:
            post.append(predicate(clause[2].strip(), inputs | outputs))
        pos = clause.end()
    return inputs, outputs, pre, post


def bounded_domains(inputs, outputs, checks):
    domains = [DOMAINS[t] for t in inputs.values()]
    results = DOMAINS[outputs["result"]] if outputs else (None,)
    size = math.prod(map(len, domains)) * len(results)
    if size > 65_536 or size * checks > 1_048_576:
        raise Unsupported("comparison budget exceeded")
    return domains, results


def compare(old, new):
    """Report one witness per direction. Only compare results on shared inputs."""
    try:
        old_decl = old.header.removesuffix(old.clauses.strip()).strip()
        new_decl = new.header.removesuffix(new.clauses.strip()).strip()
        if old_decl != new_decl:
            raise Unsupported("changed declaration")
        inputs, outputs, pre, post = parse(old)
        other, returns, new_pre, new_post = parse(new)
        if list(inputs.items()) != list(other.items()) or outputs != returns:
            raise Unsupported("changed signature")
        checks = sum(map(len, (pre, post, new_pre, new_post)))
        domains, results = bounded_domains(inputs, outputs, checks)
        found = {}
        shared = False

        def record(kind, before, after, env):
            if before != after:
                label = ("newly allowed " if after else "no longer allowed ") + kind
                if label not in found:
                    found[label] = ", ".join(f"{k}={str(v).lower()}" for k, v in env.items()) or "no arguments"

        for values in itertools.product(*domains):
            env = dict(zip(inputs, values))
            a = all(test(env) for test in pre)
            b = all(test(env) for test in new_pre)
            record("input", a, b, env)
            if not (a and b):
                continue
            shared = True
            for result in results:
                if outputs:
                    env["result"] = result
                record("result" if outputs else "return", all(test(env) for test in post),
                       all(test(env) for test in new_post), env)
        messages = [f"{key}: {value}" for key, value in found.items()]
        if not shared:
            messages.append("no shared inputs to compare results")
        return messages or ["same allowed inputs and results"]
    except Unsupported as err:
        return [f"unknown ({err})"]
