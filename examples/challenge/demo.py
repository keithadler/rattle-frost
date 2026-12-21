#!/usr/bin/env python3
# Copyright 2026 Keith Adler
# SPDX-License-Identifier: Apache-2.0

"""Reproduce the roadmap's small contract experiment using the bounded evaluator."""

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from rfrost import contracts, core  # noqa: E402

SOURCE = ROOT / "tests/fixtures/greeter_v1/src/main.rt"


def double(text):
    functions = core.parse_functions(SOURCE.parent, SOURCE, text)
    fn, = [f for f in functions if f.path == "math::double"]
    return fn


def main():
    text = SOURCE.read_text(encoding="utf-8")
    if text.count("result ≡ n * 2") != 1:
        raise SystemExit("Expected the original greeter_v1 double contract.")
    original = double(text)
    relaxed = double(text.replace("result ≡ n * 2", "result ≤ n * 2"))
    print("Source model only. No Rattle program is compiled or run.")
    print(*contracts.compare(original, relaxed), sep="\n")
    candidates = [
        ("return 0", lambda n: 0),
        ("return n", lambda n: n),
        ("return 2*n", lambda n: 2 * n),
        ("return 1", lambda n: 1),
    ]
    for title, fn in [("Original", original), ("Relaxed", relaxed)]:
        inputs, outputs, pre, post = contracts.parse(fn)
        if inputs != {"n": "u8"} or outputs != {"result": "u8"}:
            raise SystemExit("This demo needs double(n: u8) -> u8.")
        valid = [n for n in range(256) if all(p({"n": n}) for p in pre)]
        if not valid:
            raise SystemExit("No valid inputs. Cannot evaluate candidates.")
        print(f"\n{title} ({len(valid)} valid inputs)")
        for name, candidate in candidates:
            rejected = []
            for n in valid:
                result = candidate(n)
                if result not in range(256):
                    raise SystemExit(f"{name} produced an out-of-range value at n={n}")
                if not all(p({"n": n, "result": result}) for p in post):
                    rejected.append(n)
            if rejected:
                first = rejected[0]
                detail = f"rejected on {len(rejected)}/{len(valid)}, first n={first}, result={candidate(first)}"
            else:
                detail = "allowed on every valid input"
            print(f"  {name:12} {detail}")


if __name__ == "__main__":
    main()
