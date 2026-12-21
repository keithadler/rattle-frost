# Copyright 2026 Keith Adler
# SPDX-License-Identifier: Apache-2.0

"""Differential testing of two explicitly supplied, trusted executables."""

from __future__ import annotations

import base64
import json
import math
import os
import selectors
import signal
import subprocess
import tempfile
import time
from pathlib import Path

MAX_OUTPUT = 1024 * 1024


def _fields(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate key {key!r}")
        obj[key] = value
    return obj


def cases(path):
    """Validate the entire corpus before starting either executable."""
    result = {}
    for number, line in enumerate(path.read_text(encoding="utf-8").split("\n"), 1):
        if not line.strip():
            continue
        try:
            obj = json.loads(line, object_pairs_hook=_fields)
            if not isinstance(obj, dict) or set(obj) - {"name", "args", "stdin", "stdin_base64"}:
                raise ValueError("expected an object with name, optional args and stdin or stdin_base64")
            name = obj.get("name")
            if not isinstance(name, str) or not name.strip() or not name.isprintable() or name in result:
                raise ValueError("expected a unique, printable, nonempty case name")
            args = obj.get("args", [])
            if not isinstance(args, list) or any(not isinstance(a, str) or "\0" in a for a in args):
                raise ValueError("args must be an array of strings without NUL")
            if "stdin" in obj and "stdin_base64" in obj:
                raise ValueError("choose stdin or stdin_base64")
            data = obj.get("stdin", obj.get("stdin_base64", ""))
            if not isinstance(data, str):
                raise ValueError("expected string input")
            payload = base64.b64decode(data, validate=True) if "stdin_base64" in obj else data.encode()
            result[name] = (args, payload, number)
        except ValueError as err:
            raise ValueError(f"{path}:{number}: {err}") from err
    if not result:
        raise ValueError("empty case file")
    return result


def _run(executable, args, payload, timeout):
    # No shell. Communicate over pipes with bounded memory and a single deadline
    # covering input, both output streams and termination.
    output = {"stdout": bytearray(), "stderr": bytearray()}
    with tempfile.TemporaryDirectory(prefix="rfrost-compare-") as cwd, selectors.DefaultSelector() as sel:
        with subprocess.Popen([str(executable), *args], cwd=cwd, start_new_session=True,
                              env={"PATH": os.defpath, "LC_ALL": "C", "TZ": "UTC"},
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as proc:
            try:
                deadline = time.monotonic() + timeout
                remaining = memoryview(payload)
                if remaining:
                    os.set_blocking(proc.stdin.fileno(), False)
                    sel.register(proc.stdin, selectors.EVENT_WRITE, "stdin")
                else:
                    proc.stdin.close()
                for channel in output:
                    sel.register(getattr(proc, channel), selectors.EVENT_READ, channel)
                while sel.get_map():
                    left = deadline - time.monotonic()
                    if left <= 0:
                        raise RuntimeError("timeout")
                    for key, _ in sel.select(left):
                        if key.data == "stdin":
                            try:
                                remaining = remaining[os.write(key.fd, remaining[:4096]):]
                            except BrokenPipeError:
                                remaining = remaining[:0]
                            if not remaining:
                                sel.unregister(key.fileobj)
                                key.fileobj.close()
                            continue
                        chunk = os.read(key.fd, 65536)
                        if not chunk:
                            sel.unregister(key.fileobj)
                        else:
                            output[key.data].extend(chunk)
                            if sum(map(len, output.values())) > MAX_OUTPUT:
                                raise RuntimeError("output exceeded 1 MiB")
                try:
                    status = proc.wait(timeout=max(0, deadline - time.monotonic()))
                except subprocess.TimeoutExpired:
                    raise RuntimeError("timeout") from None
                if status < 0:
                    raise RuntimeError(f"terminated by signal {-status}")
                return {"exit": status, **output}
            finally:
                if proc.returncode is None:
                    try:
                        os.killpg(proc.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass


def differences(reference, candidate):
    delta = {}
    if reference["exit"] != candidate["exit"]:
        delta["exit"] = {"reference": reference["exit"], "candidate": candidate["exit"]}
    for stream in ("stdout", "stderr"):
        a, b = reference[stream], candidate[stream]
        if a != b:
            offset = next((i for i, (x, y) in enumerate(zip(a, b)) if x != y), min(len(a), len(b)))
            delta[stream] = {"offset": offset, "reference_size": len(a), "candidate_size": len(b),
                             "reference": a[offset:offset+16].hex(), "candidate": b[offset:offset+16].hex()}
    return delta


def compare(reference: Path, candidate: Path, corpus: Path, timeout: float, case=None):
    if os.name != "posix":
        raise ValueError("compare requires POSIX process groups and pipes")
    if not math.isfinite(timeout) or not 0 < timeout <= 3600:
        raise ValueError("timeout must be positive and at most 3600 seconds")
    programs = {"reference": reference.absolute(), "candidate": candidate.absolute()}
    for path in programs.values():
        if not path.is_file() or not os.access(path, os.X_OK):
            raise ValueError(f"expected an executable file: {path}")
    tests = cases(corpus)
    if case is not None:
        if case not in tests:
            raise ValueError(f"unknown case {case!r}")
        tests = {case: tests[case]}
    report = {"format": "rattle-frost-compare/1", "proved": False, "total": len(tests),
              "matched": 0, "mismatches": [], "errors": []}
    for name, (args, payload, line) in tests.items():
        runs = {}
        for role, path in programs.items():
            try:
                runs[role] = _run(path, args, payload, timeout)
            except (RuntimeError, OSError) as err:
                report["errors"].append({"case": name, "line": line, "program": role, "reason": str(err)})
                break
        else:
            delta = differences(runs["reference"], runs["candidate"])
            if delta:
                report["mismatches"].append({"case": name, "line": line, "differences": delta})
            else:
                report["matched"] += 1
    return report


def render(report):
    lines = [f"{report['matched']}/{report['total']} cases matched. "
             "Observed behavior only. Equivalence is unproved."]
    for item in report["mismatches"]:
        lines.append(f"Mismatch at line {item['line']} ({item['case']})")
        for key, diff in item["differences"].items():
            if key == "exit":
                lines.append(f"  exit: reference {diff['reference']}, candidate {diff['candidate']}")
            else:
                lines.append(f"  {key} at byte {diff['offset']} (hex): "
                             f"reference {diff['reference'] or 'EOF'}, candidate {diff['candidate'] or 'EOF'}")
    for err in report["errors"]:
        lines.append(f"Inconclusive at line {err['line']} ({err['case']}), {err['program']}: {err['reason']}")
    return "\n".join(lines)
