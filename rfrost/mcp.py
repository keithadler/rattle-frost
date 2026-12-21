# Copyright 2026 Keith Adler
# SPDX-License-Identifier: Apache-2.0

"""rattle-frost over the Model Context Protocol: stdio JSON-RPC, no dependencies.

The tools only read. There is no tool to approve, sign or write anything: the
decision to widen what code may do sits with a person, and a server that
approved on request would hand it back to the machine.
"""

from __future__ import annotations

import contextlib
import io
import json
import sys
from pathlib import Path

from . import core, needs, policy, quality, review, seccomp

PROTOCOL = "2025-06-18"

TOOLS = [
    {"name": "quality", "description": "Find hollow contracts and missing result constraints in source.",
     "inputSchema": {"type": "object", "properties": {"crate": {"type": "string"}}, "required": ["crate"]}},
    {"name": "explain", "description": "Plain-English manifest of what a Rattle crate may do, from its proved limits.",
     "inputSchema": {"type": "object", "properties": {"crate": {"type": "string", "description": "Crate folder"}},
                     "required": ["crate"]}},
    {"name": "diff", "description": "Compare two versions of a crate by what they may do. Accepts folders, "
                                    "approval JSON, or REV:PATH in a git repository.",
     "inputSchema": {"type": "object", "properties": {"old": {"type": "string"}, "new": {"type": "string"}},
                     "required": ["old", "new"]}},
    {"name": "why", "description": "For each allowed system call, the line of source that seems to need it, "
                                   "and calls allowed that nothing matched. Read from source, not proved.",
     "inputSchema": {"type": "object", "properties": {"crate": {"type": "string"},
                                                      "call": {"type": "string"}}, "required": ["crate"]}},
    {"name": "resources", "description": "Files, hosts and environment variables named in the source.",
     "inputSchema": {"type": "object", "properties": {"crate": {"type": "string"}}, "required": ["crate"]}},
    {"name": "policy", "description": "Check a crate against policy rules given as text. Repairs are never "
                                      "suggested here: an agent that is told how to clear its own refusal has "
                                      "been told how to widen its bounds.",
     "inputSchema": {"type": "object", "properties": {"crate": {"type": "string"},
                                                      "rules": {"type": "string"}}, "required": ["crate", "rules"]}},
    {"name": "seccomp", "description": "A seccomp profile from main's proved limit, as JSON text.",
     "inputSchema": {"type": "object", "properties": {"crate": {"type": "string"}}, "required": ["crate"]}},
]


def _capture(fn, *args, **kwargs) -> str:
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        fn(*args, **kwargs)
    return buf.getvalue()


def call(name: str, args: dict) -> str:
    if name == "quality":
        return quality.render(quality.check(Path(args["crate"])))
    if name == "explain":
        crate = Path(args["crate"])
        return _capture(core.print_manifest, core.build_manifest(crate), core.load_rows(crate))
    if name == "diff":
        try:
            old, new = review.manifest_of(args["old"]), review.manifest_of(args["new"])
            rows = core.load_rows(Path(new["path"]))
            ch = review.changes(old, new, rows)
            wider = [l for c in ch for l in review.describe_change(c, rows, True)]
            narrower = [l for c in ch if not c.note for l in review.describe_change(c, rows, False)]
        finally:
            review.close_snapshots()
        if not wider and not narrower:
            return "Same capabilities."
        return "\n".join(["WIDER:"] + [f"  + {l}" for l in wider] + ["NARROWER:"] + [f"  - {l}" for l in narrower])
    if name == "why":
        crate = Path(args["crate"])
        return _capture(needs.print_why, needs.analyse(crate), core.load_rows(crate), args.get("call"), True)
    if name == "resources":
        return _capture(needs.print_resources, needs.analyse(Path(args["crate"])))
    if name == "policy":
        crate = Path(args["crate"])
        m, rows = core.build_manifest(crate), core.load_rows(crate)
        rules = policy.parse(args["rules"], "<rules>")
        findings = policy.check(m, rules, rows, needs.analyse(crate, m), automated=True)
        return _capture(policy.print_findings, findings, ["<rules>"])
    if name == "seccomp":
        crate = Path(args["crate"])
        return json.dumps(seccomp.build(core.build_manifest(crate), core.load_rows(crate)), indent=1)
    raise KeyError(name)


def serve(stdin=sys.stdin, stdout=sys.stdout) -> None:
    def send(obj):
        stdout.write(json.dumps(obj) + "\n")
        stdout.flush()

    for line in stdin:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            send({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "parse error"}})
            continue
        mid, method = msg.get("id"), msg.get("method")
        if mid is None:
            continue  # a notification
        if method == "initialize":
            send({"jsonrpc": "2.0", "id": mid, "result": {
                "protocolVersion": msg.get("params", {}).get("protocolVersion", PROTOCOL),
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "rattle-frost", "version": core.VERSION},
                "instructions": "Read-only review of Rattle crates. Nothing here approves or writes."}})
        elif method == "tools/list":
            send({"jsonrpc": "2.0", "id": mid, "result": {"tools": TOOLS}})
        elif method == "tools/call":
            params = msg.get("params", {})
            try:
                text = call(params.get("name"), params.get("arguments", {}))
                send({"jsonrpc": "2.0", "id": mid, "result": {"content": [{"type": "text", "text": text}]}})
            except KeyError as err:
                send({"jsonrpc": "2.0", "id": mid, "error": {"code": -32602, "message": f"unknown tool {err}"}})
            except Exception as err:  # report, don't crash the server
                send({"jsonrpc": "2.0", "id": mid, "result": {
                    "content": [{"type": "text", "text": f"error: {err}"}], "isError": True}})
        elif method == "ping":
            send({"jsonrpc": "2.0", "id": mid, "result": {}})
        else:
            send({"jsonrpc": "2.0", "id": mid, "error": {"code": -32601, "message": f"no method {method}"}})
