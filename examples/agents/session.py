#!/usr/bin/env python3
# Copyright 2026 Keith Adler
# SPDX-License-Identifier: Apache-2.0
"""A dependency-free MCP client for an offline review. No model or network needed."""

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CRATE = ROOT / "tests/fixtures/fetcher"


def request(mid, method, params):
    return {"jsonrpc": "2.0", "id": mid, "method": method, "params": params}


def tool(mid, name, **kwargs):
    return request(mid, "tools/call", {"name": name, "arguments": {"crate": str(CRATE), **kwargs}})


messages = [
    request(1, "initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                              "clientInfo": {"name": "offline-example", "version": "1"}}),
    {"jsonrpc": "2.0", "method": "notifications/initialized"},
    request(2, "tools/list", {}),
    tool(3, "brief", rules='forbid changing files in "config"'),
    tool(4, "why", call="unlinkat"),
    tool(5, "resources"),
    tool(6, "quality"),
    request(7, "tools/call", {"name": "challenge", "arguments": {
        "crate": str(ROOT / "examples/challenge/relaxed"), "function": "math::double"}}),
]

with subprocess.Popen([sys.executable, ROOT / "rattle_frost.py", "mcp"], text=True,
                      stdin=subprocess.PIPE, stdout=subprocess.PIPE) as server:
    try:
        for message in messages:
            server.stdin.write(json.dumps(message) + "\n")
            server.stdin.flush()
            if "id" not in message:
                continue
            reply = json.loads(server.stdout.readline())
            if reply.get("id") != message["id"] or "error" in reply or reply["result"].get("isError"):
                raise SystemExit(reply)
            result = reply["result"]
            if reply["id"] == 2:
                print("Tools:", ", ".join(t["name"] for t in result["tools"]))
            elif reply["id"] == 3:
                brief = result["structuredContent"]
                print("Crate:", brief["crate"], "Approval checked:", brief["approval_checked"])
                for violation in brief["violations"]:
                    print("Review:", violation["message"])
            elif reply["id"] in (4, 5, 7):
                print(result["content"][0]["text"])
            elif reply["id"] == 6:
                for finding in result["structuredContent"]["findings"]:
                    print(finding["rule"], finding["function"], finding["message"])
    finally:
        server.stdin.close()
if server.returncode:
    raise SystemExit(server.returncode)
