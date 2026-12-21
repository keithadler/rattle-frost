#!/usr/bin/env python3
# Copyright 2026 Keith Adler
# SPDX-License-Identifier: Apache-2.0
"""Offline integration demo. All commits and SSH keys are disposable test data."""

import argparse
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
FIX = ROOT / "tests/fixtures"


def execute(*cmd, expected=0):
    proc = subprocess.run(cmd, capture_output=True, text=True)
    if proc.returncode != expected:
        raise SystemExit(f"expected {expected}, got {proc.returncode}\n{proc.stdout}{proc.stderr}")
    return proc.stdout.strip()


def demo(work, output):
    repo = work / "repo"
    crate = repo / "apps/greeter"
    shutil.copytree(FIX / "greeter_v1", crate)
    source = crate / "src/main.rt"
    original = source.read_text()
    key = work / "demo-key"
    log = work / "history.jsonl"
    signers = work / "allowed_signers"
    config = work / "gate.json"

    def git(*args):
        return execute("git", "-C", repo, "-c", "user.email=demo@example.org", "-c", "user.name=Demo",
                       "-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null", *args)

    def frost(*args, expected=0):
        return execute(sys.executable, ROOT / "rattle_frost.py", *args, expected=expected)

    def commit(message):
        git("add", "-A")
        git("commit", "-qm", message)
        return git("rev-parse", "HEAD")

    def approve(label):
        # This key exists only for the lifetime of this demo.
        out = frost("approve", crate, "--history", log, "--by", "demo", "--label", label,
                    "--allowed-signers", signers, "--sign-with", key)
        config.write_text(json.dumps({"allowed_signers": signers.name, "crates": {
            "apps/greeter": {"history": log.name, "head": out.split()[-1]}}}))

    def review(name, proof, expected, *options):
        prefix = output / name
        frost("review", "--repo", repo, "--base", base, "--head", "HEAD", "--gate", config,
              "--proof-commit", proof, "--challenge", "--decision", prefix.with_suffix(".json"),
              "--markdown", prefix.with_suffix(".md"), "--sarif", prefix.with_suffix(".sarif"),
              *options, expected=3 if expected else 0)
        data = json.loads(prefix.with_suffix(".json").read_text())
        if data["blocking_rules"] != expected:
            raise SystemExit(f"{name}: unexpected blockers {data['blocking_rules']}")
        if name == "03-hollow":
            if not any(f["ruleId"] == "RF104" and f["level"] == "warning" for f in data["findings"]):
                raise SystemExit("Expected an advisory challenge for the hollow contract")
        print(f"{name:24} {data['decision'].upper():5}  {', '.join(expected)}")

    git("init", "-q")
    base = commit("Baseline")
    execute("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", key)
    signers.write_text('demo namespaces="rattle-frost-approval" ' + key.with_suffix(".pub").read_text())
    approve("baseline")
    source.write_text(original.replace("{ n * 2 }", "{ n + n }"))
    body = commit("Body-only rewrite")
    # Simulate a CI job's output for these synthetic fixtures. No proof is run.
    review("01-body", body, [])
    review("02-stale-proof", base, ["RF005"])
    source.write_text(original.replace("result ≡ n * 2", "true"))
    hollow = commit("Drop the result guarantee")
    review("03-hollow", hollow, ["RF006", "RF101"])
    source.write_text(original)
    shutil.copy(FIX / "greeter_v2/specs/Allows.antt", crate / "specs/Allows.antt")
    wider = commit("Add openat and unlinkat")
    review("04-wider", wider, ["RF001", "RF006"])
    approve("expanded")
    review("05-approved", wider, ["RF001"])
    review("06-accepted", wider, [], "--allow-wider")
    review("07-policy", wider, ["RF002"], "--allow-wider", "-p", ROOT / "examples/gate/greeter.policy")
    review("08-frozen", wider, ["RF004"], "--allow-wider", "--freeze-specs")
    (output / "timeline.json").write_text(frost("history", log, "--allowed-signers", signers, "--json") + "\n")
    (output / "brief.json").write_text(frost("brief", crate, "--base", base, "--json") + "\n")
    frost("report", crate, "-o", output / "audit.html")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path, help="new output directory for the reports")
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=False)
    print("Demo only. Proof job IDs are simulated. No Rattle proofs are run.")
    with tempfile.TemporaryDirectory(prefix="frost-demo-") as directory:
        demo(Path(directory).resolve(), args.output.resolve())
    print(f"Open {args.output / '03-hollow.md'} or {args.output / 'audit.html'}")
