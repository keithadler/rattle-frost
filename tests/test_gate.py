# Copyright 2026 Keith Adler
# SPDX-License-Identifier: Apache-2.0

import contextlib
import io
import json
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from rfrost import cli

FIX = Path(__file__).resolve().parent / "fixtures"


def run(*args):
    out = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
        status = cli.main(args)
    return status, out.getvalue()


@unittest.skipUnless(shutil.which("git") and shutil.which("ssh-keygen"), "needs Git and OpenSSH")
class Gate(unittest.TestCase):
    def git(self, *args):
        return subprocess.check_output(["git", "-C", self.repo, "-c", "user.name=Test",
                                        "-c", "user.email=test@example.org", "-c", "commit.gpgsign=false",
                                        *args], text=True).strip()

    def commit(self):
        self.git("add", "-A")
        self.git("commit", "-qm", "test")
        self.sha = self.git("rev-parse", "HEAD")

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.repo = self.root / "repo"
        self.crate = self.repo / "apps/greeter"
        shutil.copytree(FIX / "greeter_v1", self.crate)
        self.source = self.crate / "src/main.rt"
        self.git("init", "-q")
        self.commit()
        self.base = self.sha
        self.key = self.root / "key"
        self.config = self.root / "gate.json"
        self.log = self.root / "log.jsonl"
        self.report = self.root / "decision.json"
        self.md = self.root / "review.md"
        self.sarif = self.root / "review.sarif"
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", self.key], check=True)
        self.signers = self.root / "allowed_signers"
        self.signers.write_text("reviewer " + self.key.with_suffix(".pub").read_text())
        self.approve()

    def approve(self):
        code, out = run("approve", self.crate, "--history", self.log, "--by", "reviewer",
                        "--sign-with", self.key, "--allowed-signers", self.signers)
        self.assertEqual(code, 0, out)
        self.config.write_text(json.dumps({"allowed_signers": self.signers.name, "crates": {
            "apps/greeter": {"history": self.log.name, "head": out.strip().split()[-1]}}}))

    def check(self, *extra, proof=True, expected=0):
        args = ["review", "--repo", self.repo, "--base", self.base, "--head", "HEAD",
                "--gate", self.config, "--decision", self.report, "--markdown", self.md, "--sarif", self.sarif]
        if proof:
            args += ["--proof-commit", self.sha]
        status, out = run(*args, *extra)
        self.assertEqual(status, expected, out)
        if expected == 1:
            return
        data = json.loads(self.report.read_text())
        self.assertEqual(data["head"], self.sha)
        self.assertFalse(data["proof_verified_by_frost"])
        self.assertIn("apps/greeter", data["history_pins"])
        self.assertEqual(data["decision"], "pass" if expected == 0 else "block")
        self.assertIn("Decision: " + data["decision"].upper(), self.md.read_text())
        self.assertEqual(data["findings"], json.loads(self.sarif.read_text())["runs"][0]["results"])
        return data["blocking_rules"]

    def test_body_only_and_dirty_checkout(self):
        self.source.write_text(self.source.read_text().replace("{ n * 2 }", "{ n + n }"))
        self.commit()
        self.source.write_text(self.source.read_text().replace("result ≡ n * 2", "true"))
        self.assertEqual(self.check(), [])
        self.assertIn("Within pinned approval", self.md.read_text())

    def test_missing_or_stale_proof_commit(self):
        self.assertEqual(self.check(proof=False, expected=3), ["RF005"])
        self.assertEqual(self.check("--proof-commit", "0"*40, proof=False, expected=3), ["RF005"])

    def test_hollow_contract_and_unapproved_edit(self):
        self.source.write_text(self.source.read_text().replace("result ≡ n * 2", "true"))
        self.commit()
        self.assertEqual(self.check("--allow-wider", expected=3), ["RF006", "RF101"])
        self.assertIn("newly allowed result", self.md.read_text())
        self.assertIn("newly allowed result", str(json.loads(self.report.read_text())["contract_edits"]))
        self.approve()
        self.assertEqual(self.check(expected=3), ["RF101"])

    def test_signed_widening_and_policy(self):
        shutil.copy(FIX / "greeter_v2/specs/Allows.antt", self.crate / "specs/Allows.antt")
        self.commit()
        self.assertEqual(self.check(expected=3), ["RF001", "RF006"])
        self.approve()
        self.assertEqual(self.check(expected=3), ["RF001"])
        self.assertEqual(self.check("--allow-wider"), [])
        policy = self.root / "offline.policy"
        policy.write_text('forbid opening files in "greeting"')
        self.assertEqual(self.check("--allow-wider", "-p", policy, expected=3), ["RF002"])

    def test_invalid_or_missing_history(self):
        self.log.write_text("{}\n")
        self.assertEqual(self.check(expected=3), ["RF006"])
        self.log.unlink()
        self.assertEqual(self.check(expected=3), ["RF006"])

    def test_rollbacks(self):
        original = self.log.read_bytes()
        self.approve()
        self.log.write_bytes(original)
        self.assertEqual(self.check(expected=3), ["RF006"])

    def test_unlisted_crate(self):
        shutil.copytree(FIX / "stderr_only", self.repo / "new crate")
        self.commit()
        self.assertIn("RF006", self.check("--allow-wider", expected=3))

    def test_deleted_crate(self):
        self.git("rm", "-qr", "apps/greeter")
        self.commit()
        self.assertEqual(self.check(expected=3), ["RF006"])

    def test_cannot_scope_away_checks(self):
        self.check("--crate", "other", expected=1)
        self.config.write_text('{"allowed_signers":"signers","crates":{}}')
        self.check(expected=1)

    def test_archive_exclusions_do_not_hide_source(self):
        (self.crate / ".gitattributes").write_text("src/main.rt export-ignore\n")
        self.source.write_text(self.source.read_text().replace("n < 128", "n < 64"))
        self.commit()
        self.assertEqual(self.check(expected=3), ["RF006"])
        self.assertIn("math::double", self.md.read_text())

    def test_root_crate_and_two_pins(self):
        root = self.repo / "src"
        shutil.copytree(FIX / "stderr_only/src", root)
        self.commit()
        log = self.root / "root.jsonl"
        code, out = run("approve", self.repo, "--by", "reviewer", "--sign-with", self.key,
                        "--history", log, "--allowed-signers", self.signers)
        self.assertEqual(code, 0, out)
        config = json.loads(self.config.read_text())
        config["crates"]["."] = {"history": log.name, "head": out.split()[-1]}
        self.config.write_text(json.dumps(config))
        self.assertEqual(self.check("--allow-wider"), [])
        self.assertIn("Approval for .", self.md.read_text())
        self.assertIn("Approval for apps/greeter", self.md.read_text())

    def test_source_policy_uses_committed_content(self):
        extra = self.crate / "src/config.rt"
        extra.write_text('fn config() { std::env::var("HOME"); }\n')
        self.commit()
        extra.unlink()
        rules = self.root / "env.policy"
        rules.write_text('forbid reading the environment "HOME"')
        self.assertEqual(self.check("-p", rules), [])
        self.assertIn("RF003", self.sarif.read_text())

    def test_freeze_overrides_signed_change(self):
        self.source.write_text(self.source.read_text().replace("n < 128", "n ≤ 127"))
        self.commit()
        self.approve()
        self.assertEqual(self.check(), [])
        self.assertEqual(self.check("--freeze-specs", expected=3), ["RF004"])

    def test_contract_challenge_is_advisory_and_pinned(self):
        self.source.write_text(self.source.read_text().replace("result ≡ n * 2", "result ≤ n * 2"))
        self.commit()
        self.approve()
        self.source.write_text(self.source.read_text().replace("result ≤ n * 2", "true"))
        self.assertEqual(self.check(), [])
        self.assertEqual(json.loads(self.sarif.read_text())["runs"][0]["results"], [])
        self.assertEqual(self.check("--challenge"), [])
        report = json.loads(self.report.read_text())
        item, = report["challenges"]
        self.assertEqual(item["ambiguity"]["inputs"], {"n": 1})
        self.assertEqual(item["file"], "apps/greeter/src/main.rt")
        finding, = [f for f in report["findings"] if f["ruleId"] == "RF104"]
        self.assertEqual(finding["level"], "warning")
        self.assertIn("2*n", self.md.read_text())

    def test_challenge_ignores_body_and_detects_removed_clauses(self):
        self.source.write_text(self.source.read_text().replace("{ n * 2 }", "{ n + n }"))
        self.commit()
        self.check("--challenge")
        self.assertEqual(json.loads(self.report.read_text())["challenges"], [])
        self.source.write_text(self.source.read_text().replace("requires { n < 128 }", "")
                               .replace("ensures { result ≡ n * 2 }", ""))
        self.commit()
        self.assertEqual(self.check("--challenge", expected=3), ["RF006"])
        item, = json.loads(self.report.read_text())["challenges"]
        self.assertEqual(item["valid_inputs"], 256)
        self.assertEqual(item["status"], "multiple")

    def test_strict_config(self):
        for bad in ('{"crates":{},"crates":{}}', '{"allowed_signers":"s","crates":{"../evil":{}}}',
                    '{"allowed_signers":"a","crates":{"x":{"history":"log","head":"short"}}}'):
            self.config.write_text(bad)
            self.check(expected=1)
