# Copyright 2026 Keith Adler
# SPDX-License-Identifier: Apache-2.0

import contextlib
import io
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import rattle_frost as rf  # noqa: E402

FIX = ROOT / "tests" / "fixtures"


def run(*argv):
    out = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
        code = rf.main([str(a) for a in argv])
    return code, out.getvalue()


class Parser(unittest.TestCase):
    def setUp(self):
        self.u = rf.Universe(rf.load_rows())

    def parse(self, text):
        return rf.EffectParser(text, self.u).parse()

    def test_no_effects(self):
        self.assertEqual(self.parse("no_effects").atoms, frozenset())

    def test_call_on_descriptor(self):
        self.assertEqual(self.parse('call_on "write" 2').atoms, {"sys:write@2"})

    def test_all_but_heap(self):
        atoms = self.parse("all_but runs_out_of_heap").atoms
        self.assertNotIn("heap_abort", atoms)
        self.assertIn("sys:openat", atoms)

    def test_union(self):
        atoms = self.parse('call_named "read" ∪ panics').atoms
        self.assertEqual(atoms, {"sys:read", "panic"})

    def test_unknown_word_is_anything(self):
        eff = self.parse("something_new")
        self.assertEqual(eff.atoms, self.u.all)
        self.assertTrue(eff.notes)

    def test_unknown_call_is_anything(self):
        self.assertEqual(self.parse('call_named "not_a_call"').atoms, self.u.all)

    def test_ban_on_one_descriptor_keeps_the_call(self):
        # Banning write on 2 must not claim write is banned everywhere.
        self.assertIn("sys:write", self.parse('all_but (call_on "write" 2)').atoms)


class Manifest(unittest.TestCase):
    def test_stderr_only(self):
        m = rf.build_manifest(FIX / "stderr_only")
        self.assertEqual(m["program"]["kind"], "limited")
        syscalls = [a for a in m["program"]["atoms"] if a.startswith("sys:")]
        self.assertEqual(syscalls, ["sys:write@2"])
        self.assertNotIn("panic", m["program"]["atoms"])

    def test_verdict_ignores_threads_and_maps(self):
        m = rf.build_manifest(FIX / "stderr_only")
        for flag in ("spawn", "map", "futex"):
            self.assertIn(flag, m["program"]["atoms"])

    def test_io_contract_is_flagged_not_trusted(self):
        m = rf.build_manifest(FIX / "io_contract")
        self.assertEqual(m["program"]["kind"], "io_contract")
        self.assertIn("sys:openat", m["program"]["atoms"])

    def test_foreign_listed(self):
        m = rf.build_manifest(FIX / "foreign")
        self.assertEqual(m["foreign"], ["crc32"])
        self.assertEqual(m["program"]["kind"], "total")

    def test_table(self):
        m = rf.build_manifest(FIX / "greeter_v1")
        paths = {e["path"] for e in m["table"]["entries"]}
        self.assertEqual(paths, {"(whole crate)", "greeting"})
        self.assertTrue(m["table"]["covers_whole_crate"])
        self.assertIn("sys:connect", m["table_atoms"])


class Review(unittest.TestCase):
    def test_diff_same(self):
        self.assertEqual(run("diff", FIX / "greeter_v1", FIX / "greeter_v1")[0], 0)

    def test_diff_wider(self):
        code, out = run("diff", FIX / "greeter_v1", FIX / "greeter_v2")
        self.assertEqual(code, rf.EXIT_WIDER)
        self.assertIn("greeting: open files: openat", out)
        self.assertIn("unlinkat", out)
        self.assertIn("math: make ANY system call", out)

    def test_diff_narrower_passes(self):
        code, out = run("diff", FIX / "greeter_v2", FIX / "greeter_v1")
        self.assertEqual(code, 0)
        self.assertIn("NARROWER", out)

    def test_approval_refuses_widening(self):
        with tempfile.TemporaryDirectory() as d:
            approval = Path(d) / "a.json"
            self.assertEqual(run("approve", FIX / "greeter_v1", "-o", approval, "--by", "tester")[0], 0)
            self.assertEqual(run("check", FIX / "greeter_v1", "--approval", approval)[0], 0)
            code, out = run("check", FIX / "greeter_v2", "--approval", approval)
            self.assertEqual(code, rf.EXIT_WIDER)
            self.assertIn("REFUSED", out)

    def test_automated_cannot_approve(self):
        with tempfile.TemporaryDirectory() as d:
            code, _ = run("approve", FIX / "greeter_v1", "-o", Path(d) / "a.json", "--by", "bot",
                          "--automated")
            self.assertEqual(code, rf.EXIT_WIDER)
            self.assertFalse((Path(d) / "a.json").exists())

    def test_automated_env(self):
        os.environ["RATTLE_FROST_AUTOMATED"] = "1"
        try:
            with tempfile.TemporaryDirectory() as d:
                self.assertEqual(run("approve", FIX / "greeter_v1", "-o", Path(d) / "a.json",
                                     "--by", "bot")[0], rf.EXIT_WIDER)
        finally:
            del os.environ["RATTLE_FROST_AUTOMATED"]


class Seccomp(unittest.TestCase):
    def test_descriptor_filter(self):
        code, out = run("seccomp", FIX / "stderr_only")
        self.assertEqual(code, 0)
        profile = json.loads(out)
        self.assertEqual(profile["defaultAction"], "SCMP_ACT_ERRNO")
        self.assertNotIn("write", profile["syscalls"][0]["names"])
        self.assertIn({"names": ["write"], "action": "SCMP_ACT_ALLOW",
                       "args": [{"index": 0, "value": 2, "op": "SCMP_CMP_EQ"}]}, profile["syscalls"])
        self.assertNotIn("openat", profile["syscalls"][0]["names"])

    def test_log_mode(self):
        self.assertEqual(json.loads(run("seccomp", FIX / "stderr_only", "--log")[1])["defaultAction"],
                         "SCMP_ACT_LOG")

    def test_unlimited_refused(self):
        self.assertEqual(run("seccomp", FIX / "greeter_v1")[0], 2)

    def test_library_refused(self):
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "src").mkdir()
            (Path(d) / "src" / "lib.rt").write_text("pub fn f() -> u8 { 1 }\n")
            self.assertEqual(run("seccomp", d)[0], 2)


if __name__ == "__main__":
    unittest.main()
