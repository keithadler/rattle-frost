# Copyright 2026 Keith Adler
# SPDX-License-Identifier: Apache-2.0

import contextlib
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from rfrost import cli, mcp


@unittest.skipUnless(os.name == "posix", "requires POSIX pipes and process groups")
class Compare(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.reference = self.root / "reference"
        self.candidate = self.root / "candidate"
        self.corpus = self.root / "cases.jsonl"
        self.corpus.write_text('{"name":"example","stdin":"abc"}\n')
        for path in (self.reference, self.candidate):
            self.script(path, "sys.stdout.buffer.write(sys.stdin.buffer.read())")

    def script(self, path, body):
        path.write_text(f"#!{sys.executable} -I\nimport sys, os\n{body}\n")
        path.chmod(0o700)

    def invoke(self, *options):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            status = cli.main(["compare", self.reference, self.candidate, "--cases", self.corpus, *options])
        return status, out.getvalue()

    @unittest.skipUnless(shutil.which("cc"), "requires C compiler")
    def test_c_example(self):
        example = Path(__file__).resolve().parents[1] / "examples/compare"
        for path in (self.reference, self.candidate):
            subprocess.run(["cc", "-o", path, example / (path.name + ".c")], check=True)
        self.corpus = example / "cases.jsonl"
        code, out = self.invoke("--json")
        self.assertEqual(code, 3, out)
        report = json.loads(out)
        self.assertEqual(report["matched"], 3)
        mismatch, = report["mismatches"]
        self.assertEqual(mismatch["case"], "binary")
        self.assertEqual(mismatch["differences"]["stdout"]["reference"], "00ff0a")
        self.assertEqual(self.invoke("--case", "line")[0], 0)
        self.assertIn("candidate EOF", self.invoke("--case", "binary")[1])

    def test_identical_outputs_are_observations(self):
        self.corpus.write_text('{"name":"empty"}\n{"name":"binary","stdin_base64":"AP8K"}')
        code, out = self.invoke("--json")
        self.assertEqual(code, 0, out)
        self.assertEqual(json.loads(out)["matched"], 2)
        self.assertFalse(json.loads(out)["proved"])

    def test_differences(self):
        self.script(self.candidate, "print('abX', end=''); print('oops', file=sys.stderr); sys.exit(2)")
        code, out = self.invoke("--json")
        self.assertEqual(code, 3, out)
        diff = json.loads(out)["mismatches"][0]["differences"]
        self.assertEqual(diff["exit"], {"reference": 0, "candidate": 2})
        self.assertEqual(diff["stdout"]["offset"], 2)
        self.assertEqual(diff["stderr"]["candidate"], "6f6f70730a")

    def test_large_bidirectional_io(self):
        self.corpus.write_text(json.dumps({"name": "bulk", "stdin": "a" * 200000}))
        self.script(self.candidate, "sys.stdout.write('a'*200000); sys.stdin.read()")
        code, out = self.invoke()
        self.assertEqual(code, 0, out)

    def test_validate_all_cases_first(self):
        marker = self.root / "ran"
        self.script(self.reference, f"open({str(marker)!r}, 'w').close()")
        for bad in ("", "[]", "null", "{}", '{"name":"a","args":"s"}',
                    '{"name":"a","stdin_base64":"***"}', '{"name":"a","stdin":"","stdin_base64":""}',
                    '{"name":"a","name":"b"}', '{"name":"a","env":{}}', '{"name":"ok"}'):
            with self.subTest(bad=bad):
                self.corpus.write_text('{"name":"ok"}\n' + bad if bad else '')
                self.assertEqual(self.invoke()[0], 1)
                self.assertFalse(marker.exists())

    def test_invalid_options(self):
        for options in (("--timeout", "nan"), ("--timeout", "0"), ("--case", "missing")):
            self.assertEqual(self.invoke(*options)[0], 1)
        self.candidate.unlink()
        self.assertEqual(self.invoke()[0], 1)

    def test_limits_and_signal_are_inconclusive(self):
        for body, reason in (("import time; time.sleep(10)", "timeout"),
                             ("os.kill(os.getpid(), 15)", "signal"),
                             ("sys.stdout.write('x'*1100000)", "output exceeded")):
            with self.subTest(body=body):
                self.script(self.candidate, body)
                code, out = self.invoke("--timeout", "1", "--json")
                self.assertEqual(code, 1, out)
                error, = json.loads(out)["errors"]
                self.assertEqual(error["program"], "candidate")
                self.assertIn(reason, error["reason"])

    def test_args_are_literal_and_workdirs_are_fresh(self):
        self.corpus.write_text(json.dumps({"name": "literal", "args": ["$(echo hello)", "a b"]}))
        for path in (self.reference, self.candidate):
            self.script(path, """assert sys.argv[1:] == ['$(echo hello)', 'a b']
assert not os.path.exists('marker')
open('marker', 'w').close()
print('ok')""")
        code, out = self.invoke()
        self.assertEqual(code, 0, out)
        self.script(self.candidate, "print('ok')")
        self.assertEqual(self.invoke()[0], 0)

    def test_no_execution_tool_over_mcp(self):
        self.assertNotIn("compare", {tool["name"] for tool in mcp.TOOLS})
