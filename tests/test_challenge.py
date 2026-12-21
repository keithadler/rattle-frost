# Copyright 2026 Keith Adler
# SPDX-License-Identifier: Apache-2.0

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from rfrost import challenge, cli, core, mcp

ROOT = Path(__file__).resolve().parents[1]
ORIGINAL = ROOT / "tests/fixtures/greeter_v1"
EXAMPLES = ROOT / "examples/challenge"
RELAXED = EXAMPLES / "relaxed"
BOUNDARIES = EXAMPLES / "boundaries"


def run(*args):
    out = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
        code = cli.main(args)
    return code, out.getvalue()


def analyze(source):
    path = Path("src/lib.rt")
    fn, = core.parse_functions(path.parent, path, source)
    return challenge.analyze(fn, str(path))


def candidates(item):
    return {c["expression"]: c for c in item["candidates"]}


class Challenge(unittest.TestCase):
    def test_roadmap_table(self):
        for crate, status, expected in [(ORIGINAL, "unique", [127, 127, 0, 128]),
                                        (RELAXED, "multiple", [0, 0, 0, 1])]:
            with self.subTest(crate=crate):
                code, out = run("challenge", crate, "--function", "math::double", "--json")
                self.assertEqual(code, 0, out)
                data = json.loads(out)
                self.assertFalse(data["proved"])
                self.assertTrue(data["source_only"])
                fn, = data["functions"]
                self.assertEqual(fn["status"], status)
                self.assertEqual(fn["valid_inputs"], 128)
                by_name = candidates(fn)
                for name, count in zip(["0", "n", "2*n", "1"], expected):
                    self.assertEqual(by_name[name]["rejected"], count)
                    self.assertEqual(by_name[name]["survives"], count == 0)
                    self.assertEqual(by_name[name]["first_rejection"] is None, count == 0)
                if status == "multiple":
                    self.assertEqual(fn["ambiguity"], {"inputs": {"n": 1}, "results": [0, 1]})
                    self.assertEqual(by_name["1"]["first_rejection"],
                                     {"inputs": {"n": 0}, "result": 1, "reason": "postcondition"})
                else:
                    self.assertIsNone(fn["ambiguity"])
                    self.assertEqual(by_name["0"]["first_rejection"]["inputs"], {"n": 1})

    def test_intentional_constant(self):
        item, = challenge.scan(BOUNDARIES, "fixed")
        self.assertEqual(item["valid_inputs"], 1)
        self.assertEqual(item["status"], "unique")
        self.assertTrue(candidates(item)["42"]["survives"])

    def test_boolean_and_types(self):
        fn, = challenge.scan(BOUNDARIES, "may_deny")
        self.assertEqual(fn["valid_inputs"], 2)
        self.assertEqual(set(candidates(fn)), {"true", "false", "requested"})
        self.assertTrue(all(c["survives"] for c in fn["candidates"]))
        mixed = analyze("fn f(x: u8, ok: bool) -> bool ensures { result ≡ ok } {}")
        self.assertEqual(set(candidates(mixed)), {"ok", "true", "false"})
        self.assertTrue(candidates(mixed)["ok"]["survives"])
        self.assertIs(candidates(mixed)["false"]["first_rejection"]["result"], False)

    def test_signed_and_overflowing_candidates(self):
        item = analyze("fn f(x: i8) -> i8 ensures { result ≡ x } {}")
        self.assertEqual(candidates(item)["2*x"]["first_rejection"],
                         {"inputs": {"x": -128}, "result": -256, "reason": "out_of_range"})
        self.assertTrue(candidates(item)["x"]["survives"])
        self.assertEqual(candidates(item)["-1"]["rejected"], 255)

    def test_overflow_in_contract_discards_partial_results(self):
        item = analyze("fn f(n: u8) -> u8 ensures { result ≤ n * 2 } {}")
        self.assertEqual(item["status"], "unknown")
        self.assertIn("outside", item["reason"])
        self.assertNotIn("candidates", item)

    def test_incomplete_reports_never_claim_survivors(self):
        code, out = run("challenge", BOUNDARIES, "--json")
        self.assertEqual(code, 2)
        items = {f["function"]: f for f in json.loads(out)["functions"]}
        for name, status in [("never", "empty_domain"), ("impossible", "no_result"),
                             ("larger", "unknown"), ("over_budget", "unknown")]:
            self.assertEqual(items[name]["status"], status)
            self.assertNotIn("candidates", items[name])
        self.assertEqual(items["impossible"]["inputs"], {"n": 0})
        self.assertEqual(items["never"]["valid_inputs"], 0)
        self.assertIn("budget", items["over_budget"]["reason"])

    def test_no_survivor_does_not_imply_unique(self):
        fn = analyze("fn f(n: bool) -> bool ensures { result ≠ n } {}")
        self.assertEqual(fn["status"], "unique")
        self.assertFalse(any(c["survives"] for c in fn["candidates"]))
        fn = analyze("fn f(n: u8) -> u8 ensures { result ≠ n } {}")
        self.assertEqual(fn["status"], "multiple")
        self.assertFalse(any(c["survives"] for c in fn["candidates"]))

    def test_selection_and_missing_input(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            self.assertEqual(run("challenge", root)[0], 1)
            (root / "src").mkdir()
            path = root / "src/lib.rt"
            path.write_text("fn f() -> bool { false }")
            self.assertEqual(run("challenge", root)[0], 2)
            self.assertEqual(run("challenge", root, "--function", "f")[0], 0)
            self.assertEqual(run("challenge", root, "--function", "absent")[0], 1)
            path.write_text(path.read_text() + "\nfn f() -> bool { true }")
            self.assertEqual(run("challenge", root, "--function", "f")[0], 1)

    def test_mcp_cli_and_brief_agree(self):
        for crate in (RELAXED, BOUNDARIES):
            args = {"crate": str(crate)}
            msg = {"id": 1, "method": "tools/call", "params": {"name": "challenge", "arguments": args}}
            out = io.StringIO()
            mcp.serve(io.StringIO(json.dumps(msg)), out)
            reply = json.loads(out.getvalue())["result"]
            data = json.loads(run("challenge", crate, "--json")[1])
            self.assertEqual(reply["structuredContent"], data)
            self.assertEqual(reply["content"][0]["text"], run("challenge", crate)[1].strip())
            self.assertEqual(json.loads(run("brief", crate, "--json")[1])["challenges"], data["functions"])

    def test_advisory_preview_precedes_signing(self):
        out = io.StringIO()
        def sign(record, key):
            self.assertIn("multiple results", out.getvalue())
        with tempfile.TemporaryDirectory() as d, patch("rfrost.approvals.sign", side_effect=sign) as signing:
            args = ["approve", RELAXED, "--by", "test", "--sign-with", "key", "-o", Path(d) / "record"]
            self.assertEqual(run(*args, "--automated")[0], 3)
            signing.assert_not_called()
            with contextlib.redirect_stdout(out):
                self.assertEqual(cli.main(args), 0)
            signing.assert_called_once()
