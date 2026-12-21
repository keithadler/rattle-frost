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
from unittest.mock import patch
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from rfrost import cli, contracts, core, mcp, needs, policy, report, seccomp  # noqa: E402

FIX = ROOT / "tests" / "fixtures"


def run(*argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = cli.main([str(a) for a in argv])
    return code, out.getvalue() + err.getvalue()


class Brief(unittest.TestCase):
    def test_current_source_is_not_an_approval(self):
        code, out = run("brief", FIX / "greeter_v1", "--json")
        self.assertEqual(code, 0, out)
        data = json.loads(out)
        self.assertIsNone(data["comparison"])
        self.assertFalse(data["approval_checked"])
        self.assertEqual(data["format"], "rattle-frost-brief/1")
        self.assertEqual(data["contracts"][0]["function"], "math::double")
        self.assertIn("result ≡ n * 2", data["contracts"][0]["header"])
        self.assertEqual(data["spec_files"], ["specs/Allows.antt"])
        self.assertEqual(data["limits"][1]["path"], "greeting")
        self.assertIn("socket", str(data["limits"][1]["effects"]))

    def test_effects_and_trust_boundaries(self):
        self.assertIn("standard error", run("brief", FIX / "stderr_only")[1])
        code, out = run("brief", FIX / "foreign")
        self.assertEqual(code, 0)
        for term in ("crc32", "axiom", "RF101", "No baseline", "approval unchecked"):
            self.assertIn(term, out)

    def test_missing_crate(self):
        self.assertEqual(run("brief", FIX / "missing", "--json")[0], 1)

    def test_policy_without_repair(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "rules.policy"
            p.write_text('forbid opening files in "greeting"')
            code, out = run("brief", FIX / "greeter_v2", "-p", p, "--json")
            self.assertEqual(code, 0, out)
            data = json.loads(out)
            self.assertIn(p.read_text(), data["rules"])
            self.assertTrue(data["violations"])
            self.assertNotIn("repair", data["violations"][0])


class ContractComparison(unittest.TestCase):
    def compare(self, before, after, signature="(n: u8) -> u8"):
        def parse(clauses):
            text = f"fn example{signature} {clauses} {{ 0 }}"
            return core.parse_functions(Path("src"), Path("src/lib.rt"), text)[0]
        return contracts.compare(parse(before), parse(after))

    def test_equivalent_bounds(self):
        self.assertEqual(self.compare("requires { n < 128 }", "requires { n ≤ 127 }"),
                         ["same allowed inputs and results"])

    def test_only_compare_results_for_common_inputs(self):
        clause = "requires { n < 128 } ensures { result ≡ n * 2 }"
        self.assertEqual(self.compare(clause, clause.replace("128", "129")),
                         ["newly allowed input: n=128"])

    def test_both_directions(self):
        self.assertEqual(self.compare("ensures { result ≡ false }", "ensures { result ≡ true }",
                                      "() -> bool"),
                         ["no longer allowed result: result=false", "newly allowed result: result=true"])

    def test_signed_multiple_inputs(self):
        self.assertEqual(self.compare("requires { x < y }", "requires { x ≤ y }", "(x: i8, y: i8)"),
                         ["newly allowed input: x=-128, y=-128"])

    def test_unsupported_is_unknown(self):
        for clause in ("requires { unknown n }", "requires { n < 256 }", "ensures { result ≡ n * 2 }",
                       "requires { result ≡ n }", "spec { opaque }", "ensures { result ≡ n + 1 }"):
            with self.subTest(clause=clause):
                self.assertIn("unknown", self.compare("", clause)[0])
        self.assertIn("budget", self.compare("", "requires { x < y }", "(x: u8, y: u8) -> u8")[0])

    def test_disjoint_inputs(self):
        result = self.compare("requires { n < 1 }", "requires { n > 0 }")
        self.assertIn("no longer allowed input: n=0", result)
        self.assertIn("newly allowed input: n=1", result)
        self.assertIn("no shared inputs to compare results", result)


class Quality(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.crate = Path(temp.name)
        self.src = self.crate / "src/lib.rt"
        self.src.parent.mkdir()

    def inspect(self, source, status=0):
        self.src.write_text(source)
        code, out = run("quality", self.crate, "--json")
        self.assertEqual(code, status, out)
        data = json.loads(out)
        self.assertTrue(data["source_only"])
        return data["findings"]

    def test_hollow_clauses(self):
        findings = self.inspect("""mod auth {
    #[total]
    pub fn verify(x: u8) -> bool
        requires { (⊥) }
        ensures { result ≡ result }
    { true }
}""", 3)
        self.assertEqual([(f["function"], f["rule"], f["line"]) for f in findings],
                         [("auth::verify", "RF102", 4), ("auth::verify", "RF101", 5)])
        self.assertTrue(all(f["file"] == "src/lib.rt" for f in findings))

    def test_constants_and_self_comparisons(self):
        for term in ("false", "x ≠ x", "n < n", "y > y"):
            with self.subTest(term=term):
                self.assertEqual(self.inspect(f"fn f() requires {{ {term} }} {{}}", 3)[0]["rule"], "RF102")
        for term in ("true", "⊤", "((x ≡ x))"):
            with self.subTest(term=term):
                self.assertEqual(self.inspect(f"fn f() ensures {{ {term} }} {{}}", 3)[0]["rule"], "RF101")

    def test_result_warning_is_advisory(self):
        findings = self.inspect('''fn login() -> bool { true }
fn count(n: u8) -> u8 ensures { n < 10 } { n }
fn label() -> i32 ensures { tag "result" } { 0 }''')
        self.assertEqual([f["function"] for f in findings], ["login", "count", "label"])
        self.assertTrue(all((f["rule"], f["level"]) == ("RF103", "warning") for f in findings))

    def test_no_inference_from_partial_expressions_or_literals(self):
        self.assertEqual(self.inspect('''// fn fake() ensures { true } {}
fn f(x: u8) -> bool
    requires { x < x + 1 }
    ensures { result ≡ true }
    ensures { result ≡ result ∧ P }
    ensures { nested { ensures { true } } }
{ "ensures { true }" }
/* fn other() requires { false } {} */
fn log() always io { Own (OnCourse specs.Copies) io.log } {}
fn unit() -> () {}
fn custom() -> u8 spec { custom_spec } { 1 }
fn g() -> bool ensures { result ≡ false } { false }'''), [])

    def test_missing_sources(self):
        self.assertEqual(run("quality", self.crate)[0], 1)
        self.assertEqual(run("quality", self.crate / "missing")[0], 1)

    def test_mcp_and_cli_agree(self):
        crate = FIX / "foreign"
        code, out = run("quality", crate)
        self.assertEqual(code, 3)
        self.assertIn("RF101 crc32", out)
        self.assertEqual(mcp.call("quality", {"crate": str(crate)}), out.strip())


class Why(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.a = needs.analyse(FIX / "fetcher")

    def test_module_paths(self):
        paths = {f.path for f in self.a.functions}
        self.assertIn("config::load", paths)
        self.assertIn("fetch::ask", paths)

    def test_open_explained(self):
        reasons = self.a.paths["config"]["reasons"]["sys:openat"]
        self.assertEqual(reasons[0][0], "config::load")
        self.assertIn("File::open", reasons[0][1])

    def test_connect_explained(self):
        self.assertIn("sys:connect", self.a.paths["fetch"]["reasons"])

    def test_unused_found(self):
        self.assertIn("sys:unlinkat", self.a.paths["config"]["unused"])

    def test_resources(self):
        found = {(r["kind"], r["value"]) for r in self.a.resources}
        self.assertIn(("file", "/etc/fetcher.conf"), found)
        self.assertIn(("file", "<computed>"), found)
        self.assertIn(("host", "example.com:80"), found)
        self.assertIn(("env", "HOME"), found)

    def test_cli(self):
        code, out = run("why", FIX / "fetcher", "--suggest")
        self.assertEqual(code, 0)
        self.assertIn("unlinkat: no call in this path matched it", out)


class Policy(unittest.TestCase):
    def check(self, crate, text):
        m, rows = core.build_manifest(crate), core.load_rows(crate)
        return policy.check(m, policy.parse(text), rows, needs.analyse(crate, m))

    def test_forbid_in_path(self):
        f = self.check(FIX / "greeter_v2", 'forbid opening files in "greeting"')
        self.assertEqual(len(f), 1)
        self.assertIn("openat", f[0].message)
        self.assertTrue(f[0].repair)

    def test_forbid_holds(self):
        self.assertEqual(self.check(FIX / "greeter_v1", 'forbid opening files in "greeting"'), [])

    def test_allow_only(self):
        f = self.check(FIX / "greeter_v2", 'allow only the network, descriptors in "greeting"')
        self.assertEqual(len(f), 1)
        self.assertNotIn("connect", f[0].message)
        self.assertIn("unlinkat", f[0].message)

    def test_anywhere_unlimited_main(self):
        f = self.check(FIX / "greeter_v1", "forbid the network")
        self.assertIn("nothing proves it doesn't", f[0].message)

    def test_require_main(self):
        self.assertEqual(self.check(FIX / "stderr_only", "require main to be limited"), [])
        self.assertEqual(len(self.check(FIX / "greeter_v1", "require main to be limited")), 1)

    def test_because(self):
        f = self.check(FIX / "greeter_v2", 'forbid unrestricted paths because "no blank cheques"')
        self.assertEqual(f[0].rule.because, "no blank cheques")

    def test_source_rules_are_marked(self):
        f = self.check(FIX / "fetcher", 'forbid files "/etc/*"\nforbid computed paths\nforbid unused allowances')
        self.assertEqual(len(f), 3)
        self.assertTrue(all(not x.proved for x in f))

    def test_env_glob(self):
        self.assertEqual(len(self.check(FIX / "fetcher", 'forbid reading the environment "HO*"')), 1)
        self.assertEqual(self.check(FIX / "fetcher", 'forbid reading the environment "AWS_*"'), [])

    def test_unreadable_rule_is_an_error(self):
        with self.assertRaises(policy.PolicyError):
            policy.parse("please be careful")

    def test_starter_holds_today(self):
        m, rows = core.build_manifest(FIX / "fetcher"), core.load_rows(FIX / "fetcher")
        a = needs.analyse(FIX / "fetcher", m)
        text = policy.starter(m, rows, a)
        self.assertEqual(policy.check(m, policy.parse(text), rows, a), [])

    def test_automated_has_no_repairs(self):
        m, rows = core.build_manifest(FIX / "greeter_v2"), core.load_rows(FIX / "greeter_v2")
        f = policy.check(m, policy.parse('forbid opening files in "greeting"'), rows, automated=True)
        self.assertIsNone(f[0].repair)

    def test_site_policy(self):
        with tempfile.TemporaryDirectory() as d:
            Path(d, "site.policy").write_text('forbid opening files in "greeting"\n')
            os.environ["RATTLE_FROST_POLICY_DIR"] = d
            try:
                code, out = run("policy", FIX / "greeter_v2")
            finally:
                del os.environ["RATTLE_FROST_POLICY_DIR"]
            self.assertEqual(code, cli.EXIT_WIDER)
            self.assertIn("site.policy", out)

    def test_no_policy_refused(self):
        os.environ["RATTLE_FROST_POLICY_DIR"] = "/nonexistent"
        try:
            self.assertEqual(run("policy", FIX / "greeter_v1")[0], cli.EXIT_REFUSED_TO_BUILD)
        finally:
            del os.environ["RATTLE_FROST_POLICY_DIR"]


class Seccomp(unittest.TestCase):
    def test_command_arguments(self):
        m, rows = core.build_manifest(FIX / "commands"), core.load_rows(FIX / "commands")
        rules = seccomp.build(m, rows)["syscalls"][1:]
        self.assertIn({"names": ["fcntl"], "action": "SCMP_ACT_ALLOW",
                       "args": [{"index": 1, "value": 1, "op": "SCMP_CMP_EQ"}]}, rules)
        self.assertIn({"names": ["setsockopt"], "action": "SCMP_ACT_ALLOW",
                       "args": [{"index": 1, "value": 6, "op": "SCMP_CMP_EQ"},
                                {"index": 2, "value": 1, "op": "SCMP_CMP_EQ"}]}, rules)
        self.assertIn({"names": ["recvfrom"], "action": "SCMP_ACT_ALLOW",
                       "args": [{"index": 4, "value": 0, "op": "SCMP_CMP_EQ"},
                                {"index": 5, "value": 0, "op": "SCMP_CMP_EQ"}]}, rules)

    def test_panic_allows_stderr(self):
        m, rows = core.build_manifest(FIX / "commands"), core.load_rows(FIX / "commands")
        profile = seccomp.build(m, rows)
        self.assertIn({"names": ["write"], "action": "SCMP_ACT_ALLOW",
                       "args": [{"index": 0, "value": 2, "op": "SCMP_CMP_EQ"}]}, profile["syscalls"])
        self.assertNotIn("fcntl", profile["syscalls"][0]["names"])

    def test_runtime_from_data(self):
        m, rows = core.build_manifest(FIX / "stderr_only"), core.load_rows(FIX / "stderr_only")
        names = seccomp.build(m, rows)["syscalls"][0]["names"]
        for call in ("mmap", "munmap", "futex", "exit_group", "restart_syscall"):
            self.assertIn(call, names)

    def test_systemd(self):
        code, out = run("seccomp", FIX / "stderr_only", "--format", "systemd")
        self.assertEqual(code, 0)
        self.assertIn("SystemCallFilter=", out)


def git(repo, *args):
    subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True,
                   env={**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@t",
                        "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@t"})


@unittest.skipUnless(shutil.which("git"), "needs git")
class Git(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.repo = Path(self.tmp.name)
        git(self.repo, "init", "-q", "-b", "main")
        shutil.copytree(FIX / "greeter_v1", self.repo / "apps" / "greeter")
        shutil.copytree(FIX / "stderr_only", self.repo / "apps" / "quiet")
        git(self.repo, "add", "-A")
        git(self.repo, "commit", "-qm", "one")
        shutil.copy(FIX / "greeter_v2" / "specs" / "Allows.antt", self.repo / "apps/greeter/specs/Allows.antt")
        (self.repo / "README").write_text("unrelated\n")
        git(self.repo, "add", "-A")
        git(self.repo, "commit", "-qm", "two")
        self.cwd = os.getcwd()
        os.chdir(self.repo)

    def tearDown(self):
        os.chdir(self.cwd)
        self.tmp.cleanup()

    def test_diff_revisions(self):
        code, out = run("diff", "HEAD~1:apps/greeter", "HEAD:apps/greeter")
        self.assertEqual(code, cli.EXIT_WIDER)
        self.assertIn("greeting: open files: openat", out)

    def test_diff_revision_against_tree(self):
        self.assertEqual(run("diff", "HEAD:apps/greeter", "apps/greeter")[0], 0)

    def test_review_sarif_markdown(self):
        sarif, md = self.repo / "out.sarif", self.repo / "out.md"
        code, out = run("review", "--base", "HEAD~1", "--head", "HEAD", "--sarif", sarif, "--markdown", md)
        self.assertEqual(code, cli.EXIT_WIDER)
        self.assertIn("apps/greeter", out)
        self.assertNotIn("apps/quiet", out)  # untouched
        data = json.loads(sarif.read_text())
        results = data["runs"][0]["results"]
        self.assertTrue(any(r["ruleId"] == "RF001" and "openat" in r["message"]["text"] for r in results))
        loc = results[0]["locations"][0]["physicalLocation"]
        self.assertEqual(loc["artifactLocation"]["uri"], "apps/greeter/specs/Allows.antt")
        self.assertEqual(loc["region"]["startLine"], 7)
        self.assertIn("➕", md.read_text())

    def test_brief_scopes_and_pins_baseline(self):
        src = Path("apps/greeter/src/main.rt")
        src.write_text(src.read_text().replace("result ≡ n * 2", "true"))
        code, out = run("brief", "apps/greeter", "--base", "HEAD~1", "--json")
        self.assertEqual(code, 0, out)
        changes = json.loads(out)["comparison"]
        self.assertIn("openat", str(changes["wider"]))
        self.assertEqual(changes["commit"], subprocess.check_output(
            ["git", "rev-parse", "HEAD~1"], text=True).strip())
        self.assertIn("newly allowed result: n=0, result=1", str(changes["contract_edits"]))
        code, out = run("brief", "apps/quiet", "--base", "HEAD~1", "--json")
        self.assertEqual(code, 0, out)
        other = json.loads(out)["comparison"]
        self.assertEqual(other["wider"], [])
        self.assertEqual(other["contract_edits"], [])

    def test_brief_bad_base(self):
        for base in ("", "unknown-branch", "--help"):
            self.assertEqual(run("brief", "apps/greeter", "--base=" + base)[0], 1)

    def test_mcp_compare_contracts(self):
        msg = {"id": 1, "method": "tools/call", "params": {"name": "compare_contracts",
               "arguments": {"crate": "apps/greeter", "base": "HEAD~1"}}}
        output = io.StringIO()
        mcp.serve(io.StringIO(json.dumps(msg)), output)
        result = json.loads(output.getvalue())["result"]
        self.assertIn("external specification", result["content"][0]["text"])
        self.assertEqual(result["structuredContent"]["contract_edits"][0]["file"],
                         "apps/greeter/specs/Allows.antt")

    def test_compare_contracts_is_advisory(self):
        src = Path("apps/greeter/src/main.rt")
        src.write_text(src.read_text().replace("result ≡ n * 2", "true"))
        args = ("review", "--base", "HEAD", "--compare-contracts", "--markdown", "review.md")
        code, out = run(*args)
        self.assertEqual(code, 0, out)
        example = "newly allowed result: n=0, result=1"
        self.assertIn(example, out)
        self.assertIn(example, Path("review.md").read_text())
        code, out = run(*args, "--freeze-specs", "--sarif", "out.json")
        self.assertEqual(code, 3, out)
        self.assertIn(example, json.loads(Path("out.json").read_text())["runs"][0]["results"][0]["message"]["text"])

    def test_compare_committed_removal(self):
        src = Path("apps/greeter/src/main.rt")
        original = src.read_text()
        src.write_text(original.replace("requires { n < 128 }", "").replace("ensures { result ≡ n * 2 }", ""))
        git(self.repo, "commit", "-qam", "remove both clauses")
        src.write_text(original)
        code, out = run("review", "--base", "HEAD~1", "--head", "HEAD", "--compare-contracts")
        self.assertEqual(code, 0, out)
        self.assertIn("newly allowed input: n=128", out)
        self.assertIn("newly allowed result: n=0, result=1", out)

    def test_quality_review_diff(self):
        src = Path("apps/greeter/src/main.rt")
        original = src.read_text()
        args = ("review", "--base", "HEAD", "--check-quality", "--allow-wider")
        src.write_text("\n" + original)
        code, out = run(*args)
        self.assertEqual(code, 0, out)
        self.assertNotIn("RF103", out)
        src.write_text(original.replace("result ≡ n * 2", "⊤"))
        self.assertEqual(run("review", "--base", "HEAD")[0], 0)
        self.assertEqual(run(*args, "--crate", "apps/quiet")[0], 0)
        code, out = run(*args, "--sarif", "findings.json", "--markdown", "findings.md")
        self.assertEqual(code, 3, out)
        self.assertIn("RF101 math::double", Path("findings.md").read_text())
        results = json.loads(Path("findings.json").read_text())["runs"][0]["results"]
        self.assertEqual([(r["ruleId"], r["level"]) for r in results], [("RF101", "error")])
        loc = results[0]["locations"][0]["physicalLocation"]
        self.assertEqual(loc["artifactLocation"]["uri"], str(src))
        self.assertEqual(loc["region"]["startLine"], 9)

    def test_quality_review_uses_requested_commits(self):
        src = Path("apps/greeter/src/main.rt")
        original = src.read_text()
        src.write_text(original.replace("n < 128", "false"))
        git(self.repo, "commit", "-qam", "impossible")
        src.write_text(original)
        code, out = run("review", "--base", "HEAD~1", "--head", "HEAD", "--check-quality", "--freeze-specs")
        self.assertEqual(code, 3, out)
        self.assertIn("RF102", out)
        self.assertIn("contract changed", out)

    def test_quality_new_warning(self):
        Path("apps/greeter/src/new.rt").write_text("fn login() -> bool { true }")
        code, out = run("review", "--base", "HEAD", "--check-quality", "--sarif", "out.json")
        self.assertEqual(code, 0, out)
        self.assertIn("RF103 new::login", out)
        result = json.loads(Path("out.json").read_text())["runs"][0]["results"][0]
        self.assertEqual(result["level"], "warning")

    def test_freeze_root_crate(self):
        shutil.copytree(FIX / "stderr_only" / "src", self.repo / "src")
        git(self.repo, "add", "src")
        git(self.repo, "commit", "-qm", "root crate")
        src = Path("src/main.rt")
        src.write_text(src.read_text().replace("    0", "    1"))
        code, out = run("review", "--base", "HEAD", "--freeze-specs")
        self.assertEqual(code, 0, out)
        self.assertIn("same capabilities", out)
        src.write_text(src.read_text().replace('"write" 2', '"write" 1'))
        code, out = run("review", "--base", "HEAD", "--freeze-specs", "--allow-wider")
        self.assertEqual(code, 3, out)
        self.assertIn("contract changed for main", out)

    def test_freeze_inline_contract(self):
        src = Path("apps/greeter/src/main.rt")
        src.write_text(src.read_text().replace("result ≡ n * 2", "true"))
        self.assertEqual(run("review", "--base", "HEAD")[0], 0)
        code, out = run("review", "--base", "HEAD", "--freeze-specs",
                        "--markdown", "review.md", "--sarif", "review.sarif")
        self.assertEqual(code, 3, out)
        self.assertIn("contract changed for math::double", out)
        self.assertIn("math::double", Path("review.md").read_text())
        result = json.loads(Path("review.sarif").read_text())["runs"][0]["results"][0]
        self.assertEqual(result["ruleId"], "RF004")
        loc = result["locations"][0]["physicalLocation"]
        self.assertEqual(loc["artifactLocation"]["uri"], str(src))
        self.assertEqual(loc["region"]["startLine"], 7)

    def test_freeze_implementation_only(self):
        src = Path("apps/greeter/src/main.rt")
        src.write_text("\n" + src.read_text().replace("{ n * 2 }", "{ n + n }")
                       + "\nfn helper() -> u8 { 0 }\n")
        code, out = run("review", "--base", "HEAD", "--freeze-specs")
        self.assertEqual(code, 0, out)

    def test_freeze_commits_and_scope(self):
        args = ("review", "--base", "HEAD~1", "--head", "HEAD", "--freeze-specs", "--allow-wider")
        code, out = run(*args)
        self.assertEqual(code, 3, out)
        self.assertIn("apps/greeter/specs/Allows.antt: spec file changed", out)
        self.assertEqual(run(*args, "--crate", "apps/quiet")[0], 0)

    def test_freeze_removed_contract_at_head(self):
        src = Path("apps/greeter/src/main.rt")
        original = src.read_text()
        src.write_text(original.replace("requires { n < 128 }", "")
                       .replace("ensures { result ≡ n * 2 }", ""))
        git(self.repo, "commit", "-qam", "drop clauses")
        src.write_text(original)
        code, out = run("review", "--base", "HEAD~1", "--head", "HEAD", "--freeze-specs")
        self.assertEqual(code, 3, out)
        self.assertIn("contract removed for math::double", out)

    def test_freeze_untracked_and_deleted_specs(self):
        spec = Path("apps/greeter/specs/Model.antt")
        spec.write_text("model\n")
        args = ("review", "--base", "HEAD", "--freeze-specs")
        code, out = run(*args)
        self.assertEqual(code, 3, out)
        self.assertIn("Model.antt: spec file added", out)
        git(self.repo, "add", str(spec))
        git(self.repo, "commit", "-qm", "model")
        spec.unlink()
        code, out = run(*args)
        self.assertEqual(code, 3, out)
        self.assertIn("Model.antt: spec file removed", out)

    def test_review_allow_wider(self):
        self.assertEqual(run("review", "--base", "HEAD~1", "--head", "HEAD", "--allow-wider")[0], 0)

    def test_review_with_policy(self):
        pol = self.repo / "p.policy"
        pol.write_text('forbid changing files in "greeting"\n')
        code, out = run("review", "--base", "HEAD~1", "--head", "HEAD", "-p", pol, "--allow-wider")
        self.assertEqual(code, cli.EXIT_WIDER)
        self.assertIn("unlinkat", out)

    def test_review_nothing_changed(self):
        code, out = run("review", "--base", "HEAD", "--head", "HEAD")
        self.assertEqual(code, 0)
        self.assertIn("no Rattle crate changed", out)


@unittest.skipUnless(shutil.which("ssh-keygen"), "needs ssh-keygen")
class History(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.log = self.root / "history.jsonl"
        self.trust = self.root / "allowed_signers"
        self.crate = self.root / "greeter"
        shutil.copytree(FIX / "greeter_v1", self.crate)
        self.src = self.crate / "src/main.rt"
        self.key = self.make_key("alice")

    def make_key(self, name):
        key = self.root / name
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key)], check=True)
        with self.trust.open("a") as file:
            file.write(f'{name} namespaces="rattle-frost-approval" {key.with_suffix(".pub").read_text()}')
        return key

    def approve(self, *args, key=None, signer="alice"):
        return run("approve", self.crate, "--history", self.log, "--allowed-signers", self.trust,
                   "--sign-with", key or self.key, "--by", signer, *args)

    def append(self, *args, **kwargs):
        code, out = self.approve(*args, **kwargs)
        self.assertEqual(code, 0, out)
        return out.strip().split()[-1]

    def read(self, *args):
        return run("history", self.log, "--allowed-signers", self.trust, *args)

    def check(self, *args):
        return run("check", self.crate, "--history", self.log, "--allowed-signers", self.trust, *args)

    def test_signed_timeline_and_pin(self):
        first = self.append("--label", "v1.0.0")
        self.assertIn("#1 v1.0.0", self.read()[1])
        self.assertIn("Unpinned", self.read()[1])
        self.assertEqual(self.check("--expect-head", first)[0], 0)
        self.src.write_text(self.src.read_text().replace("n < 128", "n < 64"))
        shutil.copy(FIX / "greeter_v2/specs/Allows.antt", self.crate / "specs/Allows.antt")
        second = self.append("--expect-head", first, key=self.make_key("bob"), signer="bob")
        code, out = self.read("--json", "--expect-head", second)
        self.assertEqual(code, 0, out)
        data = json.loads(out)
        self.assertTrue(data["pinned"])
        self.assertEqual(data["entries"][0]["label"], "v1.0.0")
        self.assertEqual(data["head"], second)
        last = data["entries"][1]
        self.assertEqual(last["previous"], first)
        self.assertEqual(last["signer"], "bob")
        self.assertIn("openat", str(last["wider"]))
        self.assertIn("changed src/main.rt::math::double", last["contracts"])
        self.assertIn("changed specs/Allows.antt", last["contracts"])
        self.assertEqual(self.check("--signer", "alice")[0], 3)
        self.assertEqual(self.check("--signer", "bob")[0], 0)

    def test_body_change_and_contract_change(self):
        self.append()
        self.src.write_text(self.src.read_text().replace("{ n * 2 }", "{ n + n }"))
        self.assertEqual(self.check()[0], 0)
        self.src.write_text(self.src.read_text().replace("result ≡ n * 2", "true"))
        code, out = self.check()
        self.assertEqual(code, 3)
        self.assertIn("math::double", out)

    def test_wider_without_contract_change(self):
        self.append()
        self.src.write_text(self.src.read_text() + '\nextern "C" {\n    fn trusted();\n}\n')
        code, out = self.check()
        self.assertEqual(code, 3, out)
        self.assertIn("new foreign", out)

    def test_broken_links_and_rollback(self):
        self.append()
        self.append()
        head = self.append()
        a, b, c = self.log.read_bytes().splitlines(keepends=True)
        for damaged in (b"", a+c, b+a+c, a+b+b, a+b+c[:20], b+c):
            self.log.write_bytes(damaged)
            self.assertEqual(self.read()[0], 3)
            self.assertEqual(self.approve()[0], 3)
            self.assertEqual(self.log.read_bytes(), damaged)
        self.log.write_bytes(a+b)
        self.assertEqual(self.read()[0], 0)
        for command in (self.read, self.approve, self.check):
            self.assertEqual(command("--expect-head", head)[0], 3)
        self.assertEqual(self.log.read_bytes(), a+b)

    def test_tampered_contract_index(self):
        self.append()
        record = json.loads(self.log.read_text())
        record["history"]["contracts"] = {}
        self.log.write_text(json.dumps(record) + "\n")
        self.assertEqual(self.read()[0], 3)
        self.assertEqual(self.check()[0], 3)

    def test_untrusted_wrong_or_revoked_key(self):
        self.assertEqual(self.approve(signer="mallory")[0], 3)
        self.assertFalse(self.log.exists())
        self.append()
        self.trust.write_text("")
        self.assertEqual(self.read()[0], 3)

    def test_refuse_automated_unsigned_or_missing_pinned_history(self):
        self.assertEqual(self.approve("--automated")[0], 3)
        self.assertEqual(run("approve", self.crate, "--history", self.log, "--by", "alice")[0], 1)
        self.assertEqual(self.approve("--expect-head", "0" * 64)[0], 3)
        self.assertFalse(self.log.exists())

    def test_single_approval_cannot_start_history(self):
        code, out = run("approve", self.crate, "-o", self.log, "--by", "alice", "--sign-with", self.key)
        self.assertEqual(code, 0, out)
        self.log.write_bytes(json.dumps(json.loads(self.log.read_text())).encode() + b"\n")
        self.assertEqual(self.read()[0], 3)

    def test_contract_only_change_with_same_fingerprint(self):
        self.append()
        self.src.write_text(self.src.read_text().replace("n < 128", "n < 64"))
        self.append()
        before, after = json.loads(self.read("--json")[1])["entries"]
        self.assertEqual(before["fingerprint"], after["fingerprint"])
        self.assertEqual(after["contracts"], ["changed src/main.rt::math::double"])
        self.assertFalse(after["wider"] or after["narrower"])

    def test_failed_sync_preserves_history(self):
        with patch("rfrost.history.os.fsync", side_effect=OSError("sync failed")):
            self.assertEqual(self.approve()[0], 1)
        self.assertFalse(self.log.exists())
        head = self.append()
        before = self.log.read_bytes()
        with patch("rfrost.history.os.fsync", side_effect=OSError("sync failed")):
            self.assertEqual(self.approve()[0], 1)
        self.assertEqual(self.log.read_bytes(), before)
        self.assertEqual(self.read("--expect-head", head)[0], 0)
        self.append("--expect-head", head)
        self.assertTrue(self.log.read_bytes().startswith(before))

    def test_incomplete_final_line(self):
        self.append()
        self.log.write_bytes(self.log.read_bytes().rstrip(b"\n"))
        self.assertEqual(self.read()[0], 3)
        self.assertEqual(self.approve()[0], 3)

    def test_wrong_crate_and_lock(self):
        self.append()
        before = self.log.read_bytes()
        lock = self.log.with_name(self.log.name + ".lock")
        lock.touch()
        self.assertEqual(self.approve()[0], 3)
        self.assertTrue(lock.exists())
        lock.unlink()
        self.crate = FIX / "stderr_only"
        self.assertEqual(self.approve()[0], 3)
        self.assertEqual(self.check()[0], 3)
        self.assertEqual(self.log.read_bytes(), before)


@unittest.skipUnless(shutil.which("ssh-keygen"), "needs ssh-keygen")
class Signing(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        d = Path(self.tmp.name)
        self.key = d / "key"
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(self.key)], check=True)
        pub = (d / "key.pub").read_text().strip()
        self.signers = d / "allowed_signers"
        self.signers.write_text(f'alice@example.com namespaces="rattle-frost-approval" {pub}\n')
        self.approval = d / "approval.json"

    def tearDown(self):
        self.tmp.cleanup()

    def approve(self):
        return run("approve", FIX / "greeter_v1", "-o", self.approval, "--by", "alice", "--sign-with", self.key)

    def test_signed_approval_checks(self):
        self.assertEqual(self.approve()[0], 0)
        code, out = run("check", FIX / "greeter_v1", "--approval", self.approval,
                        "--allowed-signers", self.signers, "--signer", "alice@example.com")
        self.assertEqual(code, 0, out)
        self.assertIn("signature verified", out)

    def test_tampered_approval_refused(self):
        self.approve()
        record = json.loads(self.approval.read_text())
        record["approved_by"] = "mallory"
        self.approval.write_text(json.dumps(record))
        code, out = run("check", FIX / "greeter_v1", "--approval", self.approval,
                        "--allowed-signers", self.signers, "--signer", "alice@example.com")
        self.assertEqual(code, cli.EXIT_WIDER)
        self.assertIn("doesn't verify", out)

    def test_wrong_signer_refused(self):
        self.approve()
        code, _ = run("check", FIX / "greeter_v1", "--approval", self.approval,
                      "--allowed-signers", self.signers, "--signer", "bob@example.com")
        self.assertEqual(code, cli.EXIT_WIDER)

    def test_unsigned_refused_when_signature_required(self):
        run("approve", FIX / "greeter_v1", "-o", self.approval, "--by", "alice")
        code, out = run("check", FIX / "greeter_v1", "--approval", self.approval,
                        "--allowed-signers", self.signers, "--signer", "alice@example.com")
        self.assertEqual(code, cli.EXIT_WIDER)
        self.assertIn("isn't signed", out)


class Report(unittest.TestCase):
    def test_html(self):
        with tempfile.TemporaryDirectory() as d:
            pol = Path(d, "p.policy")
            pol.write_text('forbid the network in "fetch"\nforbid files "/etc/*"\n')
            out = Path(d, "r.html")
            code, _ = run("report", FIX / "fetcher", "-p", pol, "-o", out)
            self.assertEqual(code, 0)
            page = out.read_text()
            self.assertIn("<!doctype html>", page)
            self.assertIn("/etc/fetcher.conf", page)
            self.assertIn("chip unused", page)
            self.assertNotIn("<script", page)


class Mcp(unittest.TestCase):
    def talk(self, *messages):
        out = io.StringIO()
        mcp.serve(io.StringIO("\n".join(json.dumps(m) for m in messages) + "\n"), out)
        return [json.loads(l) for l in out.getvalue().splitlines()]

    def test_handshake_and_tools(self):
        replies = self.talk({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
                            {"jsonrpc": "2.0", "method": "notifications/initialized"},
                            {"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        self.assertEqual(len(replies), 2)
        self.assertTrue(all(t["annotations"]["readOnlyHint"] for t in replies[1]["result"]["tools"]))
        names = {t["name"] for t in replies[1]["result"]["tools"]}
        self.assertEqual(names, {"brief", "challenge", "compare_contracts", "explain", "diff", "why",
                                 "resources", "policy", "quality", "seccomp"})
        self.assertFalse(names & {"approve", "sign", "check"})

    def test_structured_output_matches_cli(self):
        for tool in ("brief", "quality", "challenge"):
            args = {"crate": str(FIX / "foreign")}
            reply = self.talk({"id": 1, "method": "tools/call",
                               "params": {"name": tool, "arguments": args}})[0]["result"]
            self.assertIn("crc32", reply["content"][0]["text"])
            self.assertEqual(reply["structuredContent"], json.loads(run(tool, args["crate"], "--json")[1]))

    def test_bad_arguments_and_recovery(self):
        def request(i, args):
            return {"id": i, "method": "tools/call", "params": {"name": "brief", "arguments": args}}
        replies = self.talk(request(1, {}), request(2, {"crate": 2}), request(3, {"crate": "missing"}),
                            request(4, {"crate": str(FIX / "greeter_v2"),
                                        "rules": 'forbid opening files in "greeting"'}))
        self.assertEqual([r["error"]["code"] for r in replies[:2]], [-32602, -32602])
        self.assertTrue(replies[2]["result"]["isError"])
        self.assertTrue(replies[3]["result"]["structuredContent"]["violations"])

    def test_tool_call(self):
        r = self.talk({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                       "params": {"name": "explain", "arguments": {"crate": str(FIX / "stderr_only")}}})
        self.assertIn("standard error", r[0]["result"]["content"][0]["text"])

    def test_policy_tool_gives_no_repair(self):
        r = self.talk({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                       "params": {"name": "policy", "arguments": {"crate": str(FIX / "greeter_v2"),
                                                                  "rules": 'forbid opening files in "greeting"'}}})
        text = r[0]["result"]["content"][0]["text"]
        self.assertIn("REFUSED", text)
        self.assertNotIn("narrowest change", text)

    def test_errors_dont_crash(self):
        r = self.talk({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                       "params": {"name": "explain", "arguments": {"crate": "/nonexistent"}}},
                      {"jsonrpc": "2.0", "id": 2, "method": "nope"})
        self.assertEqual(len(r), 2)
        self.assertIn("error", r[1])


if __name__ == "__main__":
    unittest.main()
