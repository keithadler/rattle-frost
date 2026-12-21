# Copyright 2026 Keith Adler
# SPDX-License-Identifier: Apache-2.0

"""rattle-frost command line."""

from __future__ import annotations

import argparse
from dataclasses import asdict
import json
import os
import sys
from pathlib import Path

from . import approvals, brief, challenge, compare, core, gate, history, mcp, needs, policy, quality, report, review, seccomp

EXIT_OK, EXIT_ERROR, EXIT_REFUSED_TO_BUILD, EXIT_WIDER = 0, 1, 2, 3

DESCRIPTION = """\
A frost-style review layer over Rattle's proved limits.

Rattle proves what a program does. rattle-frost says what it may do in plain
words, compares versions by capability, checks policy, binds approvals, and
turns the proof into a seccomp filter. Only compare runs user-supplied programs.

Exit status: 0 fine, 3 review refused or comparison differed,
2 refused output or incomplete challenge, 1 an error."""


def automated(args) -> bool:
    return bool(getattr(args, "automated", False) or os.environ.get("RATTLE_FROST_AUTOMATED"))


def emit(text: str, output: str | None) -> None:
    if output:
        Path(output).write_text(text)
        print(f"wrote {output}", file=sys.stderr)
    else:
        sys.stdout.write(text if text.endswith("\n") else text + "\n")


# ---------------------------------------------------------------------------

def cmd_explain(args) -> int:
    crate = Path(args.crate)
    m = core.build_manifest(crate)
    if args.json:
        print(json.dumps(m, indent=1, sort_keys=True))
    else:
        core.print_manifest(m, core.load_rows(crate))
    return EXIT_OK


def cmd_why(args) -> int:
    crate = Path(args.crate)
    a = needs.analyse(crate)
    if args.json:
        print(json.dumps({p: {k: v for k, v in info.items() if k != "reasons"} | {
            "reasons": {atom[4:]: [{"function": r[0], "call": r[1], "line": r[2], "std": r[3],
                                     "match": r[4], "through": r[5]} for r in rs]
                        for atom, rs in info["reasons"].items()}} for p, info in a.paths.items()}, indent=1))
    else:
        needs.print_why(a, core.load_rows(crate), args.call, args.suggest)
    return EXIT_OK


def cmd_resources(args) -> int:
    a = needs.analyse(Path(args.crate))
    if args.json:
        print(json.dumps(a.resources, indent=1))
    else:
        needs.print_resources(a)
    return EXIT_OK


def cmd_policy(args) -> int:
    crate = Path(args.crate)
    m, rows = core.build_manifest(crate), core.load_rows(crate)
    try:
        rules, applied = policy.load(args.policy, automated(args))
    except policy.PolicyError as err:
        print(f"error: {err}", file=sys.stderr)
        return EXIT_ERROR
    if not rules:
        print("refused: no policy given and no site policy found", file=sys.stderr)
        return EXIT_REFUSED_TO_BUILD
    findings = policy.check(m, rules, rows, needs.analyse(crate, m), automated(args))
    if args.json:
        print(json.dumps({"applied": applied, "findings": [
            {"rule": f.rule.text, "source": f"{f.rule.source}:{f.rule.line}", "message": f.message,
             "where": f.where, "proved": f.proved, "because": f.rule.because, "repair": f.repair}
            for f in findings]}, indent=1))
    else:
        policy.print_findings(findings, applied)
    return EXIT_WIDER if findings else EXIT_OK


def cmd_policy_from(args) -> int:
    crate = Path(args.crate)
    m = core.build_manifest(crate)
    emit(policy.starter(m, core.load_rows(crate), needs.analyse(crate, m)), args.output)
    return EXIT_OK


def cmd_compare(args) -> int:
    result = compare.compare(args.reference, args.candidate, args.cases, args.timeout, args.case)
    print(json.dumps(result, indent=2) if args.json else compare.render(result))
    if result["errors"]:
        return EXIT_ERROR
    return EXIT_WIDER if result["mismatches"] else EXIT_OK


def cmd_diff(args) -> int:
    try:
        old, new = review.manifest_of(args.old), review.manifest_of(args.new)
        rows = core.load_rows(Path(new["path"]))
        ch = review.changes(old, new, rows)
    finally:
        review.close_snapshots()
    wider = [l for c in ch for l in review.describe_change(c, rows, True)]
    narrower = [l for c in ch if not c.note for l in review.describe_change(c, rows, False)]
    if args.json:
        print(json.dumps({"wider": wider, "narrower": narrower,
                          "old": old["fingerprint"], "new": new["fingerprint"]}, indent=1))
    elif not wider and not narrower:
        print("Same capabilities. Whatever changed in the text, it can do nothing new.")
    else:
        if wider:
            print("WIDER: the new version may also")
            for line in wider:
                print(f"  + {line}")
        if narrower:
            print("NARROWER: the new version may no longer")
            for line in narrower:
                print(f"  - {line}")
    return EXIT_WIDER if wider else EXIT_OK


def cmd_brief(args) -> int:
    data = brief.build(Path(args.crate), args.base, args.policy)
    print(json.dumps(data, indent=2, ensure_ascii=False) if args.json else brief.render(data))
    return EXIT_OK


def cmd_challenge(args) -> int:
    data = challenge.report(Path(args.crate), args.function)
    print(json.dumps(data, indent=2, ensure_ascii=False) if args.json else challenge.render(data))
    items = data["functions"]
    if not items or any(item["status"] not in ("unique", "multiple") for item in items):
        return EXIT_REFUSED_TO_BUILD
    return EXIT_OK


def cmd_quality(args) -> int:
    findings = quality.check(Path(args.crate))
    if args.json:
        print(json.dumps({"source_only": True, "findings": [asdict(f) for f in findings]}, indent=2))
    else:
        print(quality.render(findings))
    return EXIT_WIDER if any(f.level == "error" for f in findings) else EXIT_OK


def cmd_review(args) -> int:
    top = review.repo_root(Path(args.repo))
    if args.gate == "":
        raise ValueError("expected a gate configuration path")
    if not args.gate and (args.proof_commit is not None or args.decision):
        raise ValueError("--proof-commit and --decision require --gate")
    sarif_results, md, any_wider, any_finding = [], [], False, False
    files, approvals_checked = [], []
    if args.gate:
        if not args.head or args.crate:
            raise ValueError("--gate needs --head and cannot be scoped with --crate")
        args.base = gate.resolve(top, args.base)
        args.head = gate.resolve(top, args.head)
        signers, pins = gate.load(Path(args.gate))
        args.check_quality = args.compare_contracts = True
        files = review.changed_files(top, args.base, args.head, None)
        crates = sorted(set(pins) | set(gate.affected(files)))
        if args.proof_commit != args.head:
            failure = "No proof job commit supplied." if not args.proof_commit else "Proof job commit differs from review head."
            sarif_results.append(review.sarif_result("RF005", failure, None, None))
            print(failure)
    else:
        crates = args.crate or review.changed_crates(top, args.base, args.head)
        if args.freeze_specs or args.check_quality or args.compare_contracts or args.challenge:
            files = review.changed_files(top, args.base, args.head, args.crate)
    rules, applied = policy.load(args.policy) if args.policy or args.gate else ([], [])
    md.append(f"## rattle-frost review\n\n`{args.base}` → `{args.head or 'working tree'}`, "
              f"{len(crates)} crate{'s' * (len(crates) != 1)}\n")
    if args.check_quality:
        findings = list(review.new_quality_findings(top, args.base, args.head, files))
        md.append("### New contract quality findings (source checks only)\n")
        print(quality.render(findings, "New contract quality findings"))
        for f in findings:
            any_finding |= f.level == "error"
            md.append(f"- `{f.describe()}`")
            sarif_results.append(review.sarif_result(f.rule, f"{f.function}: {f.message}", f.file, f.line))
        if not findings:
            md.append("No new findings.")
        md.append("")
    challenged = []
    if args.challenge:
        challenged = list(review.changed_challenges(top, args.base, args.head, files))
        md.append("### Contract challenges (source model, advisory)\n")
        for item in challenged:
            text = f"{item['function']}: {challenge.summary(item)}"
            location = f"{item['file']}:{item['line']}"
            print(f"  {location} {text}")
            md.append(f"- `{location}` {text}")
            if item["status"] != "unique":
                sarif_results.append(review.sarif_result("RF104", text, item["file"], item["line"]))
        if not challenged:
            print("No changed inline contracts to challenge.")
            md.append("No changed inline contracts to challenge.")
        md.append("")
    edits = []
    if args.freeze_specs or args.compare_contracts:
        edits = list(review.contract_changes(top, args.base, args.head, files, args.compare_contracts))
    frozen = args.freeze_specs and bool(edits)
    if edits:
        title = "Frozen specifications changed" if frozen else "Contract comparison (source only)"
        md.append(f"### {title}\n")
        for name, line, message, details in edits:
            label = "frozen" if frozen else "comparison"
            print(f"  {label}: {name}: {message}")
            md.append(f"- `{name}`: {message}")
            for detail in details:
                print(f"    {detail}")
                md.append(f"  - `{detail}`")
            if frozen:
                sarif_results.append(review.sarif_result("RF004", "; ".join([message, *details]), name, line))
        md.append("")
    elif args.compare_contracts:
        print("No contract edits detected by the source reader.")
        md.append("No contract edits detected by the source reader.\n")
    for rel in crates:
        head_path = top / rel
        snapshots = []
        try:
            if args.gate:
                for revision in (args.base, args.head):
                    snapshots.append(gate.Sources(top, revision, rel))
                old, new = (src.manifest for src in snapshots)
                head_path = snapshots[1].path
                rows = core.load_rows()
                ok, detail = gate.approval(rel, snapshots[1], signers, pins, rows)
                approvals_checked.append((rel, ok, detail))
                print(f"  {rel}: {detail}")
                if not ok:
                    sarif_results.append(review.sarif_result("RF006", f"{rel}: {detail}", None, None))
            else:
                old = review.manifest_of(f"{args.base}:{rel}", top) if _exists_at(top, args.base, rel) else None
                if args.head:
                    new = review.manifest_of(f"{args.head}:{rel}", top) if _exists_at(top, args.head, rel) else None
                else:
                    new = core.build_manifest(head_path) if head_path.exists() else None
                rows = core.load_rows(head_path)
            if new is None:
                print(f"{rel}: removed")
                md.append(f"### `{rel}`\n\nRemoved.\n")
                continue
            print(f"\n{rel}")
            md.append(f"### `{rel}`\n")
            if old is None:
                print("  new crate:")
                md.append("New crate. It may:\n")
                for line in new["capabilities"]:
                    print(f"    {line}")
                    md.append(f"- {line}")
                md.append("")
                ch = review.changes(_empty_like(new), new, rows) if new["program"]["kind"] != "library" else []
            else:
                ch = review.changes(old, new, rows)
            wider = [c for c in ch if review.is_wider(c)]
            if wider:
                any_wider = True
                md.append("**Wider:**\n")
                for c in wider:
                    for line in review.describe_change(c, rows, True):
                        print(f"  + {line}")
                        md.append(f"- ➕ {line}")
                        uri = f"{rel}/{c.file}" if c.file else f"{rel}"
                        sarif_results.append(review.sarif_result("RF001", f"{line} (wider than {args.base})",
                                                                 uri, c.line))
                md.append("")
            narrower = [l for c in ch if not c.note for l in review.describe_change(c, rows, False)]
            for line in narrower:
                print(f"  - {line}")
            if narrower:
                md.append("**Narrower:**\n" + "\n".join(f"- ➖ {l}" for l in narrower) + "\n")
            if not wider and not narrower and old is not None:
                print("  same capabilities")
                md.append("Same capabilities.\n")
            if rules and head_path.exists():
                findings = policy.check(new, rules, rows, needs.analyse(head_path, new), automated=True)
                for f in findings:
                    any_finding = any_finding or f.proved
                    print(f"  policy {f.rule.source}:{f.rule.line}: {f.message}")
                    md.append(f"- ⛔ `{f.rule.text}`: {f.message}")
                    file, line = review._split_where(f.where)
                    uri = None
                    if file and not file.startswith("main ("):
                        uri = f"{rel}/{file}" if "/" in file else f"{rel}/src/{file}"
                    sarif_results.append(review.sarif_result("RF002" if f.proved else "RF003",
                                                             f"{f.rule.text}: {f.message}", uri, line))
        finally:
            for snapshot in snapshots:
                snapshot.close()
            review.close_snapshots()
    if not crates and not edits and not sarif_results:
        print("no Rattle crate changed")
        md.append("No Rattle crate changed.\n")
    blocked = (any_wider and not args.allow_wider) or any_finding or frozen
    if args.gate:
        data = gate.report(args.base, args.head, args.proof_commit, approvals_checked,
                           sarif_results, args.allow_wider, applied, args.freeze_specs)
        if args.challenge:
            data["challenges"] = challenged
        data["history_pins"] = {name: pin for name, (_, pin) in pins.items()}
        data["contract_edits"] = [
            {"file": file, "line": line, "change": change, "details": details}
            for file, line, change, details in edits
        ]
        blocked = data["decision"] == "block"
        md.insert(1, gate.markdown(data))
        print(f"Decision: {data['decision'].upper()}")
        for item in data["checks"]:
            print(f"  {item['check']}: {item['status']} — {item['detail']}")
        if args.decision:
            Path(args.decision).write_text(json.dumps(data, indent=2) + "\n")
    if args.sarif:
        Path(args.sarif).write_text(json.dumps(review.sarif(sarif_results), indent=1))
        print(f"wrote {args.sarif}", file=sys.stderr)
    if args.markdown:
        Path(args.markdown).write_text("\n".join(md) + "\n")
        print(f"wrote {args.markdown}", file=sys.stderr)
    return EXIT_WIDER if blocked else EXIT_OK


def _exists_at(top: Path, rev: str, rel: str) -> bool:
    try:
        if rel == ".":
            return bool(review.git(top, "rev-parse", "--verify", f"{rev}^{{commit}}").strip())
        return bool(review.git(top, "ls-tree", "-d", rev, "--", rel).strip())
    except RuntimeError:
        return False


def _empty_like(m: dict) -> dict:
    return {"program": {"kind": m["program"]["kind"], "atoms": []}, "table": {"present": True, "entries": []},
            "outside_table": [], "foreign": []}


def cmd_history(args) -> int:
    records = history.read(Path(args.file), args.allowed_signers, args.expect_head)
    data = history.summary(records, args.expect_head is not None)
    print(json.dumps(data, indent=2) if args.json else history.render(data))
    return EXIT_OK


def cmd_approve(args) -> int:
    if automated(args):
        print("refused: an unattended run can't approve its own capabilities.", file=sys.stderr)
        return EXIT_WIDER
    if args.sign_with:
        preview = challenge.report(Path(args.crate))
        print(challenge.render(preview), flush=True)
    if args.history:
        if not args.sign_with or not args.allowed_signers:
            raise ValueError("--history needs --sign-with and --allowed-signers")
        record = history.append(Path(args.history), Path(args.crate), args.by, args.sign_with,
                                args.allowed_signers, args.expect_head, args.label)
        print(f"approved {record['crate']} by {args.by}, entry #{record['history']['sequence']}")
        print(f"History head: {history.digest(record)}")
        return EXIT_OK
    if args.allowed_signers or args.expect_head is not None or args.label is not None:
        raise ValueError("--allowed-signers, --expect-head and --label apply only to --history")
    m = core.build_manifest(Path(args.crate))
    record = approvals.make(m, args.by)
    if args.sign_with:
        try:
            approvals.sign(record, args.sign_with)
        except approvals.SignatureError as err:
            print(f"refused: {err}", file=sys.stderr)
            return EXIT_REFUSED_TO_BUILD
    approvals.write(record, args.output)
    signed = " (signed)" if args.sign_with else ""
    print(f"approved {m['crate']} ({m['fingerprint']}) for {args.by}{signed}: {args.output}")
    for line in m["capabilities"]:
        print(f"  - {line}")
    return EXIT_OK


def cmd_check(args) -> int:
    if args.history:
        if not args.allowed_signers:
            raise ValueError("--history needs --allowed-signers")
        record = history.read(Path(args.history), args.allowed_signers, args.expect_head)[-1]
        crate = Path(args.crate).resolve()
        if record["crate"] != crate.name:
            raise history.Refused("history belongs to a different crate")
        if args.signer and record["approved_by"] != args.signer:
            raise history.Refused("latest signer does not match --signer")
        if args.expect_head is None:
            print("Unpinned history: a missing tail cannot be detected.", file=sys.stderr)
        edits = history.contract_changes(record["history"]["contracts"], history.contract_index(crate))
        if edits:
            print("REFUSED: contracts differ from the latest signed entry")
            for edit in edits:
                print(f"  {edit}")
            return EXIT_WIDER
    else:
        if args.expect_head is not None:
            raise ValueError("--expect-head requires --history")
        record = approvals.read(args.approval)
        if args.allowed_signers or args.signer:
            if not (args.allowed_signers and args.signer):
                raise ValueError("--allowed-signers and --signer go together")
            approvals.verify(record, args.allowed_signers, args.signer)
    now = core.build_manifest(Path(args.crate))
    rows = core.load_rows(Path(args.crate))
    ch = review.changes(record["manifest"], now, rows)
    wider = [l for c in ch for l in review.describe_change(c, rows, True)]
    if wider:
        print(f"REFUSED: {now['crate']} now may do more than {record['approved_by']} approved "
              f"on {record['approved_at'][:10]}:")
        for line in wider:
            print(f"  + {line}")
        print("A person has to approve again. This is never repaired automatically.")
        return EXIT_WIDER
    signed = ", signature verified" if args.signer or args.history else ""
    print(f"ok: within the approval by {record['approved_by']} ({record['fingerprint']}{signed})")
    for c in ch:
        for line in review.describe_change(c, rows, False):
            print(f"  narrower: {line}")
    return EXIT_OK


def cmd_seccomp(args) -> int:
    crate = Path(args.crate)
    try:
        profile = seccomp.build(core.build_manifest(crate), core.load_rows(crate), args.log)
    except seccomp.Refused as err:
        print(f"refused: {err}", file=sys.stderr)
        return EXIT_REFUSED_TO_BUILD
    emit(seccomp.systemd(profile) if args.format == "systemd" else json.dumps(profile, indent=1), args.output)
    return EXIT_OK


def cmd_report(args) -> int:
    crate = Path(args.crate)
    m, rows = core.build_manifest(crate), core.load_rows(crate)
    a = needs.analyse(crate, m)
    findings = applied = None
    if args.policy:
        rules, applied = policy.load(args.policy)
        findings = policy.check(m, rules, rows, a)
    diff = None
    if args.approval:
        record = approvals.read(args.approval)
        ch = review.changes(record["manifest"], m, rows)
        diff = ([l for c in ch for l in review.describe_change(c, rows, True)],
                [l for c in ch if not c.note for l in review.describe_change(c, rows, False)])
    emit(report.render(m, rows, a, findings, applied, diff), args.output)
    return EXIT_OK


def cmd_mcp(args) -> int:
    mcp.serve()
    return EXIT_OK


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="rattle-frost", description=DESCRIPTION,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--version", action="version", version=f"rattle-frost {core.VERSION}")
    sub = p.add_subparsers(dest="cmd", required=True, metavar="COMMAND")

    def add(name, fn, help_text):
        s = sub.add_parser(name, help=help_text, description=help_text)
        s.set_defaults(fn=fn)
        return s

    s = add("explain", cmd_explain, "what a crate may do, in plain English")
    s.add_argument("crate")
    s.add_argument("--json", action="store_true")
    s = add("why", cmd_why, "the source line that seems to need each allowed call (not proved)")
    s.add_argument("crate")
    s.add_argument("--call", help="only this call, as Rattle names it")
    s.add_argument("--suggest", action="store_true", help="print the allowance that matches what was found")
    s.add_argument("--json", action="store_true")
    s = add("resources", cmd_resources, "files, hosts and environment variables named in the source")
    s.add_argument("crate")
    s.add_argument("--json", action="store_true")
    s = add("policy", cmd_policy, "check a crate against policy files and the site policy")
    s.add_argument("crate")
    s.add_argument("-p", "--policy", action="append", default=[], metavar="FILE")
    s.add_argument("--automated", action="store_true", help="no repair hints")
    s.add_argument("--json", action="store_true")
    s = add("policy-from", cmd_policy_from, "a starter policy describing what a crate does today")
    s.add_argument("crate")
    s.add_argument("-o", "--output")
    s = add("compare", cmd_compare, "run two trusted executables on identical inputs (POSIX, no sandbox)")
    s.add_argument("reference", type=Path, help="path to the trusted reference executable")
    s.add_argument("candidate", type=Path, help="path to the trusted candidate executable")
    s.add_argument("--cases", required=True, type=Path, metavar="FILE", help="JSON Lines test cases")
    s.add_argument("--case", metavar="NAME", help="replay one named case")
    s.add_argument("--timeout", type=float, default=5, help="seconds per execution (default: 5)")
    s.add_argument("--json", action="store_true")
    s = add("diff", cmd_diff, "compare two versions by what they may do (folders, JSON, or REV:PATH)")
    s.add_argument("old")
    s.add_argument("new")
    s.add_argument("--json", action="store_true")
    s = add("brief", cmd_brief, "summarize contracts, effects and review decisions for an agent")
    s.add_argument("crate")
    s.add_argument("--base", help="compare the working crate with this Git revision")
    s.add_argument("-p", "--policy", action="append", default=[], metavar="FILE")
    s.add_argument("--json", action="store_true")
    s = add("challenge", cmd_challenge, "try simple return expressions against inline contracts")
    s.add_argument("crate")
    s.add_argument("--function", help="exact function path, such as math::double")
    s.add_argument("--json", action="store_true")
    s = add("quality", cmd_quality, "flag hollow contracts and missing result constraints in source")
    s.add_argument("crate")
    s.add_argument("--json", action="store_true")
    s = add("review", cmd_review, "every crate a git change touches: diff, policy, SARIF, Markdown")
    s.add_argument("--gate", metavar="FILE", help="require pinned approval histories and a matching CI proof commit")
    s.add_argument("--proof-commit", metavar="SHA", help="full commit ID supplied by a successful trusted proof job")
    s.add_argument("--decision", metavar="FILE", help="write the gate decision as JSON")
    s.add_argument("--base", required=True, help="the revision to compare against, such as origin/main")
    s.add_argument("--head", help="the revision under review (default: the working tree)")
    s.add_argument("--repo", default=".")
    s.add_argument("--crate", action="append", help="review this crate folder (relative to the repo) only")
    s.add_argument("-p", "--policy", action="append", default=[], metavar="FILE")
    s.add_argument("--sarif", metavar="FILE")
    s.add_argument("--markdown", metavar="FILE")
    s.add_argument("--compare-contracts", action="store_true",
                   help="show example inputs and results affected by contract edits (advisory)")
    s.add_argument("--challenge", action="store_true", help="challenge changed inline contracts (advisory)")
    s.add_argument("--check-quality", action="store_true",
                   help="report new contract quality findings and fail on new errors")
    s.add_argument("--freeze-specs", action="store_true",
                   help="fail on changes to specs/**/*.antt or inline function contracts")
    s.add_argument("--allow-wider", action="store_true", help="report widening without failing")
    s = add("history", cmd_history, "verify and display a signed approval history")
    s.add_argument("file")
    s.add_argument("--allowed-signers", required=True, metavar="FILE")
    s.add_argument("--expect-head", metavar="SHA256", help="trusted history head to detect rollback")
    s.add_argument("--json", action="store_true")
    s = add("approve", cmd_approve, "record what a crate may do today")
    s.add_argument("crate")
    output = s.add_mutually_exclusive_group(required=True)
    output.add_argument("-o", "--output")
    output.add_argument("--history", metavar="FILE", help="append a signed approval to this history")
    s.add_argument("--label", help="signed history label, such as a release version")
    s.add_argument("--by", required=True, help="approver (SSH principal for history)")
    s.add_argument("--sign-with", metavar="KEY", help="an SSH private key to sign the approval with")
    s.add_argument("--allowed-signers", metavar="FILE", help="trusted signers for history")
    s.add_argument("--expect-head", metavar="SHA256", help="require this head before appending")
    s.add_argument("--automated", action="store_true")
    s = add("check", cmd_check, "check capabilities against an approval, or capabilities and contracts against history")
    s.add_argument("crate")
    source = s.add_mutually_exclusive_group(required=True)
    source.add_argument("--approval")
    source.add_argument("--history", metavar="FILE", help="verify the chain and use its latest entry")
    s.add_argument("--expect-head", metavar="SHA256", help="required history head")
    s.add_argument("--allowed-signers", metavar="FILE", help="ssh allowed_signers file of trusted approvers")
    s.add_argument("--signer", help="the identity that must have signed the latest approval")
    s = add("seccomp", cmd_seccomp, "a seccomp filter from main's proved limit")
    s.add_argument("crate")
    s.add_argument("--log", action="store_true", help="log instead of refusing (for a first run)")
    s.add_argument("--format", choices=["oci", "systemd"], default="oci")
    s.add_argument("-o", "--output")
    s = add("report", cmd_report, "a single-file HTML audit report")
    s.add_argument("crate")
    s.add_argument("-o", "--output")
    s.add_argument("-p", "--policy", action="append", default=[], metavar="FILE")
    s.add_argument("--approval", help="also compare with this approval")
    add("mcp", cmd_mcp, "serve the read-only tools over MCP (stdio)")
    return p


def main(argv=None) -> int:
    args = build_parser().parse_args([str(a) for a in argv] if argv is not None else None)
    try:
        return args.fn(args)
    except (history.Refused, approvals.SignatureError) as err:
        print(f"REFUSED: {err}", file=sys.stderr)
        return EXIT_WIDER
    except (RuntimeError, ValueError, OSError) as err:
        print(f"error: {err}", file=sys.stderr)
        return EXIT_ERROR
