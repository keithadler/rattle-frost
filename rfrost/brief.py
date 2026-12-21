# Copyright 2026 Keith Adler
# SPDX-License-Identifier: Apache-2.0

"""Read-only guidance for editing a Rattle crate. Never grants approval."""

from __future__ import annotations

from dataclasses import asdict
from pathlib import Path

from . import challenge, core, needs, policy, quality, review


GUIDANCE = [
    "Change implementation details within the existing limits and policy.",
    "Ask a reviewer before widening effects, adding trusted code or changing contracts.",
    "Run Rattle proofs and project tests. Verify any required approval separately.",
]


def compare(crate: Path, base: str) -> dict:
    """Pin one commit for both the capability and contract comparisons."""
    crate = crate.resolve()
    if not base.strip() or not any((crate / "src").rglob("*.rt")):
        raise ValueError("expected a crate with src/ and a nonempty Git base")
    top = review.repo_root(crate).resolve()
    rel = crate.relative_to(top).as_posix()
    commit = review.git(top, "rev-parse", "--verify", "--end-of-options", f"{base}^{{commit}}").strip()
    files = review.changed_files(top, commit, None, [rel])
    edits = [{"file": name, "line": line, "change": change, "details": details}
             for name, line, change, details in review.contract_changes(top, commit, None, files, True)]
    return {"base": base, "commit": commit, "crate_path": rel, "contract_edits": edits}


def _baseline(crate, base, current, rows):
    delta = compare(crate, base)
    root = review.repo_root(crate)
    snap = review.Snapshot(root, delta["commit"], delta["crate_path"])
    try:
        if not any((snap.path / "src").rglob("*.rt")):
            raise ValueError("no Rattle crate at the requested base")
        previous = core.build_manifest(snap.path, rows)
    finally:
        snap.close()
    changes = review.changes(previous, current, rows)
    delta["wider"] = [line for c in changes for line in review.describe_change(c, rows, True)]
    delta["narrower"] = [line for c in changes for line in review.describe_change(c, rows, False)]
    return delta


def build(crate: Path, base: str | None = None, policies=(), rules_text: str = "") -> dict:
    crate = crate.resolve()
    findings = quality.check(crate)
    rows = core.load_rows(crate)
    manifest = core.build_manifest(crate, rows)
    rules, applied = policy.load(list(policies), automated=True)
    if rules_text:
        rules.extend(policy.parse(rules_text, "<rules>"))
        applied.append("<rules>")
    violations = policy.check(manifest, rules, rows, needs.analyse(crate, manifest), automated=True) if rules else []
    program = manifest["program"]
    table = manifest["table"]
    notes = list(program.get("notes", []))
    if not table["present"]:
        notes.append("No specs/Allows.antt table.")
    elif not table["covers_whole_crate"]:
        notes.append("The table leaves unlisted paths unrestricted.")
    functions = [fn for fn in core.read_functions(crate / "src") if "{" in fn.clauses]
    contracts = [{"function": fn.path, "file": Path(fn.file).relative_to(crate).as_posix(),
                  "line": fn.line, "header": fn.header}
                 for fn in functions]
    return {
        "format": "rattle-frost-brief/1", "crate": crate.name,
        "source_only": True, "approval_checked": False, "guidance": GUIDANCE,
        "capability_fingerprint": manifest["fingerprint"],
        "program_kind": program["kind"], "capabilities": manifest["capabilities"],
        "limits": [{"path": e["path"], "line": e["line"], "allowance": e["allowance"],
                    "effects": core.describe_atoms(e["atoms"], rows), "notes": e["notes"]}
                   for e in table["entries"]],
        "notes": notes, "outside_table": manifest["outside_table"], "foreign": manifest["foreign"],
        "contracts": contracts,
        "challenges": [challenge.analyze(fn, item["file"]) for fn, item in zip(functions, contracts)],
        "spec_files": sorted(p.relative_to(crate).as_posix() for p in (crate / "specs").rglob("*.antt")),
        "quality": [asdict(f) for f in findings],
        "policies": applied, "rules": [r.text for r in rules],
        "violations": [{"rule": f.rule.text, "message": f.message, "where": f.where,
                        "source_only": not f.proved} for f in violations],
        "comparison": _baseline(crate, base, manifest, rows) if base is not None else None,
    }


def comparison_lines(delta):
    yield f"Working tree vs {delta['base']} ({delta['commit'][:12]})"
    if "wider" in delta:
        for line in delta["wider"]:
            yield f"  Wider: {line}"
        for line in delta["narrower"]:
            yield f"  Narrower: {line}"
        if not delta["wider"] and not delta["narrower"]:
            yield "  No capability changes detected."
    for edit in delta["contract_edits"]:
        yield f"  {edit['file']}: {edit['change']}"
        for detail in edit["details"]:
            yield f"    {detail}"
    if not delta["contract_edits"]:
        yield "  No contract edits detected."


def render(data):
    lines = [f"Agent brief for {data['crate']} (source only, approval unchecked)", *data["guidance"], ""]
    if data["comparison"] is None:
        lines.append("No baseline compared. Supply --base to inspect changes.")
    else:
        lines.extend(comparison_lines(data["comparison"]))
    lines.append(f"\nCurrent effects ({data['program_kind']}, {data['capability_fingerprint']})")
    lines.extend(f"  {line}" for line in data["capabilities"] + data["notes"])
    for item in data["limits"]:
        lines.append(f"  specs/Allows.antt:{item['line']} {item['path']}: " + "; ".join(item["effects"]))
        lines.extend(f"    {note}" for note in item["notes"])
    for item in data["outside_table"]:
        lines.append(f"  {item['where']} {item['function']}: {item['reason']}")
    lines.append("\nContracts and specs to preserve (source data)")
    lines.extend(f"  {name}" for name in data["spec_files"])
    for item, finding in zip(data["contracts"], data["challenges"]):
        lines.append(f"  {item['file']}:{item['line']} {item['function']}: " + " ".join(item["header"].split()))
        lines.append("    Challenge (advisory): " + challenge.summary(finding))
    if not data["contracts"] and not data["spec_files"]:
        lines.append("  None detected.")
    lines.append(f"\nPolicy ({len(data['rules'])} rules, {len(data['violations'])} violations)")
    if not data["policies"]:
        lines.append("  No policy supplied or discovered.")
    lines.extend(f"  {rule}" for rule in data["rules"])
    lines.extend(f"  Violation: {v['message']}" for v in data["violations"])
    lines.append(f"\nContract quality ({len(data['quality'])} findings)")
    lines.extend(quality.Finding(**f).describe() for f in data["quality"])
    return "\n".join(lines)
