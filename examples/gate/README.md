# Enforce a review in CI

Start with the [offline demo](../README.md#run-eight-reviews). The demo
uses simulated proof IDs. The following setup uses a trusted proof job.
You need a complete Git checkout, Python 3.10+, OpenSSH with `ssh-keygen -Y`
and a protected place for trust files.

## 1. Establish the approved baseline

On a trusted review machine, inspect the exact source you intend to sign.
For a crate at `apps/greeter`, a minimal layout looks like this:

```text
project/
  apps/greeter/src/main.rt
  apps/greeter/specs/Allows.antt
  .frost/
    allowed_signers
    gate.json
    greeter.jsonl
    service.policy
```

The directory can also live outside the repository. Protect it independently
of the candidate change. Keep private keys on the signing machine only.

```bash
rattle-frost brief apps/greeter -p .frost/service.policy
rattle-frost quality apps/greeter
rattle-frost policy apps/greeter -p .frost/service.policy
```

After review, create an approval with the principal in the trusted
[allowed-signers file](../../README.md#record-a-release).

```bash
rattle-frost approve apps/greeter --history .frost/greeter.jsonl \
  --by reviewer@example.org --label initial \
  --sign-with ~/.ssh/id_ed25519 --allowed-signers .frost/allowed_signers
```

Copy [gate.example.json](gate.example.json) to `.frost/gate.json`.
Replace the placeholder with the full lowercase 64-character digest
printed by the signing command. The template deliberately fails validation
until you replace it. Use the **history head**, not the capability
fingerprint, Git commit or public-key fingerprint.

```json
{
  "allowed_signers": "allowed_signers",
  "crates": {
    "apps/greeter": {"history": "greeter.jsonl", "head": "<greeter history head>"},
    "lib/parser": {"history": "parser.jsonl", "head": "<parser history head>"}
  }
}
```

The paths on the left are relative to the Git root. Use `.` for a
root crate. Relative history paths and the signer file resolve beside
`gate.json`. The gate checks every configured crate, including unchanged
ones, and detects changed `src/**/*.rt` and `specs/**/*.antt` paths outside
the list. Include new crates in the protected configuration before merging.
Removing a crate needs a coordinated update to the protected inventory.

## 2. Connect a trusted proof job

The proof job must build and prove the same commit the review will read.
Run the required builds for all covered crates on a clean checkout. Only
after all proof commands succeed, expose the exact full commit ID to the
review job. In GitHub Actions the relevant parts of your existing proof job
look like this:

```yaml
outputs:
  verified_commit: ${{ steps.proved.outputs.commit }}
# Place this step AFTER the required proof steps, with normal success gating.
steps:
  # ...checkout and your required proof commands...
  - id: proved
    run: echo "commit=$(git rev-parse HEAD)" >> "$GITHUB_OUTPUT"
```

This fragment alone does not prove anything. Do not use a hard-coded SHA,
a PR-supplied file, a user-editable workflow output or a fresh `git rev-parse`
in the review job as evidence. Protect the proof workflow and its commands.
Run untrusted builds in an isolated environment without signing secrets.
A pull request's merge commit and branch tip usually have different IDs.

Merge the [review job](review-job.yml) into the protected workflow under
`jobs`. It expects a job called `proof`, exports the base commit's trusted
`.frost` directory into the runner's temporary directory, and uploads the
three reports even on refusal. Adjust `service.policy` if needed. Keep the
proof and review jobs required. Use a trusted release or immutable action
revision. The [basic workflow](../github-workflow.yml) is a lighter option
for source review alone.

## 3. Run the review

The equivalent CLI invocation assumes the trusted CI job provided
`PROVED_COMMIT` and your configuration is mounted at `/trusted/frost`.

```bash
rattle-frost review --base origin/main --head HEAD \
  --gate /trusted/frost/gate.json --challenge --proof-commit "$PROVED_COMMIT" \
  -p /trusted/frost/service.policy --decision decision.json \
  --markdown review.md --sarif review.sarif
```

A gate resolves both revisions once. It reads tracked source blobs for
those commits and uses frost's bundled call tables. Local edits and archive
export settings do not change the selected source. Source or spec symlinks
and submodules are rejected. Keep the same frost version and compatible
call tables for approval and review. The reader cannot recognize all Rattle
syntax. Inspect unsupported expressions and run Rattle's proofs separately.

## 4. Read a refusal

| Evidence | Meaning | Next investigation |
|---|---|---|
| RF001 | The candidate gained a capability against the base. | Inspect the module, syscall and argument restrictions. |
| RF002 | A capability policy failed. | Read the rule and reason. A signature cannot waive it. |
| RF003 | A source-based policy warning fired. | Trace the matching source site and possible false positives. |
| RF004 | A protected file or header changed under a freeze. | Review the spec separately from the body rewrite. |
| RF005 | The trusted job's commit ID was missing or stale. | Check job success and compare both full SHAs. |
| RF006 | Approval is missing, invalid, stale or insufficient. | Check the pinned digest, principal, scope, contract edits and permissions. |
| RF101 / RF102 | A new trivial postcondition or impossible precondition appeared. | Review the clause and intended inputs. |
| RF104 | A contract challenge found ambiguity, inconsistency or an unknown outcome (advisory in 1.1). | Inspect the allowed expressions, first counterexample or skip reason. |
| RF103 | A scalar return has no visible guarantee. | Determine whether another contract constrains it. |

Read `decision` and `blocking_rules` for enforcement. A SARIF finding can
be advisory, including RF001 with an explicit `--allow-wider`. Use the process
exit code as the CI result. A configuration or Git error exits 1 and may
leave no report. Always use fresh output paths.

## 5. Approve a deliberate change

Review the new contract or permissions on a trusted checkout. Verify the old
head independently, then extend that history with `approve --history` and
`--expect-head "$PREVIOUS_TRUSTED_HEAD"`. Store the new record and the
new head in the protected trust source. Keep proof evidence for the same
candidate commit. Re-run the gate. If base widening is intentional, a
reviewer can enable `--allow-wider` in the trusted job. This only relaxes
RF001. If the release changes a frozen spec, the freeze still needs a
separate decision. Never let a pull request choose its own exceptions.
