# Changelog

## 1.1.0 (20 December 2026)

Could a function always return zero and still satisfy its contract?
[Try the two greeter examples](https://github.com/keithadler/rattle-frost/blob/v1.1.0/examples/README.md#challenge-the-greeter-contract).
Changing equality to an upper bound lets three simple implementations
satisfy the relaxed promise on all 128 valid inputs.

- Added `challenge CRATE [--function PATH] [--json]` to try simple return
  expressions across every admitted input in the bounded source model.
  Show the first rejection, ambiguous results, empty input domains,
  impossible returns and unsupported comparisons.
- Added signed approval previews, structured agent brief findings and a
  read-only MCP `challenge` tool. No proof or program execution is involved.
- Enable `review --challenge` or the Action input `challenge` for advisory
  RF104 annotations on edited contracts. Gated decisions include the data.

## 1.0.0 (20 December 2026)

Run [eight offline reviews](https://github.com/keithadler/rattle-frost/blob/v1.0.0/examples/README.md#run-eight-reviews)
to see how a body rewrite, a weakened contract, a stale proof result and
a signed expansion lead to different decisions.

- Added `review --gate FILE` to combine capability diffs, contract quality,
  semantic comparisons, policy and pinned SSH approval histories. Checks
  use the source blobs from the exact Git revisions under review.
- Pass `--proof-commit` from a protected job after Rattle proofs succeed.
  RF005 blocks missing or mismatched commit IDs. Frost relies on CI for
  the proof result. RF006 blocks missing or insufficient approvals.
- Added a Markdown decision table, `--decision FILE` JSON, SARIF findings
  and matching GitHub Action inputs. Existing source review remains opt-in
  for the additional checks.
- Added a [CI guide](https://github.com/keithadler/rattle-frost/blob/v1.0.0/examples/gate/README.md),
  a runnable MCP client, example policies and a signed review walkthrough
  with simulated proof-job outputs.

## 0.8.0 (20 December 2026)

Run `rattle-frost compare ./legacy ./rewrite --cases cases.jsonl` on Linux
or macOS. Use trusted executables and inputs. Processes run with your
permissions and have no sandbox.

- Compare exit status, stdout and stderr on identical arguments and input.
  See the first differing byte in each stream and replay cases by name
  with `--case`. Use `--json` for machine-readable results.
- Exit 0 means observed agreement on the selected cases. It cannot prove
  equivalence. Mismatches exit 3. Timeouts, signals and output limits give
  an inconclusive result and exit 1.
- Try the [binary data example](https://github.com/keithadler/rattle-frost/tree/v0.8.0/examples/compare)
  to see a rewrite drop bytes after encountering a NUL.

## 0.7.0 (20 December 2026)

- Added `approve --history FILE` to append SSH-signed approvals with release
  labels, contract digests and a link to the previous signed record.
- Added `history FILE` and `history FILE --json` to verify the timeline and
  show permission changes, contract edits and approvers. Pin the latest
  digest with `--expect-head` to detect rollback.
- Added `check --history FILE` to enforce the latest signed permissions and
  contracts. Standalone approval files keep their existing behavior.
- History updates use a writer lock and atomic replacement to preserve the
  previous file if writing or syncing the new entry fails.

## 0.6.0 (20 December 2026)

Run `rattle-frost brief path/to/crate` before editing. Afterward, add
`--base origin/main --json` to see how the working tree differs from the
base. Briefs are advisory. Run proofs and verify approvals separately.

- Added `brief CRATE` with plain text and JSON output. See effects, inline
  contracts, spec files, trust assumptions, policy and quality findings.
  Pass `--base REV` to see changes against one Git commit.
- Added read-only MCP tools `brief` and `compare_contracts`. Both tools and
  `quality` return structured data alongside text. All nine tools advertise
  read-only access and validate arguments.

## 0.5.0 (20 December 2026)

Run `rattle-frost review --base origin/main --head HEAD --compare-contracts`
to see examples of inputs or results that a contract change allows or excludes.
For example, replacing `ensures { result ≡ n * 2 }` with `ensures { true }`
can now allow `n=0, result=1`.

- Enable `compare-contracts: "true"` in the GitHub Action to include examples
  in the Markdown summary. The comparison is advisory by default.
- Combine with `--freeze-specs` to block detected contract edits and include
  comparison details in SARIF under RF004.
- The source reader compares a bounded subset of Boolean and 8-bit integer
  contracts. Unsupported comparisons report `unknown`. Examples describe what
  the contract permits, regardless of what the implementation actually returns.

## 0.4.0 (20 December 2026)

- Added `quality CRATE` and the read-only MCP `quality` tool. The source
  checks flag trivial postconditions (RF101), impossible preconditions
  (RF102) and missing result constraints on Boolean and integer returns (RF103).
- Added `review --check-quality` and the opt-in Action input `check-quality`.
  New errors fail review. Warnings remain advisory. Findings include
  source locations in the CLI, Markdown and SARIF.
- Try `rattle-frost quality path/to/crate --json` for a full inventory or
  `rattle-frost review --base origin/main --head HEAD --check-quality` for
  new findings. These checks match source patterns. Run proofs separately.

## 0.3.0 (20 December 2026)

- Run `rattle-frost review --base origin/main --head HEAD --freeze-specs` to
  flag changes to inline function contracts and AnTT files under `specs/`.
  A weaker postcondition now fails this check even when syscall limits stay
  the same. The check is opt-in and compares source. Run proofs separately.
- Set `freeze-specs: "true"` in the GitHub Action to enable the same check.
  Changes appear in the Markdown summary and SARIF as `RF004`. They exit
  with status 3 even when `--allow-wider` is set.
- Fixed review of crates at the repository root and configured the Action
  to load frost from the Action directory ahead of the checkout.

## 0.2.1 (19 December 2026)

- CI now loads the generated seccomp filters on a real Linux kernel and probes them with a
  static musl program: every allowed call reaches the kernel, every other call and every
  argument outside the limit gets `EPERM` (`tests/kernel`).
- Descriptor calls are described as managing open descriptors, not only closing them.
- `why` no longer prints "std" twice.

## 0.2.0 (19 December 2026)

First public release.

- **`why`**: for each allowed call, the line of source that seems to need it, matched against
  the standard library's own table and followed through local calls. Flags allowed calls
  that nothing matched, and prints the allowance that fits what was found.
- **`resources`**: files, hosts and environment variables the source names.
- **`policy`**: plain-English rules with reasons, scoped to table paths, plus rules read from
  source; site policy from `/etc/rattle-frost/policy.d`; repair hints that never appear
  under `--automated`.
- **`policy-from`**: a starter policy that holds on the crate today.
- **`diff`** on git revisions (`REV:PATH`), read with `git archive`, nothing checked out.
- **`review`**: every crate a change touches, with SARIF for code scanning and a Markdown
  summary; a GitHub Action.
- **Signed approvals** with `ssh-keygen -Y`; verification never degrades.
- **`seccomp`** fixes argument values where Rattle does (all 104 command rows, descriptors,
  null addresses), takes the runtime's calls from Rattle's `left_out` list, and can write
  systemd `SystemCallFilter=` lines.
- **`report`**: a single-file HTML audit page.
- **`mcp`**: the read-only tools over the Model Context Protocol.
- Licensed under Apache 2.0.

## 0.1.0

- `explain`, `diff`, `approve`, `check` and `seccomp` over `main`'s limit and the crate table.
