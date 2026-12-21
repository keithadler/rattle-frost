# After 1.0 · What could still go wrong?

**Start with the contract a person is about to sign. Show them a concrete
implementation they would regret approving.** That works even on day one,
when there is no earlier spec, no legacy C program and no failing test.

These are proposed milestones. Version numbers express priority, not dates.
The [1.0 release](CHANGELOG.md#100-20-december-2026) remains the shipped
baseline. The example below runs today. Future command names are proposals.

## The experiment that picks the next release

The [greeter fixture](tests/fixtures/greeter_v1/src/main.rt) has a function
called `double`. Its precondition keeps doubling within the range of a byte.
Change just one symbol in its promise.

```diff
 requires { n < 128 }
-ensures { result ≡ n * 2 }
+ensures { result ≤ n * 2 }
```

The new clause mentions the result and constrains it. A trivial-clause
check has no reason to flag it. The 1.0 comparison can show a newly allowed
pair, `n=1, result=0`. Now ask whether a single simple implementation can
satisfy the weaker clause for **every** admitted input.

```bash
python3 examples/challenge/demo.py
```

| Candidate return expression | Original rejects | Relaxed rejects | What the reviewer learns |
|---|---:|---:|---|
| `0` | 127/128 | 0/128 | The function can ignore its input entirely. |
| `n` | 127/128 | 0/128 | Removing the multiplication also works. |
| `2 * n` | 0/128 | 0/128 | The intended calculation still fits both clauses. |
| `1` | 128/128 | 1/128 | One boundary input, zero, rules this candidate out. |

The [script](examples/challenge/demo.py) uses the existing source reader,
changes the contract in memory and checks the four expressions over all
valid inputs. It neither compiles the fixture nor edits it. An upper bound
might be intentional. The reviewer decides whether these alternatives are
acceptable. The actual implementation could be perfectly correct.

## Proposed sequence

| Target | Reviewer question | Deliverable |
|---|---|---|
| [1.1](#11-challenge-a-contract) | What behavior could pass this spec? | Concrete alternative implementations before approval |
| [1.2](#12-account-for-blind-spots) | What did frost fail to read? | A coverage inventory and explicit unknowns |
| [1.3](#13-compare-larger-contracts) | Can we explain changes beyond byte-sized examples? | Typed comparisons with independently replayable witnesses |
| [1.4](#14-turn-a-witness-into-a-regression-test) | Does the rewrite actually differ? | A regression case that runs against both binaries |
| [1.5](#15-bind-the-build-to-the-artifact) | Did the proof job cover this binary? | Verified build provenance tied to exact artifact bytes |
| [1.6](#16-scope-human-approvals) | Who can approve this particular expansion? | Reviewer roles and narrowly scoped exceptions |
| [2.0](#20-replay-a-release-offline) | Can someone reproduce the decision six months later? | An offline review bundle with a documented verifier |

### 1.1 Challenge a contract

**Proposed interface:** `rattle-frost challenge CRATE --function math::double`.
Reuse the bounded evaluator in [contracts.py](rfrost/contracts.py). The
first release should work without a model, solver, Git baseline or compiler.

1. Enumerate the admitted inputs and determine which results each permits.
   Report an empty input domain separately. If a valid input permits no
   result, show that input before discussing alternatives.
2. Try a small, named set of type-correct candidates. Start with Boolean
   constants, integer constants, and returning a compatible parameter.
   Include the number of valid inputs and the first rejecting input for
   each eliminated candidate.
3. Distinguish an example that fits one input from an expression that
   survives every supported input. If a result is uniquely determined,
   say so. A uniquely determined result can still be wrong.
4. Show the findings before signing, in the agent brief, and as an opt-in
   review annotation. Keep the first release advisory. Intentional constant
   functions and intentionally loose bounds are useful negative controls.

**Ship when** the four rows above are reproducible, a Boolean contract
admits a constant result when appropriate, and contradictory, unsupported
or over-budget cases never get a clean verdict. Test the CLI, JSON, and
read-only MCP response against the same fixtures. Avoid a single strength
score. A concrete survivor is much easier to judge.

### 1.2 Account for blind spots

The current reader recognizes source patterns. A missed declaration can
disappear from the review. Inventory the tracked source files, declarations
recognized, clauses interpreted, skipped constructs and reasons. Compare
against an independent compiler inventory when available. Otherwise label
the denominator as source candidates and disclose that parsing can miss some.

**Demo:** replace a supported clause with a named IO predicate. Reviewers
should see the location and the check that lost coverage even when syscall
permissions stayed fixed.

**Ship when** a supported-to-unknown transition is visible in Markdown,
JSON and SARIF, a protected policy can block it, and an unreadable file
cannot silently improve coverage. Introduce the first skip reasons in 1.1.

### 1.3 Compare larger contracts

Start with exact integer interval reasoning for one `u16` or `u32` parameter
and simple bounds. Then add supported multi-parameter relationships. Define
signedness, overflow and conversion behavior before extending arithmetic.
Keep the existing small-domain evaluator as an independent test oracle.

**Demo:** widening `amount < 10000` to `amount ≤ 10000` admits exactly
`amount=10000`. Show the direction, old and new predicates, and a witness
that a second evaluator can replay. Keep input changes separate from result
changes on shared inputs.

**Ship when** generated small cases agree with exhaustive enumeration,
every reported witness replays, and unsupported semantics or timeouts
produce `unknown`. Keep any future solver integration optional.

### 1.4 Turn a witness into a regression test

Connect [contract comparisons](rfrost/contracts.py) to the [binary
runner](rfrost/compare.py). Require an explicit adapter describing how
typed arguments map to bytes and how output maps back. A mathematical
witness does not tell us the program's wire format.

**Demo:** feed a boundary case to the legacy C implementation and a compiled
Rattle port. Minimize a disagreement while retaining the same failure.
Export the smallest reproducer in the existing JSON Lines format. Show both
outcomes when the contract allows a difference but the binaries agree.

**Ship when** the same case replays from a clean checkout against identified
binaries, with test inputs, execution limits and observed output recorded.
Include a real compiled C/Rattle pair in CI before claiming that integration.
Require explicit local execution. Keep program execution out of MCP.

### 1.5 Bind the build to the artifact

The 1.0 gate compares a full commit ID supplied by trusted CI. A matching
string cannot establish which toolchain ran or which artifact was shipped.
Consume a signed statement from a trusted build system identifying the
repository, commit, crate, build inputs, proof result, toolchain and binary
digest. Check the artifact independently against that statement.

**Demo:** rebuild the same commit with different flags. A statement for the
first binary must not cover the second. Show whether the failure came from
the identity, build scope, proof result or artifact digest.

**Ship when** missing, stale, cross-repository, wrong-builder and
wrong-artifact statements fail the strict profile. Keep human approvals
and build attestations separate. Verifying a builder's statement still
requires trust in that builder. Independent proof checking needs Rattle
support and is a separate claim.

### 1.6 Scope human approvals

Let protected policy assign reviewers to specific paths and changes. A
maintainer could approve one module opening files while a new foreign
function needs another reviewer. Include the exact change, reason, baseline,
expiry and reviewer identities in the decision.

**Demo:** approve `openat` in `greeting`. A later patch also requests
`unlinkat`. Show the first permission as covered and the second as pending.

**Ship when** an exception cannot follow a different crate, extra permission
or changed baseline, expired approvals stop applying, and one identity
cannot satisfy two required roles. Keep explicit policy prohibitions in
force. Agents may prepare review requests but cannot sign them.

### 2.0 Replay a release offline

Package the source and artifact identities, manifests, contract coverage,
witnesses, decisions, policy versions, approval chain and build statements.
Publish a versioned format with test vectors. An auditor provides trust
anchors and the expected release identity independently of the bundle.

**Demo:** disconnect the network, verify a release, then remove one required
piece of evidence. The verifier should identify the missing item and which
conclusion depends on it. Distinguish checking recorded evidence from
rebuilding the binary or re-running proofs.

**Ship when** a second implementation can reproduce the decision from the
same evidence, detect substitution and missing inputs, and explain
unsupported formats. Provide a migration guide for 1.x histories and
machine-readable reports.

## How we decide what ships

- Keep four labels distinct across the CLI, machine-readable reports and
  examples. State what was **observed**, **derived from a source model**,
  **reported by a trusted builder**, or **unknown**.
- Ship one passing example, one refusal and one unresolved case with each
  new check. Run them in CI. Include a case where the alarming-looking
  behavior is intentional.
- Preserve 1.x defaults for existing users. New blockers require explicit
  adoption. Document data format changes and continue reading existing
  signed records.
- Track the cases that changed a review decision, unsupported constructs,
  false alarms and replay failures. Use those results to reorder later
  milestones. No release date depends on an upstream feature we do not have.

## First contribution

Bring a small function whose intended behavior you can explain in one
sentence. Include the contract, an undesirable implementation it still
allows, a valid input that exposes the difference and a case where a similar
implementation is intentional. The most useful examples reveal a decision
that a reviewer can actually make.
