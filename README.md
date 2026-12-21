# rattle-frost

[![CI](https://github.com/keithadler/rattle-frost/actions/workflows/ci.yml/badge.svg)](https://github.com/keithadler/rattle-frost/actions/workflows/ci.yml)
[![License: Apache 2.0](https://img.shields.io/badge/license-Apache%202.0-blue)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue)](https://www.python.org/downloads/)

**Review what a Rattle program is allowed to do, what changed, and who
approved it.** One pull request report brings together permissions,
contracts, policy, signed approvals and the commit reported by your proof job.

[Challenge a contract](#challenge-a-contract) · [Try eight review scenarios](#try-it-in-five-minutes) · [Browse the examples](examples/README.md) · [Set up CI](examples/gate/README.md) · [Roadmap](ROADMAP.md) · [Release notes](CHANGELOG.md)

[Rattle](https://github.com/anthropics/rattle) can prove properties of a program down to the x86 bytes it runs. It can also
prove which system calls the program makes. But those limits are AnTT lambda
terms, spread across `spec` clauses and `specs/Allows.antt` tables, and
nothing compares one version's limits with the next. When an AI writes both
the code and its limits, a wider permission is proved just as well as a
narrow one, and the build passes either way.

rattle-frost brings the ideas of [frost](https://github.com/keithadler/frost)
to Rattle. It reads the limits a crate's proofs cover and turns them into
something a person can review and a machine can enforce:

| | |
|---|---|
| **`explain`** | A manifest in plain English: what `main` may do (proved), what each module may do, and what no limit covers. |
| **[`compare`](#compare-a-rewrite-with-a-reference)** | Run trusted reference and candidate executables on the same inputs. Locate the first differing byte on each output stream. |
| **`diff`** | Compares two versions by capability, not text. Works on folders, saved manifests, or any git revision (`main:crates/server`). |
| **[`review --gate`](#integrated-review)** | Require the reviewed commit to match the proof job and every covered crate to stay within its pinned approval. |
| **`review`** | Every crate a change touches, with the widened capabilities as SARIF on the pull request's diff and a Markdown summary. |
| **[`review --compare-contracts`](#compare-contracts)** | See an example input or return value that a changed contract now allows or excludes. |
| **[`review --freeze-specs`](#freeze-the-spec-during-a-rewrite)** | Flag changes to inline contracts and AnTT spec files even when permissions stay the same. |
| **[`challenge`](#challenge-a-contract)** | Try simple return expressions against every valid input before approving an inline contract. |
| **[`quality`](#contract-quality)** | Find hollow clauses and flag return values with no visible guarantee. |
| **`policy`** | Business rules (`forbid the network in "parser"`) that explain themselves when they fire, plus site policy no project can loosen. |
| **`why`** | For each allowed call, the line of source that seems to need it, and the calls nothing seems to need. |
| **`approve`**, **`check`** | Binds a person's approval to what the crate may do, signed with any SSH key. A version that may do more is refused. |
| **[`history`](#signed-trust-history)** | Verify signed approvals and trace changes in permissions and contracts across releases. |
| **`seccomp`** | Turns `main`'s proved limit into a kernel filter that also fixes argument values where Rattle does. |
| **`report`** | A single-file HTML audit page. |
| **[`brief`](#for-agents)** | Give an agent the current contracts, permissions, policy and review concerns before it edits a crate. |
| **`mcp`** | Ten read-only review tools over the Model Context Protocol, for agents. |

Pure Python 3.10+, standard library only. Source review does not run your
program. The separate `compare` command runs the two executables you name.

> rattle-frost is an independent project. It is not affiliated with or
> endorsed by Anthropic, and Rattle itself is a research preview: see its
> [threat model](https://github.com/anthropics/rattle/blob/main/rattle/docs/THREAT_MODEL.md).

## Why it matters

A proof answers one question: does the code stay inside its limit? It can't
answer the other one: is the limit right? When an AI writes the code and the
limit together, only a person can answer that, and today a person has to read
lambda terms to do it. rattle-frost makes that second question cheap to answer.

**Start with the permission change.** A change can touch two thousand
lines of Rattle, all of it proved. What a reviewer needs to know is whether
it can now do something it couldn't before. rattle-frost reduces the change
to that answer:

```text
WIDER: the new version may also
  + greeting: create, change or delete files: unlinkat
  + greeting: open files: openat
```

The two lines above are an excerpt. A capability diff tells you whether
the recognized permissions grew. Code can still behave differently within
the same permissions. Review the contract and test behavior too.

**It catches what the build can't.** Rattle proves a program obeys whatever
limit it's given. A limit that grants more is proved just as well, so a
passing build says nothing about whether permissions grew. `diff`, `check`
and `review` exit with status 3 when they did, so CI can stop on it.

**Agents can check their own work.** Give an agent the brief before a
rewrite. Keep signing keys out of its environment. Set
`RATTLE_FROST_AUTOMATED=1` in unattended jobs to refuse approval commands.
The read-only MCP server can report changes without signing them.

**It catches weakened contracts.** A rewrite can keep every syscall limit
and still drop the promise that a function returns the right answer.
[Freeze the spec](#freeze-the-spec-during-a-rewrite) to make that change
visible in CI while letting agents rewrite function bodies.

**It turns policy into something CI enforces.** Rules like "the parser never
touches the network" or "nothing here deletes files" usually live in a
reviewer's head. Here they're a text file, checked against proved limits on
every change, with the reason printed when one fires. The policy command and gated review
include site rules alongside project rules.

**Carry limits into runtime.** Generate a Linux seccomp filter from the
recognized limits. Test it with the actual build and runtime before rollout.
Some output formats cannot restrict syscall arguments.

**Keep a record.** Signed history records who approved each set of effects
and contract digests. The decision report records the policy files applied
to a specific review. Store both alongside the build evidence.

## Contents

- [Why it matters](#why-it-matters)
- [Install](#install)
- [Try it in five minutes](#try-it-in-five-minutes)
- [Example field guide](examples/README.md)
- [A tour](#a-tour)
- [Policy](#policy)
- [Compare a rewrite with a reference](#compare-a-rewrite-with-a-reference)
- [Challenge a contract](#challenge-a-contract)
- [Contract quality](#contract-quality)
- [Integrated review](#integrated-review)
- [In CI](#in-ci)
  - [Compare contracts](#compare-contracts)
  - [Freeze the spec during a rewrite](#freeze-the-spec-during-a-rewrite)
- [Approvals](#approvals)
- [Signed trust history](#signed-trust-history)
- [Kernel filters](#kernel-filters)
- [For agents](#for-agents)
- [What is proved and what isn't](#what-is-proved-and-what-isnt)
- [How it reads Rattle](#how-it-reads-rattle)
- [What Rattle would need for the rest](#what-rattle-would-need-for-the-rest)
- [Roadmap](#roadmap)
- [Development](#development)

## Install

```bash
pip install git+https://github.com/keithadler/rattle-frost@v1.1.0
```

Or run it from a checkout, with no install:

```bash
git clone https://github.com/keithadler/rattle-frost
python3 rattle-frost/rattle_frost.py explain path/to/crate
```

Point it at a crate folder: the one that holds `src/` and, if it has one,
`specs/Allows.antt`. Inside a Rattle checkout it reads Rattle's own call
tables. Elsewhere it uses the copy it ships with.

## Try it in five minutes

Run these commands from the root of a checkout. The examples use the
included fixtures, so you can start without a Rattle compiler.

```bash
python3 -m rfrost challenge examples/challenge/relaxed --function math::double
python3 -m rfrost brief tests/fixtures/greeter_v1
python3 -m rfrost why tests/fixtures/fetcher --call unlinkat
python3 -m rfrost diff tests/fixtures/greeter_v1 tests/fixtures/greeter_v2
```

The first command shows that returning zero, returning the input and
doubling it all fit the relaxed promise on every valid input. Compare
that with the exact guarantee in the original greeter brief.

The last command deliberately exits **3**. The greeting module gained
`openat` and `unlinkat`. The math module became unrestricted. Now inspect
the kind of change a permissions-only diff would miss:

```bash
python3 examples/gate/demo.py ./frost-demo
```

The [demo](examples/gate/demo.py) needs Git, OpenSSH and a new output
directory. It creates disposable test keys and a temporary repository.
Its proof-job results are simulated. It does not prove the fixtures.

Open `frost-demo/03-hollow.md`. An agent replaced `ensures { result ≡ n * 2 }`
with `ensures { true }` without adding a syscall. The review blocks it for
two independent reasons. The new clause is hollow, and the signed approval
covered a different contract. The reader finds a concrete example:

```text
apps/greeter/src/main.rt: contract changed for math::double
  newly allowed result: n=0, result=1
```

Next, compare `05-approved.md`, `06-accepted.md` and `07-policy.md`.
The same signed change goes from blocked to accepted to blocked again
as the review rules change. The [walkthrough](examples/README.md#run-eight-reviews)
explains all eight decisions.

| I want to… | Start here |
|---|---|
| Give an agent the rules before it edits code | [Brief and MCP](#for-agents) · [Runnable stdio client](examples/agents/session.py) |
| Find the line behind a permission | [Inspect a crate](examples/README.md#inspect-a-crate) |
| Test a policy against passing and failing crates | [Policy exercise](examples/README.md#test-both-sides-of-a-rule) |
| Catch a weakened guarantee | [Contract quality](#contract-quality) · [Compare contracts](#compare-contracts) |
| Migrate a program while checking observed behavior | [Two compiled examples](#compare-a-rewrite-with-a-reference) |
| Protect a rewrite with signed approvals | [Signed trust history](#signed-trust-history) |
| Block a PR and explain the decision | [Integrated review](#integrated-review) · [CI setup](examples/gate/README.md) |
| Collect JSON, HTML and a filter | [Evidence recipe](examples/README.md#collect-review-evidence) |

## A tour

This section uses a separate Rattle checkout. For examples that ship with
frost, start with the [field guide](examples/README.md).

### What may this program do?

`tests/programs/allowing/logs` writes "ok" to standard error, and its `main`
carries a limit:

```text
$ rattle-frost explain rattle/tests/programs/allowing/logs

PROGRAM (src/main.rt:10): proved of main, and carried to the executable
  limit: call_on "write" 2
  It may:
  - write to open descriptors (a file, pipe, socket or terminal it already holds): write on descriptor 2 (standard error)
  - start threads
  - map and remap memory pages
  - unmap memory pages
  - wait for and wake threads
  It never does these, and that is proved:
  - panic (print a message to standard error and exit)
  - abort when the heap runs out
  note: The verdict ignores bans on mapping pages, threads and waits, so those are listed as possible.
```

Threads and memory pages are listed even though the limit doesn't mention
them. That's not a mistake: Rattle's verdict covers system calls, panics and
the heap abort, and ignores bans on the rest. The manifest says only what the
proof says.

### What changed?

Take `tests/programs/allowing/system` and add two calls to the `greeting`
module's allowance, a module whose only job is to say hello over a socket:

```diff
-  ("greeting", calls_named [ "socket", "connect", "sendto", "close" ]),
+  ("greeting", calls_named [ "socket", "connect", "sendto", "close", "openat", "unlinkat" ]),
```

The new limit is proved, so the build passes. This doesn't:

```text
$ rattle-frost diff before/system after/system
WIDER: the new version may also
  + greeting: create, change or delete files: unlinkat
  + greeting: open files: openat
$ echo $?
3
```

Comparing on `main` alone would miss it. That program's `main` is
`#[unconfined]`, so it reads as "anything" both before and after. The diff
checks every path in the table the way Rattle resolves it: the longest
listed path decides, and a path that leaves the table falls back to its
parent.

Any git revision works on either side, with nothing checked out:

```bash
rattle-frost diff main:crates/server HEAD:crates/server
rattle-frost diff v1.4.0:crates/server crates/server
```

### Why is each call allowed?

```text
$ rattle-frost why after/system --suggest

greeting (Allows.antt:13): calls_named [ "socket", "connect", "sendto", "close", "openat", "unlinkat" ]
  close: greeting::greet -> TcpStream::connect (line 30) -> std::net::tcp::impl-TcpStream::connect  [strong]
  connect: greeting::greet -> TcpStream::connect (line 30) -> std::net::tcp::impl-TcpStream::connect  [strong]
  openat: no call in this path matched it  <- check it; it may be unneeded, or reached through generic code
  sendto: greeting::greet -> .write_all (line 30) -> std::net::socket::impl-Write-for-Socket::write_all  [possible]
  socket: greeting::greet -> TcpStream::connect (line 30) -> std::net::tcp::impl-TcpStream::connect  [strong]
  unlinkat: no call in this path matched it  <- check it; it may be unneeded, or reached through generic code
  allowance matching what was found: calls_named [ "close", "connect", "sendto", "socket" ]
```

`why` matches each call site against the standard library's own table,
follows calls between the crate's functions, and labels every match:
**strong** (`TcpStream::connect`), **likely** (a bare function name) or
**possible** (a method on a receiver it can't see). It's how a reviewer finds
an allowance nothing needs. That's frost's "approved but unused" signal: the
first sign that a permission was granted for something that never happened.

`resources` lists the files, hosts and environment variables the source
names. No Rattle limit can say these, because a limit can't reach a text
argument:

```text
$ rattle-frost resources after/system
  environment  ALLOWING                         env::var in quiet::is_asked (main.rt:9)
  arguments    command-line arguments           env::args in quiet::is_asked (main.rt:8)
  host         127.0.0.1:<computed port>        SocketAddr::from in greeting::greet (main.rt:30)
```

## Policy

A policy is a text file of rules. Each rule can say why it exists, and the
reason is printed when it fires:

```text
$ cat greeting.policy
allow only the network, descriptors in "greeting"  because "greeting only says hello"

$ rattle-frost policy after/system -p greeting.policy
policy greeting.policy sha256:e8b073d3f731a0c3
REFUSED: 1 finding

  greeting.policy:1  allow only the network, descriptors in "greeting"  because "greeting only says hello"
    in "greeting" it may also create, change or delete files: unlinkat; open files: openat  (specs/Allows.antt:13)
    because: greeting only says hello
    narrowest change: take openat, unlinkat out of the allowance at specs/Allows.antt:13. Deleting this rule instead would allow all of it.
```

### Rules

| Rule | Holds when |
|---|---|
| `require main to be limited` / `total` | `main` carries a limit this tool can read, or is `#[total]` |
| `require a table` | `specs/Allows.antt` exists and has a `""` entry, so no code is unlisted |
| `forbid CAPABILITY [in "PATH"]` | nothing anywhere, or under `PATH`, may use it |
| `forbid calls "a", "b" [in "PATH"]` | the same, for named calls |
| `allow only CAPABILITY, ... [and calls "x"] in "PATH"` | code under `PATH` may use nothing else |
| `forbid unrestricted paths [except "p"]` | no table entry is `unrestricted` |
| `at most N unrestricted paths` | |
| `forbid foreign functions [except "f"]` | no foreign function is taken on trust |
| `forbid unreadable limits` | every limit could be read, and none was counted as "anything" |
| `forbid unused allowances` | *(source)* every allowed call matched something |
| `forbid files "GLOB", ...` | *(source)* no literal path matches |
| `forbid hosts "GLOB", ...` | *(source)* no literal host matches |
| `forbid reading the environment "GLOB", ...` | *(source)* no literal variable name matches |
| `forbid computed paths` / `hosts` | *(source)* every path or host is a literal |

Capabilities: `the network`, `opening files`, `changing files`,
`file metadata`, `reading`, `writing`, `descriptors`, `starting processes`,
`changing privileges`, `randomness`, `clocks`, `sleeping`, `identity`,
`other system calls`, `any system call`, `panics`, `heap aborts`, `threads`.

Rules marked *(source)* are checked against what the source names, which no
proof covers. Their findings say so, and code scanning shows them as warnings
rather than errors.

When `main` has no limit, a `forbid` rule fires everywhere, and the finding
says why: nothing limits it, so nothing proves it doesn't. That's on purpose.
The way to clear it is a limit on `main`.

### Starting and site policy

The hardest policy to write is the first one, so `policy-from` writes it
from what the crate does today. Every rule in it holds now, and keeps holding
until a change widens the crate:

```bash
rattle-frost policy-from crates/server -o crates/server/server.policy
```

Every file in `/etc/rattle-frost/policy.d/*.policy` (or
`$RATTLE_FROST_POLICY_DIR`) applies to every check on the host, whether or
not anyone passes `-p`. Site rules add to a project's rules and can't be
removed by it. Every policy applied is named, with its digest, in the output.

Under `--automated`, and always over MCP, a refusal names no repair. An agent
that is handed the exact edit that clears its own refusal has been handed the
instructions for widening its own bounds.

Two complete examples are in [`examples/policies`](examples/policies).

## Compare a rewrite with a reference

Use `compare` to run the same cases through two **trusted, already-built
executables** on Linux or macOS. For a migration, give the legacy C program
first and the Rattle build second. Frost compares exit status, stdout and
stderr byte for byte, including trailing newlines and NUL bytes.

```bash
rattle-frost compare ./legacy ./rewrite --cases cases.jsonl
```

**This command executes both programs with your permissions.** Run only
trusted binaries and inputs, or supply your own isolation. Each run gets a
fresh temporary working directory, a minimal environment (`PATH`, `LC_ALL=C`,
`TZ=UTC`) and piped stdin. Programs can still reach the network and files
outside that directory. The MCP server and GitHub Action never invoke this
command.

### Try a failing example

From the repository root, compile the two small C examples. The candidate
uses a string function that loses binary data.

```bash
demo=$(mktemp -d)
cc examples/compare/reference.c -o "$demo/reference"
cc examples/compare/candidate.c -o "$demo/candidate"
rattle-frost compare "$demo/reference" "$demo/candidate" \
  --cases examples/compare/cases.jsonl
```

```text
3/4 cases matched. Observed behavior only. Equivalence is unproved.
Mismatch at line 3 (binary)
  stdout at byte 0 (hex): reference 00ff0a, candidate EOF
```

The reference returned three bytes. The candidate returned none. This
example intentionally exits 3. Add `--case binary` to replay just that
input or `--json` for structured results.

### Write a case file

Each nonblank line is a JSON object with a unique `name`. Optional `args`
are passed literally without a shell. Use `stdin` for UTF-8 text or
`stdin_base64` for bytes. Omitting both sends an empty stream.

```jsonl
{"name":"empty"}
{"name":"line","stdin":"hello\n"}
{"name":"binary","stdin_base64":"AP8K"}
{"name":"invalid argument","args":["--invalid"]}
```

- Exit **0** means all selected cases matched. Matching nonzero exit codes
  count as agreement when both streams match too.
- Exit **3** means an observed difference. Reports include the first
  differing byte offset (starting at zero) and up to 16 bytes of hex per
  stream. Avoid logging sensitive test data.
- Exit **1** means an invalid request or an inconclusive run. A signal,
  timeout or more than 1 MiB of combined output per process takes precedence
  over mismatches. Set `--timeout` in seconds per run (default 5, maximum 3600).

These observations cover only the supplied cases. They leave filesystem
changes, network effects, timing and untested inputs unchecked. Run Rattle's
proofs and capability review separately.

## Challenge a contract

**Could a function return zero for every input and still keep its promise?**
Ask before signing a new contract, even when there is no earlier version.
Run `rattle-frost challenge path/to/crate` to inspect a crate. To compare
the two [greeter examples](examples/README.md#challenge-the-greeter-contract),
run these commands from the repository root.

```bash
python3 -m rfrost challenge tests/fixtures/greeter_v1 --function math::double
python3 -m rfrost challenge examples/challenge/relaxed --function math::double
```

Both bodies double the input. The first promises `result ≡ n * 2`. The
second promises only `result ≤ n * 2`. Both require `n < 128`.

| Return expression | Rejected by equality | Rejected by upper bound |
|---|---|---|
| `0` | 127 of 128 inputs | Never |
| `n` | 127 of 128 inputs | Never |
| `2*n` | Never | Never |
| `1` | All 128 inputs | Only at `n=0` |

For the relaxed contract, the first ambiguous input is **1**. Both 0 and 1
are allowed results there. That single example establishes ambiguity.
Separately, frost checks every valid input before it says that returning
zero, returning the input or doubling it survives the entire contract.

### Understand the outcomes

| JSON status | What the reader established |
|---|---|
| `unique` | Exactly one result is permitted for every valid input. It could still be the wrong result. |
| `multiple` | At least one input permits two or more results. Inspect `ambiguity` for an example. |
| `empty_domain` | No input satisfies all preconditions. No candidate is credited with success. |
| `no_result` | A valid input permits no return value. The first such input appears in `inputs`. |
| `unknown` | The type, expression, arithmetic or enumeration budget prevented a complete answer. See `reason`. |

Run `challenge CRATE --json` to see every candidate, rejection count and
first rejection. The command exits 0 for complete comparisons, including
ambiguous ones. It exits 2 for an incomplete or inconsistent report,
including an empty scan, and 1 for a bad path or function selector.
See the [boundary cases and JSON recipe](examples/README.md#challenge-the-greeter-contract).

### Scope and review

- The default scan covers recognized inline contract headers in `src/**/*.rt`.
  Use an exact `--function` path to select one declaration, even one without
  clauses. A missing postcondition leaves the result unrestricted in this
  model. A missing or ambiguous function name is an error.
- The reader uses the [comparison grammar](#compare-contracts) for ordinary
  clauses over `bool`, `u8` and `i8`. Per function, it budgets 65,536
  input/result combinations and 1,048,576 clause checks. It does not
  execute the body, check termination or run Rattle.
- Candidates include Boolean constants, integer 0 and 1, integer bounds,
  signed −1, type-compatible parameters and twice each matching integer
  parameter. When another constant fits every input, frost can show one.
  An out-of-range candidate fails on that input. An out-of-range product
  in the contract itself gives `unknown`. No wrapping is assumed.
- A signed `approve` prints a preview before signing. The brief includes
  the same structured results under `challenges`. A deliberate constant
  or a flexible guarantee may be appropriate. These findings are advisory
  and do not change the signed payload or approve anything on their own.
- Add `--challenge` to `review` or set `challenge: "true"` in the matching
  Action to examine edited headers, including a removed last clause.
  RF104 warns on ambiguous, inconsistent or unknown outcomes. Body-only
  edits produce no challenge. Gated decision JSON includes `challenges`
  when enabled. Approval checks and contract quality errors remain separate.

## Contract quality

A frozen contract can still be hollow on day one. Suppose a rewrite of
`double` promises `ensures { result ≡ result }`. Returning zero for every
input satisfies that clause. A different problem arises with
`requires { ⊥ }`. No caller can satisfy the precondition, so the function
never has to deliver its promised result for a valid input.

Run `rattle-frost quality path/to/crate` to check a crate. To see a
deliberately weak contract, run this example from the repository root.
It exits with status 3 because RF101 is an error.

```bash
python3 -m rfrost quality tests/fixtures/foreign
```

```text
Contract quality (source checks only)
src/main.rt:3: error RF101 crc32: ensures { ⊤ } always holds. This clause constrains nothing.
src/main.rt:7: warning RF103 main: No ordinary ensures clause mentions result. Check whether the return value needs a guarantee.
1 error, 1 warning
```

| Rule | Pattern | Effect |
|---|---|---|
| RF101 | A whole postcondition is `⊤`, `true` or an identifier equal to itself with `≡`. | Error |
| RF102 | A whole precondition is `⊥`, `false`, `x ≠ x`, `x < x` or `x > x`. | Error |
| RF103 | An explicit Boolean or integer return type has no ordinary postcondition mentioning `result`. | Warning |

The checker looks at each clause separately. A redundant clause can
trigger RF101 even if another clause is useful. RF103 skips custom
`spec` and named postconditions, and avoids repeating RF101. A mention of
`result` alone doesn't establish that the result is adequately constrained.
These checks use the source reader and ordinary comparison semantics.
They don't evaluate arbitrary expressions, run Rattle or certify a proof.

Use `quality CRATE --json` for a full inventory. To adopt the checks without
first fixing existing findings, run:

```bash
rattle-frost review --base origin/main --head HEAD --check-quality \
  --sarif review.sarif --markdown review.md
```

Review compares findings by file, function, rule and message. Moving a
function to another file counts as new. Shifting its line number does not.
New errors exit 3 even with `--allow-wider`. Warnings alone exit 0.
The Action input is `check-quality: "true"` and defaults to off.
Combine it with `freeze-specs` to flag other contract edits as well.

## Integrated review

Use `review --gate` when the merge decision depends on more than a
capability diff. It checks the proposed revision against two baselines.
Git supplies the earlier source. A protected file supplies the approved
history head for each crate. A trusted CI job reports which commit it proved.

```bash
rattle-frost review --base origin/main --head HEAD \
  --gate /trusted/frost/gate.json --proof-commit "$PROVED_COMMIT" \
  -p /trusted/frost/service.policy --decision decision.json \
  --markdown review.md --sarif review.sarif
```

**Where the proof result comes from.** Set `PROVED_COMMIT` in trusted CI
only after all required Rattle proofs succeed. Frost resolves the reviewed
commit and compares its full ID with that value. It cannot authenticate a
caller-supplied string or validate a proof. Anyone who controls the workflow
can claim success, so protect the workflow, proof job, configuration, signer
list, history pins and policies independently of the candidate.

### What blocks a change?

| Check | Default in gated review | Example |
|---|---|---|
| Proof job | Block missing or mismatched commit IDs | The branch advanced after the proof job ran. |
| Signed approval | Verify the full history, require the pinned head and enforce current contracts and permissions | An unchanged permission set can still hide a changed postcondition. |
| Capability diff | Block gains against the Git base | A signed approval allows `openat`, but the old version did not. |
| Contract quality | Block new RF101 and RF102 errors. Report RF103 warnings. | A new `requires { false }` rules out all inputs. |
| Contract comparison | Explain edits and show examples where supported | An unknown comparison cannot override an approval mismatch. |
| Policy | Block proved-limit violations. Source findings are advisory. | A service policy disallows opening files in the greeting module. |
| Frozen specs | Opt in with `--freeze-specs` | Even a newly signed, equivalent contract edit is blocked. |

A gate requires `--head` and checks every configured crate plus changed
crate paths discovered under `src/` and `specs/`. It rejects `--crate`
so a caller cannot filter away a required check. Use `.` to configure a
root crate. Project policy files are optional. Site rules also load in
gated reviews. The report says when no policy was configured.

### Read the result

- **Markdown** opens with a pass or block table followed by source locations,
  contract comparisons, capability changes and policy findings.
- **JSON** records both resolved commits, the job's reported commit,
  history pins, contract examples, policy digests, check statuses, blocking
  rule IDs and findings. It sets
  `proof_verified_by_frost` to `false`, including on a passing review.
- **SARIF** carries rule IDs and source locations where available. RF005
  identifies missing or stale proof input. RF006 identifies an approval
  problem. An explicit `--allow-wider` keeps RF001 visible without making
  it a blocker. All other checks retain their own decisions.

Use the [gate template](examples/gate/gate.example.json), the
[protected review job](examples/gate/review-job.yml) and the
[setup and troubleshooting guide](examples/gate/README.md). The GitHub
Action exposes `gate`, `proof-commit` and `decision`. Leave them unset
for the ordinary source review below.

## In CI

`review` finds every Rattle crate a change touches, compares each with the
base revision, and checks policy on the result:

```bash
rattle-frost review --base origin/main -p server.policy \
  --sarif rattle-frost.sarif --markdown summary.md
```

It exits 3 if any crate may do more than before, or if a proved policy rule
fails. `--allow-wider` reports the widening without failing.

### Compare contracts

Run this from the repository you want to review. Add `--repo /path/to/repo`
to review a different checkout. Omit `--head HEAD` to include local edits.

```bash
rattle-frost review --base origin/main --head HEAD --compare-contracts
```

Suppose `double(n: u8) -> u8` still requires `n < 128` but its postcondition
changes from `result ≡ n * 2` to `true`. The review shows a result that the
new contract permits and the old one ruled out:

```text
  comparison: src/main.rt: contract changed for math::double
    newly allowed result: n=0, result=1
```

The example describes the contract. It doesn't say the implementation
returns 1. Frost checks inputs in both directions and compares possible
returns only for inputs that meet both versions' preconditions. It prints
one example per direction in the terminal and Markdown summary.

- The reader matches functions by file and path. It compares plain
  `requires` and `ensures` clauses over `bool`, `u8` and `i8`. It accepts
  truth constants, comparisons between variables or against literals,
  and multiplication on the right by a small nonnegative integer.
- The comparison enumerates up to 65,536 input and result combinations
  and budgets 1,048,576 clause checks per function. Unsupported expressions,
  changed signatures, out-of-range products and larger comparisons give
  `unknown`. External AnTT files also give `unknown`. The source reader
  can miss edits in syntax it doesn't recognize.
- This option is advisory. Add `--freeze-specs` to block detected edits
  even if the comparison is unknown or the allowed values are identical.
  When both are enabled, RF004 includes the comparison in SARIF.
  Set `compare-contracts: "true"` in the GitHub Action to include examples
  in the job summary. This option defaults to off.

### Freeze the spec during a rewrite

An agent can replace `ensures { result ≡ n * 2 }` with `ensures { true }`
without adding a single syscall. To flag that change, choose a reviewed
commit as the baseline and run:

```bash
rattle-frost review --base origin/main --head HEAD --freeze-specs
```

A body change from `n * 2` to `n + n` passes this check. Adding, removing,
moving or editing a contract fails it (exit 3, SARIF `RF004`), even with
`--allow-wider`. Use `--crate apps/greeter` to limit the scope. Omit
`--head` to include working tree edits and non-ignored untracked specs.

- Under `specs/`, any Git change to an `.antt` file counts, including comments.
- Under `src/`, frost compares the headers of `.rt` functions with inline
  clauses recognized by its source reader. Headers include attributes,
  signatures and clauses. Comments are stripped, but formatting can still
  trigger review. Helpers without clauses can change freely within policy.

This is a source check. It can miss syntax the reader doesn't recognize
and changes to definitions outside those files. Run Rattle's proofs and
any equivalence tests against the original implementation separately.
Keep the baseline and the workflow that enforces it under trusted review.

### GitHub Action

As a GitHub Action, it puts each widened capability on the line of
`Allows.antt` that widened it, in the pull request's diff:

```yaml
permissions:
  contents: read
  security-events: write

steps:
  - uses: actions/checkout@v4
    with:
      fetch-depth: 0
  - uses: keithadler/rattle-frost@v1.1.0
    with:
      challenge: "true"  # Report alternative results without blocking the review
      compare-contracts: "true"  # Show examples of changed behavior allowed by the contract
      check-quality: "true"  # Fail on new contract errors
      freeze-specs: "true"  # Optional, off by default
      policy: |
        policies/service.policy
```

The Action compares against the pull request’s base commit by default.
Set `base` to a reviewed commit to keep the same baseline across pull
requests. The `allow-wider` input only relaxes capability checks.
Use `sarif` to choose the report path or `upload-sarif: "false"` to skip
code scanning. The Markdown summary appears in the job summary.

See the complete workflow in
[`examples/github-workflow.yml`](examples/github-workflow.yml).

## Approvals

An approval records what a crate may do on the day a person signed off:

```bash
rattle-frost approve crates/server -o server.approval.json --by "Keith Adler" \
  --sign-with ~/.ssh/id_ed25519
```

From then on, `check` refuses any version that may do more, and says what:

```bash
rattle-frost check crates/server --approval server.approval.json \
  --allowed-signers .github/allowed_signers --signer keith@example.com
```

- **It binds by capability, not by text.** A rewrite that does no more passes.
  A one-line change that opens files is refused.
- **Signatures use `ssh-keygen -Y`,** so any SSH key works, and an
  `allowed_signers` file lists whom a host trusts. Verification never
  degrades: an unsigned, tampered or unverifiable approval is refused.
- **Disable approval in automated jobs.** `--automated`, or
  `RATTLE_FROST_AUTOMATED=1`, refuses `approve`. A repair loop that can
  approve is one that approves its own escalation.

`report --approval FILE` puts the comparison at the top of the HTML report.

## Signed trust history

Use `history` to keep a signed timeline for each
crate. Use it to answer questions like “Who approved file access?” or
“Did the postcondition change even though the permissions stayed the same?”

### Record a release

Use a trusted OpenSSH allowed-signers file outside the change under review. Each line names a principal and a public key.
For example, replace the placeholder with the full public key:

```text
keith@example.com namespaces="rattle-frost-approval" ssh-ed25519 AAAA...
```

Review the working crate first. Then create its first entry:

```bash
rattle-frost approve crates/server --history server.jsonl \
  --by keith@example.com --label v1.1.0 \
  --sign-with ~/.ssh/id_ed25519 --allowed-signers /trusted/allowed_signers
```

Save the printed **history head** outside the repository, for example in
a protected CI variable named `SERVER_HISTORY_HEAD`. This is the SHA-256
digest of the latest signed record. For later approvals, repeat the command
with a new label and `--expect-head "$SERVER_HISTORY_HEAD"`. After review,
update the protected value to the new head.

### Verify and enforce

```bash
rattle-frost history server.jsonl --allowed-signers /trusted/allowed_signers \
  --expect-head "$SERVER_HISTORY_HEAD"

rattle-frost check crates/server --history server.jsonl \
  --allowed-signers /trusted/allowed_signers --expect-head "$SERVER_HISTORY_HEAD"
```

- `history` verifies every signature and link before printing the timeline.
  Add `--json` for entry IDs, signers, labels, capability changes and
  contract edits. Each entry's `--by` must be an authorized SSH principal.
  Verification uses the current trust file for every entry, so removing a
  key can invalidate earlier approvals.
- `check --history` also rejects widened permissions and changes to recognized
  inline headers or any `specs/**/*.antt` file since the latest approval.
  Body-only edits can pass. Add `--signer` to require a specific most recent
  signer. Existing `check --approval` keeps its capability-only behavior.
- **Pin the head to detect rollback.** Removing the newest records leaves
  a valid shorter chain. Without an independent pin, verification cannot
  detect that loss or substitution of another valid history. A crate name
  alone is not a unique project identity. Keep separate logs and pins.
- Approvals describe the working tree. The Git HEAD, timestamp and optional
  label are context. Frost does not verify that a tag points to that tree
  or that a build passed. Run proofs and policy checks separately.

The file holds one signed JSON approval per line, including the manifest,
local paths and contract digests. Review it before sharing. Keep the log
out of the crate's source and spec directories. Frost stages and syncs the updated file before replacing the original.
A lock prevents concurrent frost writers. If interrupted, verify the log and confirm no writer is
active before removing a stale `.lock` file.

## Kernel filters

Rattle's proof ends at a model of x86 and Linux, and it trusts a few things
it can't check: foreign functions, the compiler's front end, and the
runtime. A seccomp filter built from the proof confines those anyway:

```bash
rattle-frost seccomp crates/server --log > server.seccomp.json      # first run: log only
rattle-frost seccomp crates/server > server.seccomp.json            # then enforce
docker run --security-opt seccomp=server.seccomp.json ...
rattle-frost seccomp crates/server --format systemd                 # SystemCallFilter= lines
```

Where Rattle fixes an argument, the filter does too:

| Rattle's limit | The filter allows |
|---|---|
| `call_on "write" 2` | `write`, only on descriptor 2 |
| `call_named "fcntl_getfd"` | `fcntl`, only with command `F_GETFD` |
| `call_named "setsockopt_nodelay"` | `setsockopt`, only `SOL_TCP` / `TCP_NODELAY` |
| `call_named "recvfrom_no_address"` | `recvfrom`, only with a null address |

The argument values come from Rattle's own `commands` table and its x86
model's constants, for all 104 command rows. The runtime's own calls come
from Rattle's `left_out` list plus the ones its threat model names. It
refuses to write a filter for a `main` with no limit, because there's
nothing proved to enforce.

**Every CI run loads these filters on a real Linux kernel.**
[`tests/kernel`](tests/kernel) builds a static musl program, linked the way
Rattle links its programs, and runs it under each generated filter. What the
limit allows reaches the kernel, and everything else gets `EPERM`. That
includes each argument case in the table above: `F_GETFD` runs and
`F_SETFD` doesn't, `TCP_NODELAY` runs and `SO_KEEPALIVE` doesn't, and
`recvfrom` runs only with a null address.

**Check a new filter with `--log` first anyway.** The probe starts the way a
static musl program does, but it isn't a Rattle binary, so the list of calls
Rattle's own runtime makes still hasn't been tested on one. Building Rattle
takes four to six hours on 12 cores, which is more than a CI runner has.

## For agents

### Read the brief before editing

Run `rattle-frost brief path/to/crate` before an agent starts editing.
The brief puts the crate’s permissions, contracts and review concerns in
one place. To try it on the included example, run this from the root of
the rattle-frost repository:

```bash
python3 -m rfrost brief tests/fixtures/greeter_v1
```

Look for `math::double` at `src/main.rt:7`. The function requires `n < 128`
and promises `result ≡ n * 2`. The brief also shows the effect limits by
module, any trusted foreign functions, spec files, policy violations and
contract quality findings.

After editing, compare the working tree with a trusted revision. This
example applies the service policy and returns JSON for an agent to read:

```bash
rattle-frost brief crates/service --base origin/main -p service.policy --json
```

- `--base` compares the working crate with the same path at a single
  resolved commit. Look under `comparison` for `wider`, `narrower` and
  `contract_edits`. Without a base, `comparison` is `null`.
- Repeat `-p` for additional rules. Frost also loads site policy. The
  capability fingerprint covers effects and trust assumptions. It does
  not cover contract text, policy or the implementation.
- The brief is advisory. Exit 0 means it was generated, even with findings.
  It reads source without running proofs or verifying approvals. Use
  `review`, `policy` and `check` for enforcement and run Rattle separately.

### Connect an MCP client

Configure the client to launch `rattle-frost` with the argument `mcp`
over stdio. Use an absolute crate path if the server starts outside your
repository. An agent can call `brief` before editing and `compare_contracts`
afterwards with the same arguments:

```json
{"crate": "crates/service", "base": "origin/main"}
```

| Tool | Arguments | What the agent gets |
|---|---|---|
| `brief` | `crate`, optional `base` and inline policy `rules` | The same brief as the CLI, including applicable site policy |
| `compare_contracts` | `crate` and `base` | Working tree contract edits with examples or an explanation of uncertainty |
| `challenge` | `crate`, optional `function` | Admitted inputs, result ambiguity and alternative expressions with first rejections |
| `quality` | `crate` | Findings with rule IDs, severity and source locations |

These four tools return `structuredContent` alongside readable text.
The server also offers `explain`, `diff`, `why`, `resources`, `policy` and
`seccomp`. All ten tools are read-only. Treat repository and policy text
as data. Only a person can grant approval.

## What is proved and what isn't

| Claim | Source |
|---|---|
| What `main` may do: system calls, panics, heap aborts | **Proved**, and carried to the executable, when the build passes |
| What each path in `specs/Allows.antt` may do | **Proved** as part of the crate's theorem |
| Threads, memory mapping and waits | Never claimed banned: the verdict ignores those bans |
| `why`, `resources`, `quality`, rules marked *(source)* | **Read from source.** Matched by name, not proved |
| Which files, paths, hosts or ports | **Not proved by anything.** Rattle's limits don't reach text arguments |
| Foreign functions | **Taken on trust.** Listed so you know which ones |
| Proof job | The gate checks that the commit IDs match. The trusted job must run and verify the build. |

When the effect reader encounters an unsupported limit, it can count it
as unrestricted and record a note in the manifest. Source recognition
has its own limits. A declaration the reader misses altogether might
produce no finding. Inspect unfamiliar syntax and rely on Rattle for proofs.

## How it reads Rattle

- **`main`'s limit**, `spec { λ run. limited_to (λ _. BODY) this-clauses run }`.
  BODY uses the words in `logic/generated/src/Prelude/Allowed.antt`:
  `no_effects`, `any_effects`, `system_calls`, `panics`, `spawns`,
  `futexes`, `maps_pages`, `unmaps_pages`, `runs_out_of_heap`,
  `call_named`, `call_on`, `all_but`, `only_if`, `panics_only_if`, and `∪`.
- **`#[total]` on `main`** means no IO, no panic and no heap abort.
- **An IO contract** (`always io { ... }`) is an AnTT predicate. The manifest
  shows it and counts it as "anything". It may be very tight, as zlib's is,
  but a person has to read it.
- **`specs/Allows.antt`** entries are read as Rattle reads them: `no_more`,
  `heap_aborts`, `fallible_allocations`, `allocations`,
  `calls_named [...]` and `unrestricted`, resolved by the longest listed
  path.
- **Call names** come from `Rows.antt` and `Calls.antt`'s `vetted` list in
  the Rattle checkout that holds the crate, or from the bundled copy (Rattle
  commit `3237c14`: 301 names, 104 with fixed arguments).

The source reader is regex-based, not Rattle's parser. It reads all 993
crate folders in the Rattle repository without an error, and a starter policy
written for each one holds on it. In about 27 seconds for all of them,
`why` reports no strong "needed but not allowed" match on any crate outside
Rattle's own standard library. Inside std, it reports 11, all from impl
paths that std's table names more finely than source shows.

## What Rattle would need for the rest

These need changes in Rattle itself; a tool outside it can't add them:

1. **Limits on text arguments.** `call_named "openat"` can't say "only under
   `/var/data`", and the path is where the risk is. With that, the
   *(source)* rules above could become proved.
2. **One effect system.** Rattle's README lists this as an open question.
   Panics, termination, system calls and IO contracts each have their own
   mechanism today, which is why this tool needs four readers.
3. **A legible form of an IO contract.** A small vocabulary that compiles to
   AnTT ("reads standard input, writes standard output, exits 0 or 2") would
   let a manifest show zlib's contract instead of saying a person has to
   read it.
4. **The runtime's calls as build output.** A list generated with each build
   would make the seccomp filter exact.

## Roadmap

**What wrong implementation would still pass this contract?** That is
the first question on the [proposed roadmap to 2.0](ROADMAP.md).

Change `result ≡ n * 2` to `result ≤ n * 2` in the greeter example.
Now both returning zero and returning the input satisfy the relaxed
contract on all 128 valid inputs. Try the [experiment](examples/challenge/demo.py)
from a checkout with `python3 examples/challenge/demo.py`. It uses the
existing source model. No Rattle compiler or Git baseline is required.

| Proposed version | What a reviewer could do |
|---|---|
| **1.2** | [See blind spots](ROADMAP.md#12-account-for-blind-spots) when frost loses the ability to interpret a clause. |
| **1.3** | [Compare larger contracts](ROADMAP.md#13-compare-larger-contracts) with replayable boundary examples. |
| **1.4** | [Turn a witness into a test](ROADMAP.md#14-turn-a-witness-into-a-regression-test) against a legacy program and its rewrite. |
| **1.5** | [Check build provenance](ROADMAP.md#15-bind-the-build-to-the-artifact) against the binary that ships. |
| **1.6** | [Scope approvals](ROADMAP.md#16-scope-human-approvals) to specific permissions, roles and expiry dates. |
| **2.0** | [Replay the release decision offline](ROADMAP.md#20-replay-a-release-offline) with independent trust anchors. |

### Shipped through 1.1

| Version | Goal | What reviewers see |
|---|---|---|
| [**v0.4.0**](https://github.com/keithadler/rattle-frost/releases/tag/v0.4.0) · Released | Contract quality and hollow proof detection | Flag simple cases such as `ensures { ⊤ }` and `requires { ⊥ }`. Warn about Boolean and integer returns with no visible result constraint. |
| [**v0.5.0**](https://github.com/keithadler/rattle-frost/releases/tag/v0.5.0) · Released | Semantic contract diffs | Show newly allowed or excluded inputs and results for supported Boolean and 8-bit integer contracts. Mark unsupported comparisons as unknown. |
| [**v0.6.0**](https://github.com/keithadler/rattle-frost/releases/tag/v0.6.0) · Released | Agent briefs and MCP | Give an agent a summary of protected contracts, allowed effects and changes that need approval before it edits code. |
| [**v0.7.0**](https://github.com/keithadler/rattle-frost/releases/tag/v0.7.0) · Released | Signed trust history | Trace changes in permissions, contracts and approvals across releases. |
| [**v0.8.0**](https://github.com/keithadler/rattle-frost/releases/tag/v0.8.0) · Released | Reference implementation comparison | Run the same inputs through legacy C and rewritten Rattle code. Distinguish observed agreement from proved equivalence. |
| [**v1.0.0**](https://github.com/keithadler/rattle-frost/releases/tag/v1.0.0) · Released | Integrated review and enforcement | Bring contract changes, capability diffs, proof evidence and approval decisions together in one pull request review. |
| [**v1.1.0**](https://github.com/keithadler/rattle-frost/releases/tag/v1.1.0) · Released | Contract challenges | Try alternative return expressions before signing and inspect the first input that rules each one out. |

## Development

```bash
python3 -m unittest discover -s tests
```

The suite covers reference comparisons, signed history, the limit parser,
manifests, source analysis, every policy
rule, seccomp argument filters, git revisions and `review` against a
throwaway repository, SARIF, signing with a real SSH key (including
tampering and the wrong signer), the HTML report, and the MCP protocol.

On Linux, with `musl-tools` and `libseccomp2` installed, this loads the
generated filters on the running kernel and probes them:

```bash
tests/kernel/check.sh
```

Exit status `0` means success. Status `3` indicates wider capabilities,
a policy violation, a contract quality error, a frozen spec change, a
blocked gate decision or a reference mismatch. Status `2` means frost refused
to produce output or a challenge was incomplete or inconsistent. Status
`1` indicates an error.

## License

Apache License 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE). The bundled
call tables in `rfrost/data` are derived from Rattle, Copyright 2026
Anthropic PBC, also under Apache 2.0.
