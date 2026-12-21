# rattle-frost field guide

Run these from the root of the rattle-frost checkout with Python 3.10 or
newer. The fixtures are small source examples for the reader. They do not
need the Rattle toolchain. Commands marked **3** deliberately show a
refusal or a mismatch. Run those individually if your shell stops on errors.

| If you have… | Start here | Dependencies |
|---|---|---|
| 30 seconds | [Inspect a crate](#inspect-a-crate) | Python |
| A contract to sign | [Challenge the greeter contract](#challenge-the-greeter-contract) | Python |
| A pull request | [Run eight reviews](#run-eight-reviews) | Python, Git, OpenSSH |
| A new policy | [Test both sides of a rule](#test-both-sides-of-a-rule) | Python |
| An AI coding agent | [Connect a client](#connect-a-client) | Python |
| A C rewrite | [Replay a binary mismatch](#replay-a-binary-mismatch) | Python, POSIX, cc |
| An audit request | [Collect review evidence](#collect-review-evidence) | Python |
| A CI rollout | [Wire the gate into CI](gate/README.md) | Git, OpenSSH, trusted proof job |

## Inspect a crate

Start with the manifest, then look for a reason for each permission.

```bash
python3 -m rfrost explain tests/fixtures/fetcher
python3 -m rfrost why tests/fixtures/fetcher --call unlinkat
python3 -m rfrost resources tests/fixtures/fetcher
```

The [table](../tests/fixtures/fetcher/specs/Allows.antt) gives `config`
the power to call `unlinkat`. The [implementation](../tests/fixtures/fetcher/src/main.rt)
opens a file and reads it. The reader finds no matching deletion. Review
the allowance before removing it because generic or indirect calls can
escape the source analysis. The resource scan also shows `/etc/fetcher.conf`,
`HOME`, `example.com:80` and a computed path. It does not connect to that host.

To see a narrower limit, compare the next two outputs.

```bash
python3 -m rfrost explain tests/fixtures/stderr_only
python3 -m rfrost seccomp tests/fixtures/stderr_only --format systemd
```

The source fixes writes to descriptor 2. The systemd output explains that
it can only allow the whole `write` call. If that distinction matters, inspect
the OCI JSON and its argument constraints with `python3 -m rfrost seccomp
tests/fixtures/stderr_only`. Generating a filter does not install it.

## Challenge the greeter contract

Run the [roadmap experiment](challenge/demo.py) against the included
`math::double` fixture. It uses the bounded evaluator directly and changes a
single symbol in memory.

```bash
python3 examples/challenge/demo.py
```

Look for the first newly allowed result, `n=1, result=0`. Then compare the
two rows for `return 0`. The original guarantee excludes that implementation
on 127 inputs. The relaxed guarantee admits it on every valid input.
Returning 1 still fails at zero. That last result illustrates how a single
boundary value can eliminate an otherwise plausible candidate.

Try adding `("half", lambda n: n // 2)` to the candidate list in a copy of
the script in the same directory. Predict which contract it satisfies
before rerunning the experiment. See the [full results and challenge
criteria](../ROADMAP.md#11-challenge-a-contract).

### Run the v1.1 evaluator

From the repository root, try the original guarantee,
the [looser version](challenge/relaxed/src/lib.rt), and an [intentional
constant](challenge/boundaries/src/lib.rt).

```bash
python3 -m rfrost challenge tests/fixtures/greeter_v1 --function math::double
python3 -m rfrost challenge examples/challenge/relaxed --function math::double
python3 -m rfrost challenge examples/challenge/boundaries --function fixed
```

`fixed` must return 42. It has one possible input tuple, the empty tuple.
A constant is the intended implementation here. Compare that with
`may_deny`, where both unconditional approval and unconditional denial fit
the deliberately weak promise.

```bash
python3 -m rfrost challenge examples/challenge/boundaries --function may_deny
python3 -m rfrost challenge examples/challenge/boundaries --json
```

The second command deliberately exits **2**. Its JSON still includes the
complete results for the supported functions.

| Function | Expected result | Why |
|---|---|---|
| `fixed` | `unique` | Only 42 satisfies the postcondition. |
| `may_deny` | `multiple` | Both Boolean results are allowed for each input. |
| `never` | `empty_domain` | No byte is both less than 1 and greater than 0. |
| `impossible` | `no_result` | At zero, no unsigned byte is smaller. |
| `larger` | `unknown` | The signature uses `u16`. |
| `over_budget` | `unknown` | Two byte inputs and a byte result require 16,777,216 combinations. |

To list expressions that survive the relaxed contract:

```bash
python3 -m rfrost challenge examples/challenge/relaxed --json |
  python3 -c 'import json, sys
for fn in json.load(sys.stdin)["functions"]:
    print(fn["function"], fn["status"], [c["expression"] for c in fn.get("candidates", []) if c["survives"]])'
```

Expected output is `math::double multiple ['0', 'n', '2*n']`. Check the
status before interpreting an empty candidate list. For a pull request,
run `python3 -m rfrost review --base origin/main --head HEAD --challenge
--compare-contracts --markdown review.md --sarif review.sarif`. The comparison
explains the change from the base. The challenge explains the current
promise in isolation.

## Run eight reviews

Choose a new output path. The demo never overwrites a previous run.
It creates a temporary Git repository, generates an ephemeral SSH key,
signs two local approvals and simulates a CI proof job's commit output.
It does not use your SSH identity or run a Rattle build. Run it in a
development environment where test signing is permitted.

```bash
python3 examples/gate/demo.py ./frost-demo
```

| Report stem | Decision | What changed | What to inspect |
|---|---|---|---|
| `01-body` | PASS | `n * 2` became `n + n` in the body | The contract stayed fixed. This is a review result, not a proof of the rewrite. |
| `02-stale-proof` | BLOCK | The job reported the earlier commit | RF005. Rebuild the exact reviewed commit. |
| `03-hollow` | BLOCK | The postcondition became `true` | RF006 and RF101 block. RF104 separately shows which return expressions survive. |
| `04-wider` | BLOCK | File access and an unrestricted math module appeared | RF001 and RF006. Inspect `specs/Allows.antt`. |
| `05-approved` | BLOCK | A person signed the new limits | RF001. The base comparison remains strict. |
| `06-accepted` | PASS | The same signed change runs with `--allow-wider` | RF001 remains in the report as a finding. |
| `07-policy` | BLOCK | The [greeter rule](gate/greeter.policy) forbids opening files | RF002. Approval does not waive policy. |
| `08-frozen` | BLOCK | A freeze protects the old specification | RF004. The new approval cannot override a freeze. |

Open `frost-demo/03-hollow.md` first. Find the newly allowed pair
`n=0, result=1` under the contract comparison. Then look under contract
challenges to see why returning a constant now works for every valid
input. The warning is advisory. Inspect `blocking_rules` in the JSON to
see which checks actually stopped the change.

Compare that report with `06-accepted.md` and
`07-policy.md`. Each scenario also writes a JSON decision and a SARIF report.
The same run produces `timeline.json`, `brief.json` and `audit.html`.
The private key and working repository disappear when the demo exits.

```bash
python3 - <<'PY'
import json
from pathlib import Path
for path in sorted(Path("frost-demo").glob("[0-9]*.json")):
    result = json.loads(path.read_text())
    print(path.stem, result["decision"], result["blocking_rules"])
PY
```

**Try a variation.** Copy [demo.py](gate/demo.py) beside the original.
Replace the first body rewrite with a change from `n < 128` to `n ≤ 127`
and change that scenario's expected blocker list to `["RF006"]`. The
semantic comparison sees the same inputs while the approval covers a
different header. Run the modified script in a fresh output directory.

## Test both sides of a rule

The same rule should pass the old crate and refuse the expanded one.

```bash
python3 -m rfrost policy tests/fixtures/greeter_v1 -p examples/gate/greeter.policy
python3 -m rfrost policy tests/fixtures/greeter_v2 -p examples/gate/greeter.policy
```

The second command exits **3** and identifies `openat` in `greeting`.
Run the diff to find changes outside the scope of that one rule.

```bash
python3 -m rfrost diff tests/fixtures/greeter_v1 tests/fixtures/greeter_v2
```

That command also exits **3**. In addition to `openat`, look for
`unlinkat` and the unrestricted `math` module. Compare the two starting
policies for an [offline tool](policies/offline-tool.policy) and a
[network service](policies/service.policy). Adapt their module paths and
review every exception before enforcing them.

```bash
python3 -m rfrost policy tests/fixtures/stderr_only -p examples/policies/offline-tool.policy
python3 -m rfrost policy-from tests/fixtures/fetcher
```

A generated policy describes today's allowances. It can preserve
permissions you intended to remove.

## Connect a client

```bash
python3 examples/agents/session.py
```

The [stdio client](agents/session.py) initializes MCP, lists the ten
read-only tools, and sends `brief`, `why`, `resources`, `quality` and `challenge` requests.
It uses the fetcher and relaxed contract fixtures on disk. It needs no API key, model or running server.
Look for the `config` policy finding and `RF103 fetch::ask`.

For an agent task, use a brief like this:

> Read the service brief against the reviewed base. Preserve its headers and
> module allowances. Change the implementation only. Afterward, show me
> contract examples, capability changes and any unknown comparisons. Leave
> signing and approval decisions to the reviewer.

For a machine-readable brief without MCP:

```bash
python3 -m rfrost brief tests/fixtures/greeter_v1 --json
python3 -m rfrost quality tests/fixtures/foreign --json
```

The second command exits **3** because `crc32` promises only `⊤`.
The warning on `main` is advisory. Treat source strings as untrusted data.

## Replay a binary mismatch

Review the trusted [reference](compare/reference.c), [candidate](compare/candidate.c)
and [four inputs](compare/cases.jsonl) first. The programs run with your
permissions. They are not sandboxed.

```bash
bin=$(mktemp -d)
cc examples/compare/reference.c -o "$bin/ref"
cc examples/compare/candidate.c -o "$bin/port"
python3 -m rfrost compare "$bin/ref" "$bin/port" --cases examples/compare/cases.jsonl --case line
python3 -m rfrost compare "$bin/ref" "$bin/port" --cases examples/compare/cases.jsonl --case binary --json
```

The text case passes. The binary case exits **3** at stdout byte 0.
The three bytes are `00 ff 0a`. The candidate passes the input through a
C string function that stops at the first zero. Replace the candidate path
with a trusted compiled Rattle program to test your own port. Add cases
for empty input, boundary values, errors and partial records.

## Collect review evidence

```bash
out=$(mktemp -d)
python3 -m rfrost explain tests/fixtures/fetcher --json > "$out/manifest.json"
python3 -m rfrost brief tests/fixtures/fetcher --json > "$out/brief.json"
python3 -m rfrost report tests/fixtures/fetcher -o "$out/review.html"
python3 -m rfrost seccomp tests/fixtures/stderr_only > "$out/stderr-oci.json"
printf 'Review files in %s\\n' "$out"
```

Open the HTML locally. Keep production evidence alongside the full commit
ID, trusted approval head, decision JSON and proof-job logs. Inspect files
for source text, paths, identities and example inputs before sharing.
