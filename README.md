# rattle-frost

A [frost](https://github.com/keithadler/frost)-style review layer for
[Rattle](https://github.com/anthropics/rattle), Anthropic's verified
Rust-like language.

Rattle proves what a program does, down to the x86 bytes. It can also prove
which system calls the code makes. But those limits are written as AnTT
lambda terms spread across `spec` clauses and `specs/Allows.antt`, and
nothing compares one version's limits with the next. If an AI regenerates
both the code and its limits, a widened permission still comes out "proved".

This prototype reads the limits those proofs cover and does four frost
things with them:

| Command | What it does |
|---|---|
| `explain CRATE` | Prints a manifest in plain English: what `main` may do (proved, and carried to the executable), what each path in the crate's table may do, and what the table doesn't cover (foreign and async functions, and functions with IO contracts). |
| `diff OLD NEW` | Compares two versions by what they may do, at `main` and at each path of the table. Exits 3 if the new version may do more. |
| `approve CRATE -o FILE --by NAME` / `check CRATE --approval FILE` | Records what a crate may do today, then refuses any later version that may do more. An unattended run (`--automated` or `RATTLE_FROST_AUTOMATED=1`) can't approve its own capabilities. |
| `seccomp CRATE [--log]` | Turns `main`'s proved limit into a Docker/OCI seccomp profile, with an argument filter where the limit fixes a descriptor (`call_on "write" 2` becomes "write, only to fd 2"). It refuses when `main` has no limit, because there's nothing proved to enforce. |

Python 3.10+, standard library only. It reads source and never runs Rattle.

## Example

Rattle's own `tests/programs/allowing/logs`:

```text
PROGRAM (src/main.rt:10): proved of main, and carried to the executable
  limit: call_on "write" 2
  It may:
  - write to open descriptors (...): write on descriptor 2 (standard error)
  - start threads
  - map and remap memory pages
  - unmap memory pages
  - wait for and wake threads
  It never does these, and that is proved:
  - panic (print a message to standard error and exit)
  - abort when the heap runs out
```

Rattle's `tests/programs/allowing/system`, after adding `"openat", "unlinkat"`
to the `greeting` module's allowance:

```text
$ rattle-frost diff system system-edited
WIDER: the new version may also
  + greeting: create, change or delete files: unlinkat
  + greeting: open files: openat
$ echo $?
3
```

The module that should only send "hello" over a socket can now open and
delete files, and the build still passes, because the new limit is proved
too. This catches that. Comparing on `main` alone wouldn't: `main` there is
`#[unconfined]`, so it reads "anything" both before and after.

## How it reads a limit

Every reading is an upper bound. A word, call name or form it can't read
counts as "anything", never as "nothing", and the manifest says so.

- **`main`'s `spec { λ run. limited_to (λ _. BODY) this-clauses run }`.**
  BODY uses the words from `logic/generated/src/Prelude/Allowed.antt`:
  `no_effects`, `any_effects`, `system_calls`, `panics`, `spawns`,
  `futexes`, `maps_pages`, `unmaps_pages`, `runs_out_of_heap`,
  `call_named`, `call_on`, `all_but`, `only_if`, `panics_only_if` and `∪`.
- **The program's verdict covers system calls, panics and the heap's abort
  only.** Rattle's threat model says it ignores bans on mapping, spawning
  and waiting, so the manifest always lists those as possible.
- **`#[total]` on `main`** means no IO, no panic and no heap abort.
- **An IO contract on `main`** (`always io { ... }`) is an AnTT predicate.
  This tool prints it and counts it as "anything". It may be very tight
  (zlib's is), but a person has to read it.
- **`specs/Allows.antt`** entries map to Rattle's allowances: `no_more`,
  `heap_aborts`, `fallible_allocations`, `allocations`, `calls_named [...]`
  and `unrestricted`. As in Rattle, the longest listed path decides, and a
  function under no listed path may do anything.
- **Call names** come from `Rows.antt` and the `vetted` list in `Calls.antt`
  of the Rattle checkout that holds the crate, or from the bundled
  `rows.json` (Rattle commit `3237c14`, 301 names).

## What it can't tell you

- **Which files, paths, hosts or ports.** Rattle's limits fix only a call's
  name and its number arguments. "Open files" means any file.
- **The runtime's own calls** (memory, threads, startup, exit) are outside
  every limit.
- **Foreign functions** are taken at their word. They're listed so you
  know which ones.
- **Whether the build passed.** A limit is proved only when the crate's
  proofs check. Run this after a passing build, never instead of one.
- **The source reader is regex-based,** not Rattle's parser. It reads every
  one of the ~990 crate folders in the Rattle repo without an error, but a
  new syntax form could slip past it. Anything it can't read counts as
  "anything", so the error is always toward a louder manifest.

## The seccomp profile is a starting point

The profile allows the calls `main`'s limit names, plus a list of calls the
hosted runtime makes outside any limit (`RUNTIME_BASELINE`). That list comes
from Rattle's threat model and a static musl startup. **It hasn't been
checked against a real Rattle binary**: run it with `--log` first, read the
audit log, then switch to the enforcing default.

Where a Rattle row is one command of a call, such as `fcntl_getfd`, the
profile allows the whole call (`fcntl`) and lists that in
`comment.widened`. Narrowing those with argument filters is the next step.

## What Rattle would need for the rest

These are proposals for Rattle, not something a tool outside it can add:

1. **Limits on text arguments.** `call_named "openat"` can't say "only under
   `/var/data`". The path is a C string in the model, and nothing in the
   limit language reaches it. Frost's file and host rules need that.
2. **One effect system.** Rattle's README lists this as an open question.
   Panics, termination, system calls and IO contracts each have their own
   mechanism today, which is why this tool needs four readers.
3. **A legible form of an IO contract.** zlib's `OnCourse` predicate is
   exact and unreadable. A small vocabulary that compiles to AnTT ("reads
   standard input, writes standard output, exits 0 or 2") would let this
   manifest show it instead of saying "a person has to read it".
4. **The runtime's calls as data.** A list of the runtime's own calls,
   generated with the build, would make the seccomp profile exact.

## Tests

```bash
python3 -m unittest discover -s tests
```

22 tests on small synthetic crates in `tests/fixtures`. They cover the
limit parser, manifests, diff, approvals and seccomp.

## License

MIT. `rows.json` is a list of call names extracted from Rattle, which is
Apache-2.0; see `NOTICE`.
