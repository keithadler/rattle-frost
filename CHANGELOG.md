# Changelog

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
