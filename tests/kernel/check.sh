#!/usr/bin/env bash
# Copyright 2026 Keith Adler
# SPDX-License-Identifier: Apache-2.0
#
# Loads rattle-frost's generated filters on a real Linux kernel and checks that
# each one allows exactly what its proved limit says, and refuses the rest.
set -uo pipefail
cd "$(dirname "$0")"
root=../..
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

musl-gcc -static -O1 -o "$work/probe" probe.c || exit 1
python3 "$root/rattle_frost.py" seccomp "$root/tests/fixtures/stderr_only" > "$work/stderr.json" || exit 1
python3 "$root/rattle_frost.py" seccomp "$root/tests/fixtures/commands" > "$work/commands.json" || exit 1
# The probe answers on standard output, so this profile gets it too, by descriptor.
python3 - "$work/commands.json" <<'PY'
import json, sys
p = json.load(open(sys.argv[1]))
p["syscalls"].append({"names": ["write"], "action": "SCMP_ACT_ALLOW",
                      "args": [{"index": 0, "value": 1, "op": "SCMP_CMP_EQ"}]})
json.dump(p, open(sys.argv[1], "w"))
PY

fail=0
expect() {  # PROFILE MODE WANT
  local got
  got=$(python3 run_confined.py "$work/$1.json" "$work/probe" "$2" 2>&1)
  got=${got//$'\n'/ }
  if [ "$got" = "$3" ]; then echo "pass  $1 $2: $got"; else echo "FAIL  $1 $2: wanted '$3', got '$got'"; fail=1; fi
}
expect_status() {  # PROFILE MODE WANT_STATUS
  python3 run_confined.py "$work/$1.json" "$work/probe" "$2" >/dev/null 2>&1
  local s=$?
  if [ "$s" = "$3" ]; then echo "pass  $1 $2: exit $s"; else echo "FAIL  $1 $2: wanted exit $3, got $s"; fail=1; fi
}

echo "stderr_only: limit call_on \"write\" 2"
expect_status stderr write2 0          # standard error: allowed
expect_status stderr write1 11         # standard output: refused with EPERM

echo "commands: fcntl_getfd, setsockopt_nodelay, recvfrom_no_address, panics"
expect commands start ok               # a static musl program starts under the filter
expect commands fcntl_getfd ok         # F_GETFD: allowed
expect commands fcntl_setfd EPERM      # F_SETFD: refused
expect commands nodelay ran            # SOL_TCP / TCP_NODELAY: allowed (EBADF from the kernel)
expect commands keepalive EPERM        # SOL_SOCKET / SO_KEEPALIVE: refused
expect commands recv_null ran          # recvfrom with a null address: allowed
expect commands recv_addr EPERM        # recvfrom with an address: refused
expect commands socket EPERM           # socket isn't in the limit
expect commands openat EPERM           # nor is openat
expect_status commands write2 0        # a panic's message to standard error

exit $fail
