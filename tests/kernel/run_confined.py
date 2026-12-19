# Copyright 2026 Keith Adler
# SPDX-License-Identifier: Apache-2.0
"""Run a program under a rattle-frost seccomp profile, with libseccomp through ctypes.

    python3 run_confined.py PROFILE.json PROGRAM [ARGS...]

It loads the profile as written, adds `execve` so that it can start PROGRAM,
and replaces itself with PROGRAM. Linux only.
"""

import ctypes
import ctypes.util
import json
import os
import sys

ALLOW, LOG = 0x7FFF0000, 0x7FFC0000
CMP = {"SCMP_CMP_NE": 1, "SCMP_CMP_LT": 2, "SCMP_CMP_LE": 3, "SCMP_CMP_EQ": 4,
       "SCMP_CMP_GE": 5, "SCMP_CMP_GT": 6, "SCMP_CMP_MASKED_EQ": 7}


class ArgCmp(ctypes.Structure):
    _fields_ = [("arg", ctypes.c_uint), ("op", ctypes.c_int),
                ("datum_a", ctypes.c_uint64), ("datum_b", ctypes.c_uint64)]


def errno_action(n: int) -> int:
    return 0x00050000 | (n & 0xFFFF)


def main() -> None:
    profile = json.load(open(sys.argv[1]))
    lib = ctypes.CDLL(ctypes.util.find_library("seccomp") or "libseccomp.so.2", use_errno=True)
    lib.seccomp_init.restype = ctypes.c_void_p
    lib.seccomp_init.argtypes = [ctypes.c_uint32]
    lib.seccomp_syscall_resolve_name.argtypes = [ctypes.c_char_p]
    lib.seccomp_rule_add_array.argtypes = [ctypes.c_void_p, ctypes.c_uint32, ctypes.c_int,
                                           ctypes.c_uint, ctypes.POINTER(ArgCmp)]
    lib.seccomp_load.argtypes = [ctypes.c_void_p]
    default = profile["defaultAction"]
    action = LOG if default == "SCMP_ACT_LOG" else errno_action(profile.get("defaultErrnoRet", 1))
    ctx = lib.seccomp_init(action)
    if not ctx:
        sys.exit("seccomp_init failed")
    rules = profile["syscalls"] + [{"names": ["execve"], "action": "SCMP_ACT_ALLOW"}]
    for rule in rules:
        for name in rule["names"]:
            nr = lib.seccomp_syscall_resolve_name(name.encode())
            if nr < 0:
                print(f"run_confined: no call named {name} on this machine; skipped", file=sys.stderr)
                continue
            args = rule.get("args", [])
            arr = (ArgCmp * max(1, len(args)))(*[ArgCmp(a["index"], CMP[a["op"]], a["value"],
                                                         a.get("valueTwo", 0)) for a in args])
            rc = lib.seccomp_rule_add_array(ctx, ALLOW, nr, len(args), arr)
            if rc < 0:
                sys.exit(f"seccomp_rule_add_array({name}) failed: {os.strerror(-rc)}")
    rc = lib.seccomp_load(ctx)
    if rc < 0:
        sys.exit(f"seccomp_load failed: {os.strerror(-rc)}")
    os.execv(sys.argv[2], sys.argv[2:])


if __name__ == "__main__":
    main()
