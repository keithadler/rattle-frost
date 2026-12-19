# Copyright 2026 Keith Adler
# SPDX-License-Identifier: Apache-2.0

"""A seccomp profile from main's proved limit.

The proof says which calls the program's own code makes. The kernel can then
hold that boundary while it runs, so a gap in what the proof assumes (a
foreign function, the trusted front end, the runtime) is still confined.

Where Rattle's row fixes arguments, the filter does too: `fcntl_getfd`
becomes fcntl with its command equal to F_GETFD, `call_on "write" 2` becomes
write with its descriptor equal to 2, and `recvfrom_no_address` becomes
recvfrom with a null address.
"""

from __future__ import annotations

from . import core

# Calls the docs name beyond `left_out`'s first group ("calls that its source doesn't show").
DOCUMENTED_RUNTIME = ["mremap", "madvise", "sched_yield", "rt_sigreturn", "exit_group",
                      "set_robust_list", "rseq", "set_tid_address", "arch_prctl", "sigaltstack",
                      "rt_sigprocmask", "clone3", "brk", "mprotect", "gettid", "tgkill", "getpid",
                      "clock_gettime", "prlimit64"]

# Rows that fix an argument by a null pointer rather than a command.
NULL_ARGS = {"recvfrom_no_address": [4, 5], "accept4_no_address": [1, 2]}


class Refused(Exception):
    pass


def runtime_calls(rows: dict) -> tuple[list[str], str]:
    found = rows.get("__runtime__", {}).get("calls", [])
    source = "Calls.antt left_out" if found else "built-in list"
    calls = sorted(set(found) | set(DOCUMENTED_RUNTIME))
    return calls, source + " + THREAT_MODEL_DETAILS.md"


def build(manifest: dict, rows: dict, log: bool = False) -> dict:
    prog = manifest["program"]
    if prog["kind"] == "library":
        raise Refused("a library has no program to confine")
    atoms = set(prog["atoms"])
    if {f"sys:{r}" for r in core.call_rows(rows)} <= atoms:
        raise Refused("main may make any system call, so there's nothing proved to enforce. "
                      "Add a limit to main, or an IO contract this tool can read.")

    whole: set[str] = set()           # calls allowed with any arguments
    rules: list[dict] = []            # calls allowed with fixed arguments
    widened: list[str] = []

    def fixed(linux: str, args: list[tuple[int, int]]):
        rules.append({"names": [linux], "action": "SCMP_ACT_ALLOW",
                      "args": [{"index": i, "value": v, "op": "SCMP_CMP_EQ"} for i, v in args]})

    for atom in sorted(a for a in atoms if a.startswith("sys:")):
        row = atom[4:]
        fd = None
        if "@" in row:
            row, fd = row.split("@")
        info = rows.get(row, {})
        linux = info.get("linux", row)
        if fd is not None:
            fixed(linux, [(0, int(fd))])
        elif "command" in info:
            cmd = info["command"]
            fixed(linux, [(cmd["index"] + k, v) for k, v in enumerate(cmd["values"])])
        elif row in NULL_ARGS:
            fixed(linux, [(i, 0) for i in NULL_ARGS[row]])
        else:
            if linux != row:
                widened.append(f"{row} allows all of {linux}: no argument rule is known for it")
            whole.add(linux)
    if "panic" in atoms:
        fixed("write", [(0, 2)])
        whole.add("pwritev2")
    runtime, runtime_source = runtime_calls(rows)
    # A fixed-argument rule is pointless next to the same call allowed whole.
    rules = [r for r in rules if r["names"][0] not in whole]
    seen, unique = set(), []
    for r in rules:
        key = repr(r)
        if key not in seen:
            seen.add(key)
            unique.append(r)
    return {
        "defaultAction": "SCMP_ACT_LOG" if log else "SCMP_ACT_ERRNO",
        "defaultErrnoRet": 1,
        "architectures": ["SCMP_ARCH_X86_64"],
        "syscalls": [{"names": sorted(set(runtime) | whole), "action": "SCMP_ACT_ALLOW"}] + unique,
        "comment": {
            "generated_by": f"rattle-frost {core.VERSION}",
            "crate": manifest["crate"], "commit": manifest.get("commit"),
            "fingerprint": manifest["fingerprint"],
            "from": f"main's proved limit: {prog.get('source')}",
            "runtime": f"{len(runtime)} calls the hosted runtime makes outside any limit, from {runtime_source}. "
                       "Not checked against a real binary: run with --log first.",
            "widened": widened,
            "use": "docker run --security-opt seccomp=PROFILE.json ...",
        },
    }


def systemd(profile: dict) -> str:
    """SystemCallFilter= lines. systemd can't compare arguments, so fixed rules allow the whole call."""
    names = set(profile["syscalls"][0]["names"])
    loose = sorted({r["names"][0] for r in profile["syscalls"][1:]} - names)
    lines = [f"# rattle-frost {core.VERSION}: {profile['comment']['crate']} "
             f"({profile['comment']['fingerprint']})",
             "SystemCallArchitectures=native",
             "SystemCallFilter=" + " ".join(sorted(names | set(loose))),
             "SystemCallErrorNumber=EPERM"]
    if loose:
        lines.insert(1, "# systemd can't compare arguments; these are allowed whole: " + ", ".join(loose))
    return "\n".join(lines) + "\n"
