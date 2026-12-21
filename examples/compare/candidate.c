// Copyright 2026 Keith Adler
// SPDX-License-Identifier: Apache-2.0
// Deliberate bug: the string API drops bytes at and after a NUL.
#include <stdio.h>

int main(int argc, char **argv) {
    (void)argv;
    if (argc != 1) {
        fputs("unexpected argument\n", stderr);
        return 2;
    }
    char line[256];
    while (fgets(line, sizeof line, stdin))
        if (fputs(line, stdout) == EOF) return 1;
    return ferror(stdin) || fflush(stdout) == EOF;
}
