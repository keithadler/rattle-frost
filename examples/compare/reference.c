// Copyright 2026 Keith Adler
// SPDX-License-Identifier: Apache-2.0
// Echo raw bytes, rejecting command-line arguments.
#include <stdio.h>

int main(int argc, char **argv) {
    (void)argv;
    if (argc != 1) {
        fputs("unexpected argument\n", stderr);
        return 2;
    }
    int ch;
    while ((ch = getchar()) != EOF)
        if (putchar(ch) == EOF) return 1;
    return ferror(stdin) || fflush(stdout) == EOF;
}
