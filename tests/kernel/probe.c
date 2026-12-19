// Copyright 2026 Keith Adler
// SPDX-License-Identifier: Apache-2.0
//
// Makes one system call, named by argv[1], and says what happened: "ok" if it
// succeeded, "EPERM" if the filter refused it, "ran" if the kernel ran it and
// failed for another reason (so the filter let it through).
// Built static against musl, as Rattle links its programs, so its own startup
// makes only the calls a static musl binary's would.

#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static void say(const char *word) { write(1, word, strlen(word)); }

static int report(long r) {
    int e = errno;
    if (r >= 0) say("ok\n");
    else if (e == EPERM) say("EPERM\n");
    else say("ran\n");
    return 0;
}

int main(int argc, char **argv) {
    if (argc < 2) return 2;
    const char *m = argv[1];
    int one = 1;
    char buf[1];
    struct sockaddr_in addr;
    socklen_t len = sizeof addr;
    if (!strcmp(m, "start")) { say("ok\n"); return 0; }
    // Modes that test write itself answer through the exit status.
    if (!strcmp(m, "write2")) return write(2, "x\n", 2) == 2 ? 0 : 10;
    if (!strcmp(m, "write1")) return write(1, "x\n", 2) == 2 ? 0 : (errno == EPERM ? 11 : 12);
    if (!strcmp(m, "openat")) return report(openat(AT_FDCWD, "/etc/hostname", O_RDONLY));
    if (!strcmp(m, "fcntl_getfd")) return report(fcntl(0, F_GETFD));
    if (!strcmp(m, "fcntl_setfd")) return report(fcntl(0, F_SETFD, 0));
    if (!strcmp(m, "nodelay")) return report(setsockopt(-1, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one));
    if (!strcmp(m, "keepalive")) return report(setsockopt(-1, SOL_SOCKET, SO_KEEPALIVE, &one, sizeof one));
    if (!strcmp(m, "recv_null")) return report(recvfrom(-1, buf, 1, 0, NULL, NULL));
    if (!strcmp(m, "recv_addr")) return report(recvfrom(-1, buf, 1, 0, (struct sockaddr *)&addr, &len));
    if (!strcmp(m, "socket")) return report(socket(AF_INET, SOCK_STREAM, 0));
    return 3;
}
