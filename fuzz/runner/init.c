// SPDX-License-Identifier: MPL-2.0
// PID 1 of the fuzzing initramfs.
//
// Runs every executable listed in /fuzz/list (one name per line, relative to
// /fuzz/bin) in its own process group with a per-program timeout, and prints
// machine-readable markers to the console:
//
//   @@AF BOOT
//   @@AF START <name>
//   @@AF END <name> exit=<code> | signal=<sig> | timeout
//   @@AF DONE
//
// The host side (fuzz/runner/qemu.py) parses these markers together with the
// kernel log ("Uncaught panic", "Oops!") to attribute crashes to programs.
// Build: gcc -static -O2 -o init init.c
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/reboot.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#ifndef PROG_TIMEOUT_SEC
#define PROG_TIMEOUT_SEC 10
#endif

static void say(const char *fmt, ...) {
    char buf[512];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(buf, sizeof(buf) - 1, fmt, ap);
    va_end(ap);
    if (n < 0) return;
    if (n > (int)sizeof(buf) - 2) n = sizeof(buf) - 2;
    buf[n++] = '\n';
    // Write directly so markers are never stuck in a stdio buffer when the
    // kernel dies right after.
    ssize_t off = 0;
    while (off < n) {
        ssize_t w = write(STDOUT_FILENO, buf + off, n - off);
        if (w <= 0) break;
        off += w;
    }
}

static double now(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec + ts.tv_nsec / 1e9;
}

static void setup_fs(void) {
    // Best-effort filesystem mounts matching Asterinas's standard initramfs.
    mkdir("/proc", 0755);
    mkdir("/dev", 0755);
    mkdir("/tmp", 01777);
    mkdir("/sys", 0755);
    mount("sysfs", "/sys", "sysfs", 0, NULL);
    mount("proc", "/proc", "proc", 0, NULL);
    mkdir("/sys/fs", 0755);
    mkdir("/sys/fs/cgroup", 0755);
    mount("cgroup2", "/sys/fs/cgroup", "cgroup2", 0, NULL);
    mkdir("/sys/kernel", 0755);
    mkdir("/sys/kernel/config", 0755);
    mount("configfs", "/sys/kernel/config", "configfs", 0, NULL);
    mount("devtmpfs", "/dev", "devtmpfs", 0, NULL);
    mkdir("/dev/pts", 0755);
    mkdir("/dev/shm", 01777);
    mount("tmpfs", "/dev/shm", "tmpfs", 0, NULL);
    chmod("/dev/shm", 01777);
    mount("devpts", "/dev/pts", "devpts", 0, NULL);
    chmod("/dev/pts/ptmx", 0666);
    if (symlink("pts/ptmx", "/dev/ptmx") != 0) {}
    mount("tmpfs", "/tmp", "tmpfs", 0, NULL);
    chmod("/tmp", 01777);
}

static void run_one(const char *name, int timeout) {
    char path[512];
    snprintf(path, sizeof(path), "/fuzz/bin/%s", name);
    say("@@AF START %s", name);
    double t0 = now();
    pid_t pid = fork();
    if (pid < 0) {
        say("@@AF END %s error=fork:%d", name, errno);
        return;
    }
    if (pid == 0) {
        setpgid(0, 0);
        // Each program gets a fresh scratch directory as cwd.
        char dir[512];
        snprintf(dir, sizeof(dir), "/tmp/%s", name);
        mkdir(dir, 0777);
        if (chdir(dir) != 0 && chdir("/tmp") != 0) {}
        char *argv[] = {path, NULL};
        char *envp[] = {"PATH=/fuzz/bin", NULL};
        execve(path, argv, envp);
        _exit(127);
    }
    setpgid(pid, pid);
    int status = 0;
    for (;;) {
        pid_t r = waitpid(pid, &status, WNOHANG);
        if (r == pid) break;
        if (r < 0 && errno != EINTR) {
            say("@@AF END %s error=waitpid:%d", name, errno);
            return;
        }
        if (now() - t0 > timeout) {
            kill(-pid, SIGKILL);
            kill(pid, SIGKILL);
            waitpid(pid, &status, 0);
            say("@@AF END %s timeout ms=%d", name, (int)((now() - t0) * 1000));
            goto reap;
        }
        usleep(20 * 1000);
    }
    if (WIFEXITED(status))
        say("@@AF END %s exit=%d ms=%d", name, WEXITSTATUS(status), (int)((now() - t0) * 1000));
    else if (WIFSIGNALED(status))
        say("@@AF END %s signal=%d ms=%d", name, WTERMSIG(status), (int)((now() - t0) * 1000));
    else
        say("@@AF END %s status=%d", name, status);
reap:
    // Kill leftovers of the program's process group and reap orphans.
    kill(-pid, SIGKILL);
    while (waitpid(-1, &status, WNOHANG) > 0) {
    }
}

int main(void) {
    setup_fs();
    say("@@AF BOOT");
    int timeout = PROG_TIMEOUT_SEC;
    const char *t = getenv("AF_TIMEOUT");
    if (t && atoi(t) > 0) timeout = atoi(t);

    FILE *list = fopen("/fuzz/list", "r");
    if (!list) {
        say("@@AF FATAL no /fuzz/list errno=%d", errno);
    } else {
        char line[256];
        while (fgets(line, sizeof(line), list)) {
            line[strcspn(line, "\r\n")] = 0;
            if (line[0] && line[0] != '#') run_one(line, timeout);
        }
        fclose(list);
    }
    say("@@AF DONE");
    sync();
    reboot(RB_POWER_OFF);
    // If poweroff is not supported, idle; the host kills QEMU after DONE.
    for (;;) pause();
}
