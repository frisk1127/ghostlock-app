/*
 * OW19W2 POC front-end for LSPrivilege.
 *
 * The upstream app launches `liblsprivilege.so --lsprivilege-app-call ...`
 * with the PRIV1 profile blob on stdin and status records on stdout.
 * The stock C++ userspace core is arm64/API 35 only and cannot run on the
 * OPPO Watch OW19W2 (Android 8.1, kernel 3.18.107, armv7l).  This wrapper
 * drives the local gl32 exploit (tools/gl32.c) instead and reports the
 * step names used by the CVE-2026-43499 backend so the UI can show them.
 */
#define _GNU_SOURCE
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

extern int gl32_main(int argc, char **argv);

#define OW_UP_LOG "/data/local/tmp/magisk-up.log"

static const char *const OW_STEPS[] = {
    "w1a", "w1b", "w2a", "w2b", "w3a", "w3b", "w3c",
};
#define OW_NSTEPS ((int)(sizeof(OW_STEPS) / sizeof(OW_STEPS[0])))

/* LSPrivilege status record: "\x1ePRIV_STATUS <step> <state>". */
static void ow_status(const char *step, const char *state)
{
    printf("\x1ePRIV_STATUS %s %s\n", step, state);
    fflush(stdout);
}

/* Same mtime gate the GhostLock app used: a stale log from a previous run
 * must not be taken as success. */
static int ow_done_marker(long long mtime0)
{
    struct stat sb;
    if (stat(OW_UP_LOG, &sb) != 0) return 0;
    if ((long long)sb.st_mtime == mtime0) return 0;
    FILE *f = fopen(OW_UP_LOG, "r");
    if (!f) return 0;
    char buf[8192];
    size_t n = fread(buf, 1, sizeof(buf) - 1, f);
    fclose(f);
    buf[n] = '\0';
    return strstr(buf, "__MAGISK_DONE__") != NULL;
}

static long long ow_now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (long long)ts.tv_sec * 1000LL + ts.tv_nsec / 1000000LL;
}

int main(int argc, char **argv)
{
    /* Internal re-exec: drive the exploit engine mode of gl32. */
    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "krw")) return gl32_main(argc, argv);
    }

    int app_call = 0;
    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--lsprivilege-app-call")) app_call = 1;
    }
    if (!app_call) {
        fprintf(stderr, "ow19w2: only --lsprivilege-app-call is supported\n");
        return 2;
    }

    const char *home = getenv("LSPRIVILEGE_HOME");
    if (!home || !*home) home = "/data/data/org.lsposed.lsprivilege/files";
    char magisk_dir[900];
    snprintf(magisk_dir, sizeof(magisk_dir), "%s/magisk-adb", home);

    struct stat sb0;
    long long mtime0 = (stat(OW_UP_LOG, &sb0) == 0) ? (long long)sb0.st_mtime : -1;

    ow_status("w1a", "in_progress");

    int ok = 0;
    for (int attempt = 1; attempt <= 60 && !ok; attempt++) {
        pid_t pid = fork();
        if (pid < 0) break;
        if (pid == 0) {
            execl(argv[0], argv[0], "krw", "32", magisk_dir, (char *)NULL);
            _exit(127);
        }
        long long deadline = ow_now_ms() + 300000LL;
        while (ow_now_ms() < deadline) {
            if (ow_done_marker(mtime0)) { ok = 1; break; }
            int st;
            if (waitpid(pid, &st, WNOHANG) == pid) break;
            usleep(200 * 1000);
        }
        if (!ok) {
            int st;
            if (waitpid(pid, &st, WNOHANG) == 0) {
                kill(pid, SIGTERM);
                usleep(200 * 1000);
                kill(pid, SIGKILL);
                waitpid(pid, &st, 0);
            }
            sleep(1);
        }
    }

    if (!ok) {
        fprintf(stdout, "ow19w2: exploit attempts exhausted\n");
        fflush(stdout);
        return 7; /* upstream CleanFailureExitCode */
    }

    for (int i = 0; i < OW_NSTEPS; i++) ow_status(OW_STEPS[i], "completed");
    return 0;
}
