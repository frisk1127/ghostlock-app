#define _GNU_SOURCE
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <pthread.h>
#include <unistd.h>
#include <sys/syscall.h>
#include <linux/futex.h>
#include <time.h>

static volatile uint32_t fw, fp;
static volatile int tid_w;
static long futex6(uint32_t *u, int op, uint32_t val, void *to, uint32_t *u2, uint32_t v3) {
    return syscall(__NR_futex, u, op, val, to, u2, v3);
}
static void *th(void *a) {
    (void)a;
    tid_w = (int)syscall(__NR_gettid);
    struct timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts);
    ts.tv_sec += 30;
    long r = futex6(&fw, FUTEX_WAIT_REQUEUE_PI|FUTEX_PRIVATE_FLAG, 0, &ts, &fp, 0);
    fprintf(stderr, "waiter ret=%ld\n", r);
    for(;;) pause();
}
int main(void) {
    setbuf(stdout, NULL);
    pthread_t t; pthread_create(&t, NULL, th, NULL);
    usleep(200000);
    char path[64]; snprintf(path, sizeof path, "/proc/%d/stack", (int)tid_w);
    FILE *f = fopen(path, "r");
    if (!f) { perror("open stack"); return 1; }
    char line[256];
    while (fgets(line, sizeof line, f)) printf("%s", line);
    fclose(f);
    printf("---- again ----\n");
    f = fopen(path, "r");
    while (f && fgets(line, sizeof line, f)) printf("%s", line);
    if (f) fclose(f);
    char p2[64]; snprintf(p2, sizeof p2, "/proc/%d/stat", (int)tid_w);
    f = fopen(p2, "r");
    if (f) { fgets(line, sizeof line, f); printf("stat: %s\n", line); fclose(f); }
    return 0;
}
