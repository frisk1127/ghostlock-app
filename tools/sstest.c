#define _GNU_SOURCE
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <unistd.h>

static int test(int off_g, int off_s, int optlen) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) { printf("socket fail %d\n", errno); return -1; }
    uint8_t b[300];
    memset(b, 0, sizeof(b));
    *(uint16_t *)(b + off_g) = AF_INET;
    *(uint16_t *)(b + off_s) = AF_INET;
    errno = 0;
    int r = setsockopt(fd, 0, 46, b, (socklen_t)optlen);
    int e = errno;
    close(fd);
    printf("off_g=%d off_s=%d optlen=%d -> r=%d errno=%d\n", off_g, off_s, optlen, r, e);
    return e;
}

int main(void) {
    setbuf(stdout, NULL);
    test(4, 132, 260);   /* layout A */
    test(8, 136, 260);   /* layout B at optlen 260 */
    test(4, 132, 264);   /* layout A at optlen 264 */
    test(8, 136, 264);   /* layout B */
    return 0;
}
