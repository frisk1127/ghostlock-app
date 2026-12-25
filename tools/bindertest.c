#include <stdio.h>
#include <fcntl.h>
#include <errno.h>
#include <stdint.h>
#include <string.h>
#include <sys/ioctl.h>

struct binder_version { int32_t protocol_version; };
struct binder_node_debug_info {
    uint32_t ptr;
    uint32_t cookie;
    uint32_t has_strong_ref;
    uint32_t has_weak_ref;
};

#define BINDER_VERSION _IOWR('b', 9, struct binder_version)
#define BINDER_GET_NODE_DEBUG_INFO _IOWR('b', 11, struct binder_node_debug_info)

int main(void) {
    int fd = open("/dev/binder", O_RDONLY);
    if (fd < 0) { perror("open"); return 1; }
    struct binder_version v;
    memset(&v, 0, sizeof(v));
    errno = 0;
    int r = ioctl(fd, BINDER_VERSION, &v);
    printf("BINDER_VERSION r=%d errno=%d proto=%d\n", r, errno, v.protocol_version);

    struct binder_node_debug_info di;
    memset(&di, 0, sizeof(di));
    errno = 0;
    r = ioctl(fd, BINDER_GET_NODE_DEBUG_INFO, &di);
    printf("GET_NODE_DEBUG_INFO r=%d errno=%d ptr=%08x cookie=%08x strong=%u weak=%u\n",
           r, errno, di.ptr, di.cookie, di.has_strong_ref, di.has_weak_ref);
    return 0;
}
