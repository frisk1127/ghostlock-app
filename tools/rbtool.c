#include <unistd.h>
#include <sys/syscall.h>
#include <stdio.h>

int main(void)
{
    long r = syscall(__NR_reboot, 0xfee1dead, 672274793, 0x1234567, (void *)0);
    perror("reboot");
    return r == 0 ? 0 : 1;
}
