#include <stdio.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <errno.h>
#ifndef __NR_sethostname
#define __NR_sethostname 74
#endif
#ifndef __NR_setdomainname
#define __NR_setdomainname 162
#endif
#include <sys/mman.h>
int main(void){
  errno=0; long r = syscall(__NR_sethostname, "abc", 3);
  printf("sethostname ret=%ld errno=%d\n", r, errno);
  errno=0; r = syscall(__NR_setdomainname, "abc", 3);
  printf("setdomainname ret=%ld errno=%d\n", r, errno);
  return 0;
}
