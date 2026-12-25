#define _GNU_SOURCE
#include <stdio.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <errno.h>
#ifndef MREMAP_FIXED
#define MREMAP_FIXED 2
#endif
int main(void){
  errno=0;
  void *p = mmap((void*)0x10000, 4096, PROT_READ|PROT_WRITE|PROT_EXEC, MAP_FIXED|MAP_PRIVATE|MAP_ANONYMOUS, -1, 0);
  printf("mmap@10000=%p errno=%d\n", p, errno);
  errno=0;
  long q = syscall(__NR_mremap, p, 4096, 4096, MREMAP_MAYMOVE|MREMAP_FIXED, (void*)0);
  printf("mremap->0 ret=%ld errno=%d\n", q, errno);
  if (q == 0) { *(volatile int*)0 = 0x1234; printf("write0 ok val=%x\n", *(volatile int*)0); }
  return 0;
}
