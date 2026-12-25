#include <stdio.h>
#include <sys/mman.h>
#include <errno.h>
int main(void){ errno=0; void*p=mmap((void*)0,4096,PROT_READ|PROT_WRITE|PROT_EXEC,MAP_FIXED|MAP_PRIVATE|MAP_ANONYMOUS,-1,0); printf("mmap0=%p errno=%d\n",p,errno); return p==(void*)0?0:1; }
