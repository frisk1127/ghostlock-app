#define _GNU_SOURCE
#include <string.h>
#include <dlfcn.h>

static int (*real_get)(const char *, char *) = 0;

int __system_property_get(const char *name, char *value)
{
    if (name && strcmp(name, "service.adb.tcp.port") == 0) {
        strcpy(value, "5555");
        return 4;
    }
    if (!real_get) real_get = dlsym(RTLD_NEXT, "__system_property_get");
    if (!real_get) { if (value) value[0] = 0; return 0; }
    return real_get(name, value);
}
