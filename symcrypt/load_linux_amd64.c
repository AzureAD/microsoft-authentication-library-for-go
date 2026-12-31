// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.
#define _GNU_SOURCE
#include "bridge.h"
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <sys/mman.h>

int sc_snapshot_fd(void) {
    int fd = memfd_create("msal-symcrypt", MFD_CLOEXEC | MFD_ALLOW_SEALING);
    return fd < 0 ? -errno : fd;
}

int sc_seal(int fd) {
    return fcntl(fd, F_ADD_SEALS, F_SEAL_WRITE | F_SEAL_GROW | F_SEAL_SHRINK | F_SEAL_SEAL) == -1 ? -errno : 0;
}

int sc_load(const sc_path *path, void **module) {
    // path is /proc/self/fd/N for a sealed and authenticated ELF. This exact
    // upstream object has no DT_NEEDED, RPATH or RUNPATH entries.
    *module = dlopen(path, RTLD_NOW | RTLD_LOCAL);
    return *module ? 0 : -ELIBBAD;
}

void sc_unload(void *module) { dlclose(module); }
void *sc_symbol(void *module, const char *name) { return dlsym(module, name); }
