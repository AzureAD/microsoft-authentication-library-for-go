// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.
#include "bridge.h"
#include <windows.h>
#include <stdlib.h>

int sc_load(const sc_path *path, void **module) {
    HMODULE h = LoadLibraryExW(path, NULL, LOAD_LIBRARY_SEARCH_SYSTEM32);
    if (!h) return -(int)GetLastError();
    *module = h;
    // Reject application-local/SxS redirection to a different DLL.
    WCHAR *actual = calloc(32768, sizeof(*actual));
    if (!actual) return -ERROR_OUTOFMEMORY;
    DWORD len = GetModuleFileNameW(h, actual, 32768);
    int ok = len && len < 32768 && CompareStringOrdinal(actual, len, path, -1, TRUE) == CSTR_EQUAL;
    free(actual);
    return ok ? 0 : -ERROR_BAD_PATHNAME;
}

void sc_unload(void *module) { FreeLibrary(module); }
void *sc_symbol(void *module, const char *name) { return (void *)GetProcAddress(module, name); }
