// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.
#include "bridge.h"
#include <stdlib.h>
#ifdef _WIN32
#include <windows.h>
#include <sal.h>

// The published Windows SDK supplies the MSVC/SAL header variant, not
// symcrypt_no_sal.h. Use clang's MS extensions only for this header.
#ifndef __clang__
#error "This binding requires LLVM-MinGW clang"
#endif
#define _Analysis_noreturn_
#define _MSC_VER 1930
#endif
#include <symcrypt.h>

_Static_assert(SYMCRYPT_API_VERSION == ((103 << 16) | 13), "wrong SymCrypt headers");

struct sc_key {
    void *module;
    PSYMCRYPT_MLDSAKEY key;
    __typeof__(&SymCryptMlDsakeyFree) release;
    __typeof__(&SymCryptMlDsaSign) sign;
};

void sc_close(sc_key *k) {
    if (k->key) k->release(k->key);
    if (k->module) sc_unload(k->module);
    free(k);
}

int sc_open(const sc_path *path, int set, const unsigned char *seed,
            unsigned char *pub, size_t pub_len, sc_key **result) {
    SYMCRYPT_MLDSA_PARAMS params;
    switch (set) {
    case 44: params = SYMCRYPT_MLDSA_PARAMS_MLDSA44; break;
    case 65: params = SYMCRYPT_MLDSA_PARAMS_MLDSA65; break;
    case 87: params = SYMCRYPT_MLDSA_PARAMS_MLDSA87; break;
    default: return SYMCRYPT_INVALID_ARGUMENT;
    }

    sc_key *k = calloc(1, sizeof(*k));
    if (!k) return SYMCRYPT_MEMORY_ALLOCATION_FAILURE;
    int err = sc_load(path, &k->module);
    if (err) goto failed;
#define RESOLVE(name) (__typeof__(&name))sc_symbol(k->module, #name)
    __typeof__(&SymCryptModuleInitEx) init = RESOLVE(SymCryptModuleInitEx);
    __typeof__(&SymCryptMlDsakeyAllocate) alloc = RESOLVE(SymCryptMlDsakeyAllocate);
    __typeof__(&SymCryptMlDsakeyGenerate) gen = RESOLVE(SymCryptMlDsakeyGenerate);
    __typeof__(&SymCryptMlDsakeySetValue) import = RESOLVE(SymCryptMlDsakeySetValue);
    __typeof__(&SymCryptMlDsakeyGetValue) get = RESOLVE(SymCryptMlDsakeyGetValue);
    k->release = RESOLVE(SymCryptMlDsakeyFree);
    k->sign = RESOLVE(SymCryptMlDsaSign);
    if (!init || !alloc || !gen || !import || !get || !k->release || !k->sign) {
        err = SYMCRYPT_NOT_IMPLEMENTED;
        goto failed;
    }
    err = init(SYMCRYPT_CODE_VERSION_API, SYMCRYPT_CODE_VERSION_MINOR);
    if (err) goto failed;
    k->key = alloc(params);
    if (!k->key) {
        err = SYMCRYPT_MEMORY_ALLOCATION_FAILURE;
        goto failed;
    }
    err = seed ? import(seed, SYMCRYPT_MLDSA_PRIVATE_SEED_SIZE, SYMCRYPT_MLDSAKEY_FORMAT_PRIVATE_SEED, 0, k->key)
               : gen(k->key, 0);
    if (err) goto failed;
    err = get(k->key, pub, pub_len, SYMCRYPT_MLDSAKEY_FORMAT_PUBLIC_KEY, 0);
    if (err) goto failed;
    *result = k;
    return 0;
failed:
    sc_close(k);
    return err;
}

int sc_sign(sc_key *k, const unsigned char *message, size_t len,
            unsigned char *signature, size_t sig_len) {
    static const unsigned char empty = 0;
    return k->sign(k->key, len ? message : &empty, len, NULL, 0, 0, signature, sig_len);
}
