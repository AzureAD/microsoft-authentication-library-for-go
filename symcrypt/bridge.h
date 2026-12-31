// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.
#pragma once
#include <stddef.h>
#include <stdint.h>

typedef struct sc_key sc_key;
#ifdef _WIN32
typedef uint16_t sc_path;
#else
typedef char sc_path;
int sc_snapshot_fd(void);
int sc_seal(int fd);
#endif
int sc_load(const sc_path *path, void **module);
void sc_unload(void *module);
void *sc_symbol(void *module, const char *name);
int sc_open(const sc_path *path, int set, const unsigned char *seed,
            unsigned char *pub, size_t pub_len, sc_key **result);
int sc_sign(sc_key *key, const unsigned char *message, size_t len,
            unsigned char *signature, size_t sig_len);
void sc_close(sc_key *key);
