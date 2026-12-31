#!/usr/bin/env bash
# Copyright (c) Microsoft Corporation.
# Licensed under the MIT license.
set -euo pipefail
umask 077
root="$RUNNER_TEMP/symcrypt-test-inputs"
mkdir "$root"
cd "$root"
name=symcrypt-linux-generic-amd64-release-103.13.0-286762b.tar.gz
curl --proto '=https' --proto-redir '=https' --fail --silent --show-error --location \
    "https://github.com/microsoft/SymCrypt/releases/download/v103.13.0/$name" -o "$name"
echo "c3aa92e01a3c15e33b54ca3d5e49b62076a72d4e84b3b80e2f8f4d6877427269  $name" | sha256sum --check
tar --no-same-owner -xzf "$name" ./inc ./lib/libsymcrypt.so.103.13.0 ./LICENSE.txt ./NOTICE.txt
lib="$root/lib/libsymcrypt.so.103.13.0"
echo "3e5f7d6ad1d7740fbce03ba884b6a3b51fc0a815f69715bf946c162619d7b849  $lib" | sha256sum --check
tags=$(readelf -d "$lib")
if grep -Eq 'NEEDED|RPATH|RUNPATH' <<< "$tags"; then
    echo "Unexpected ELF dependency or search path" >&2
    exit 1
fi
{
    echo "CC=gcc"
    echo "CGO_ENABLED=1"
    echo "CGO_CFLAGS=-I$root/inc"
    echo "MSAL_TEST_SYMCRYPT_DLL=$lib"
    echo "MSAL_TEST_SYMCRYPT_ARCHIVE=$root/$name"
} >> "$GITHUB_ENV"
