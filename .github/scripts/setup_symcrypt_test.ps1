# Copyright (c) Microsoft Corporation.
# Licensed under the MIT license.
# Test provisioning only. Never invoked by an application or Go build.
$ErrorActionPreference = 'Stop'
$root = Join-Path $env:RUNNER_TEMP 'symcrypt-test-inputs'
New-Item -ItemType Directory $root | Out-Null
function Install-TestArchive($url, $hash, $name) {
    $zip = Join-Path $root "$name.zip"
    Invoke-WebRequest $url -OutFile $zip
    if ((Get-FileHash $zip -Algorithm SHA256).Hash -ne $hash) { throw "$name archive hash mismatch" }
    Expand-Archive $zip (Join-Path $root $name)
}
Install-TestArchive 'https://github.com/microsoft/SymCrypt/releases/download/v103.13.0/symcrypt-windows-amd64-release-103.13.0-286762b7.zip' '90ea7631331d23a43e0abc7f7af89b44bda67cfa183a70a8b76d988d9d3036b8' 'native'
Install-TestArchive 'https://github.com/mstorsjo/llvm-mingw/releases/download/20261202/llvm-mingw-20261202-ucrt-x86_64.zip' '89853ceeae5863c9e69b13576d0da910b586aff5b250a3a4c2951cd71b497158' 'toolchain'
$bin = Join-Path $root 'toolchain\llvm-mingw-20261202-ucrt-x86_64\bin'
$dll = Join-Path $root 'native\dll\symcrypt.dll'
if ((Get-AuthenticodeSignature $dll).Status -ne 'Valid') { throw 'invalid SymCrypt Authenticode signature' }
$bin >> $env:GITHUB_PATH
'CC=clang' >> $env:GITHUB_ENV
'CGO_ENABLED=1' >> $env:GITHUB_ENV
"CGO_CFLAGS=-fms-extensions `"-I$root\native\inc`"" >> $env:GITHUB_ENV
"MSAL_TEST_SYMCRYPT_DLL=$dll" >> $env:GITHUB_ENV
"MSAL_TEST_SYMCRYPT_ARCHIVE=$root\native.zip" >> $env:GITHUB_ENV
"MSAL_GO_MLDSA_NODE=$(node -p 'process.execPath')" >> $env:GITHUB_ENV
