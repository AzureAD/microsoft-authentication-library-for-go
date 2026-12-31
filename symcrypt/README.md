# Optional SymCrypt ML-DSA signer (draft)

This separate Go module implements `crypto.Signer` for Windows Server 2022/2025
and Ubuntu 24.04 x64 using upstream **user-mode** SymCrypt. It does not change the default MSAL
build, which still works with `CGO_ENABLED=0`. There is no global registration,
provider probing, runtime download, binary committed to Go source or fallback algorithm.
This is not CNG, a key store, an HSM, or a FIPS validation claim.

## Test inputs and deployment boundary

The test lane uses the [Microsoft SymCrypt v103.13.0 release](https://github.com/microsoft/SymCrypt/releases/tag/v103.13.0)
(source `286762b7730e2b780678f5ab11fef2b1bad639e0`):

| x64 artifact | SHA-256 |
|---|---|
| `symcrypt-windows-amd64-release-103.13.0-286762b7.zip` | `90ea7631331d23a43e0abc7f7af89b44bda67cfa183a70a8b76d988d9d3036b8` |
| Extracted `dll\symcrypt.dll` | `55532eb177f309cc68e23e44b58b68f86e0b06cd72405cdb497b53bba09a222a` |
| `symcrypt-linux-generic-amd64-release-103.13.0-286762b.tar.gz` | `c3aa92e01a3c15e33b54ca3d5e49b62076a72d4e84b3b80e2f8f4d6877427269` |
| Extracted `lib/libsymcrypt.so.103.13.0` | `3e5f7d6ad1d7740fbce03ba884b6a3b51fc0a815f69715bf946c162619d7b849` |

Verify the archive **before extraction**, its `LICENSE.txt` (MIT),
`NOTICE.txt` (third-party notices), and DLL Authenticode signature. Keep the
exact `inc` headers with your build inputs. The bridge compiles against their
function types and ABI 103.13, resolves the required exports on construction,
and calls `SymCryptModuleInitEx`; it does not link to an import library or a
system installation of SymCrypt. On Windows only `dll\symcrypt.dll` is needed at runtime.
Pass its absolute local drive path. Keep the application, library, and all parent
directories under administrator/deployer-only write permissions, without DLL
redirection. Dependencies are resolved using the System32 search flag, not
the working directory. The constructor checks the pinned digest and loaded
path. Missing/wrong DLL, ABI, key or signer errors do not enable another signer.

On Ubuntu, use the generic x64 versioned `.so` (not a symlink, debug build,
system package or OE variant). Supply an absolute path in a private deployment
directory; the regular file must not be group/world writable. The binding
copies the bounded image into a sealed memfd and checks its SHA-256 before
`dlopen(RTLD_NOW | RTLD_LOCAL)` on its absolute `/proc/self/fd` path. It holds
the descriptor until `dlclose`. Linux must allow executable memfds, sealing and
procfs; a policy forbidding them fails closed. The pinned ELF declares **no**
`DT_NEEDED`, `RPATH` or `RUNPATH`; CI verifies this. It uses glibc symbols of the
running application. Run a trusted process with a trusted dynamic loader:
no library can protect a process already compromised by preload/injection.

**Test provenance is not approval to ship.** No native artifacts are published
by this module. Before production use the release/security owner must approve
the platform and binary, security servicing, license/notice distribution,
signing, packaging, inventory/SBOM, and supported OS/toolchain matrix. The
application deployer owns installation, ACLs, rollout and restart. This is
dynamic linking but **not** unrestricted in-place library servicing: a native
update requires reviewed new archive/library pins and headers, rebuilding the
companion/application, re-running interop/consumer CI and redeploying both.
No static linking, musl, ARM64 or cross-compilation is supported here.

## Build and stage the validation-only companion bundle

The Go module is source-only: `go get` does not install native DLLs or run a
post-install hook. Instead, the companion contains a [build-time packager](tools/validation_bundle.py).
Run it in a trusted validation workspace with Python 3.11+, Go 1.27+ and the
verified upstream archive for the target above. The packager reads the exact DLL or ELF,
headers, upstream LICENSE and NOTICE from that archive and includes them with
both canonical Go modules (ZIP, `.mod` and `.info` in a file-based GOPROXY).
`manifest.json` identifies the Git revision, versions, Go module sums, upstream
archive/digest and SHA-256 of every payload. Import libraries, PDBs, test
executables and compilers are not bundled.

```powershell
# From the reviewed repository checkout; use an empty private validation directory.
$revision = git rev-parse HEAD
$builder = (Resolve-Path .\symcrypt\tools\validation_bundle.py).Path
Set-Location C:\validation
python $builder $revision C:\inputs\symcrypt-windows-amd64-release-103.13.0-286762b7.zip
if ($LASTEXITCODE) { throw 'bundle build failed' }
# Retain the printed ZIP digest independently. Do not upload or publish the ZIP.
$stage = 'C:\validation\staged'
Expand-Archive -LiteralPath .\validation-only.zip -DestinationPath $stage
```

In the consumer's existing Go application module, use the staged payload, not a
separately installed SDK or DLL. If moving the bundle between private validation
steps, verify its outer digest against the trusted build output **before**
extraction. The colocated manifest is an inventory, not an independent signature.

```powershell
$m = Get-Content "$stage\manifest.json" -Raw | ConvertFrom-Json
$normalProxy = go env GOPROXY
$env:GOPROXY = ([Uri](Resolve-Path "$stage\proxy").Path).AbsoluteUri
$env:GONOPROXY = 'none'
$env:GONOSUMDB = 'github.com/AzureAD/microsoft-authentication-library-for-go'
foreach ($module in $m.modules) {
    $spec = "$($module.Path)@$($module.Version)"
    $resolved = go mod download -json $spec | ConvertFrom-Json
    if ($LASTEXITCODE -or $resolved.Sum -ne $module.Sum -or $resolved.GoModSum -ne $module.GoModSum) {
        throw "incorrect module $spec"
    }
    go mod edit "-require=$spec"
}
$env:GOPROXY = $normalProxy  # Normal checksum-verified third-party dependencies.
$env:CC = 'clang'
$env:CGO_ENABLED = '1'
$env:CGO_CFLAGS = "-fms-extensions `"-I$stage\native\inc`""
$dllPath = (Resolve-Path "$stage\native\dll\symcrypt.dll").Path
# Supply $dllPath as application configuration; the signer does not inspect environment variables.
go mod tidy
go build .
```

Use the Go/LLVM-MinGW requirements below. CI builds the bundle from the exact
reviewed modules and pinned upstream ZIP, switches to a fresh Go cache, installs
both modules via the bundle alone, builds against its headers and runs against
its absolute DLL path with a decoy DLL in the working directory. It records
checksums and pass counts, not the bundle. Discard local validation copies
after testing. There is no public artifact push, release tag or shipping approval.

**Ubuntu 24.04 x64:** run the same packager with `python3`, the reviewed SHA
and pinned `.tar.gz` as its two arguments, from an empty private directory
(`umask 077`). Verify the printed ZIP hash, then `unzip validation-only.zip -d staged`.
In the consuming application, set `GOPROXY=file:///absolute/path/to/staged/proxy`,
`GONOPROXY=none`, and `GONOSUMDB` as above while resolving both manifest
module versions and verifying their Go sums. Restore the normal proxy for
third-party dependencies. Set `CGO_ENABLED=1`, `CC=gcc` and
`CGO_CFLAGS=-I/absolute/path/to/staged/native/inc`; use the absolute path to
`staged/native/lib/libsymcrypt.so.103.13.0` when constructing the signer.
GCC and the shipped headers are build inputs, not runtime prerequisites.
Do not install to a loader search directory or set `LD_LIBRARY_PATH`.

## Building an application without a validation bundle

Use Go 1.27+ with `crypto/mldsa` available, Windows x64 and LLVM-MinGW UCRT
x64 clang (tested: `20261202`, clang 23.1.7). The compiler and headers are
build-time inputs only. From an external application's module, with the
compiler's `bin` on PATH and trusted verified artifacts already staged:

```powershell
$env:CC = 'clang'
$env:CGO_ENABLED = '1'
$env:CGO_CFLAGS = '-fms-extensions "-IC:\trusted-build\symcrypt\inc"'
$revision = '<reviewed full Git commit containing both modules>'
go get "github.com/AzureAD/microsoft-authentication-library-for-go@$revision" "github.com/AzureAD/microsoft-authentication-library-for-go/symcrypt@$revision"
go build .
```

On Linux use the GCC flags and versioned ELF path described above instead.

Construct a signer explicitly. For example, with `symcrypt` imported from the
companion path above, `certs` containing the parsed public certificate chain
and `seed` a securely provisioned **application-owned** 32-byte seed:

```go
signer, err := symcrypt.NewFromSeed(dllPath, mldsa.MLDSA65(), seed)
clear(seed)
if err != nil { return err }
defer signer.Close() // keep open for the entire client's lifetime
cred, err := confidential.NewCredFromCert(certs, signer)
if err != nil { return err }
client, err := confidential.New(authority, clientID, cred)
```

Alternatively `symcrypt.Generate(dllPath, params)` creates an ephemeral
non-exportable-through-this-API key; issue a matching certificate for
`signer.Public()` before using it. There is no key persistence or private
export method. Do not extract keys from another provider; give MSAL that
provider's own `crypto.Signer` instead. `Public` returns Go's
`*mldsa.PublicKey` for ML-DSA-44/65/87. `Sign` passes the original message to
SymCrypt with zero flags and empty context, using SymCrypt's RNG. It returns
the raw FIPS 204 signature, never an ASN.1 wrapper. `Close` is idempotent and
safe to race with signing. The last-resort finalizer is not prompt disposal.

The external consumer tests real signing of four MSAL grant forms with and
without `WithX5C`, native Go and Node/OpenSSL verification, and fail-before-POST
cases against a synthetic transport. They do **not** establish tenant/Entra
support, token issuance, or shipping approval.

**Capability boundary:** a key generated by this provider cannot be marshaled
by Go's PKCS#8 private-key encoder, and public certificate PEM alone cannot
recover it. MSAL can use it because the caller supplies the live signer, not
because a failed parser triggers a fallback. A separate cgo-disabled default
consumer signs with native Go without provisioning the companion. On Go
1.27 with `GOFIPS140=v1.0.0`, even native ML-DSA **public-key construction**
is unavailable; CI verifies both paths fail. A successful SymCrypt grant on
that literally incapable runtime (or before Go 1.27) is incompatible with
the required `crypto/x509` key path. This module adds no new key encodings.
