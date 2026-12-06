# Trusted Windows ESTS validation

Run only on an authorized Server 2022 or Server 2025 agent **after review of
the exact checkout**, never on a pull-request runner or with `pull_request_target`.
Run once per server and registered parameter set. Install Go 1.27+ with its
ML-DSA-capable native module, and Node 24.6+ with native ML-DSA for independent
verification. Do not change tenant registrations or generate replacement keys.

Map existing protected CI references to these test-only environment variables:

| Variable | Required setting |
|---|---|
| `MSAL_GO_MLDSA_TENANT_ID`, `MSAL_GO_MLDSA_CLIENT_ID` | Registered tenant and application GUIDs |
| `MSAL_GO_MLDSA_SCOPE` | Authorized scope, normally the resource's `/.default` |
| `MSAL_GO_MLDSA_ALGORITHM` | Expected `ML-DSA-44`, `ML-DSA-65` or `ML-DSA-87` |
| `MSAL_GO_MLDSA_PEM_FILE` | Agent-local ACL-protected PEM path containing the registered leaf and its unencrypted seed-only PKCS#8 private key |
| `MSAL_GO_MLDSA_NODE` | Absolute path to the approved Node executable, unless the trusted Windows launcher supplies only its directory and System32 on `PATH` |

```powershell
go list crypto/mldsa
if ($LASTEXITCODE) { throw "Go ML-DSA unavailable" }
go test -tags msal_live_mldsa -count=1 -v -run '^TestLiveMLDSACertificateAssertion$' ./apps/confidential
```

The harness reports certificate loading, private-key access/matching, native
signing, independent challenge verification and real token acquisition separately.
It uses a fresh in-memory cache, checks the actual assertion in-process before
forwarding the token POST, and does not print assertions, tokens, credentials or
response bodies. Node receives only a public certificate and a signed random
challenge, not the live JWT. Do not enable HTTP tracing or persist the PEM in
build artifacts. A nonexportable Windows certificate-store key requires an
already available Go `crypto.Signer` integration; this PEM harness neither
opens CNG handles nor imports PFXs. Record absent registrations, incompatible
formats, providers or inaccessible agents as blocked, not successful.
