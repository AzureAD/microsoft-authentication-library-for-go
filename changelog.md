This library uses GitHub releases to document the changelog. See https://github.com/AzureAD/microsoft-authentication-library-for-go/releases

## Unreleased

- Added `WithState` and `WithCodeChallenge` options for `confidential.Client.AuthCodeURL`, enabling a custom `state` and PKCE without editing the URL manually.
- Added `confidential.NewCodeVerifier`, which creates a PKCE code verifier and its challenge.
- Raised the minimum supported Go version to 1.25. Go 1.24 and earlier are no longer supported.
