This library uses GitHub releases to document the changelog. See https://github.com/AzureAD/microsoft-authentication-library-for-go/releases

## Unreleased

- Raised the minimum supported Go version to 1.25. Go 1.24 and earlier are no longer supported.
- With a region set, an unrecognized authority host is now rejected, as it is without one. `WithInstanceDiscovery(false)` opts out.
