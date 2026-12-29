// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

package confidential

import (
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha1" // #nosec G505 -- the legacy RSA x5t header identifies the certificate by SHA-1.
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/kylelemons/godebug/pretty"

	"github.com/AzureAD/microsoft-authentication-library-for-go/apps/cache"
	"github.com/AzureAD/microsoft-authentication-library-for-go/apps/errors"
	"github.com/AzureAD/microsoft-authentication-library-for-go/apps/internal/base"
	"github.com/AzureAD/microsoft-authentication-library-for-go/apps/internal/base/storage"
	"github.com/AzureAD/microsoft-authentication-library-for-go/apps/internal/exported"
	internalTime "github.com/AzureAD/microsoft-authentication-library-for-go/apps/internal/json/types/time"
	"github.com/AzureAD/microsoft-authentication-library-for-go/apps/internal/mock"
	"github.com/AzureAD/microsoft-authentication-library-for-go/apps/internal/oauth/fake"
	"github.com/AzureAD/microsoft-authentication-library-for-go/apps/internal/oauth/ops/accesstokens"
	"github.com/AzureAD/microsoft-authentication-library-for-go/apps/internal/oauth/ops/authority"
	"github.com/AzureAD/microsoft-authentication-library-for-go/apps/internal/shared"
)

// errorClient is an HTTP client for tests that should fail when confidential.Client sends a request
type errorClient struct{}
type contextKey struct{}

func (*errorClient) Do(req *http.Request) (*http.Response, error) {
	return nil, fmt.Errorf("expected no requests but received one for %s", req.URL.String())
}

func (*errorClient) CloseIdleConnections() {}

func TestCertFromPEM(t *testing.T) {
	pemData, err := os.ReadFile(filepath.Clean("../testdata/test-cert.pem"))
	if err != nil {
		t.Fatal(err)
	}
	certs, key, err := CertFromPEM(pemData, "")
	if err != nil {
		t.Fatalf("TestCertFromPEM: got err == %s, want err == nil", err)
	}
	if len(certs) != 1 {
		t.Fatalf("TestCertFromPEM: got %d certs, want 1 cert", len(certs))
	}
	if key == nil {
		t.Fatalf("TestCertFromPEM: got nil key, want key != nil")
	}
}

const (
	authorityFmt      = "https://%s/%s"
	fakeAuthority     = "https://fake_authority/fake_tenant"
	fakeClientID      = "fake_client_id"
	fakeSecret        = "fake_secret"
	fakeTokenEndpoint = "https://fake_authority/fake_tenant/token"
	localhost         = "http://localhost"
	refresh           = "fake_refresh"
	token             = "fake_token"
)

var tokenScope = []string{"the_scope"}

func fakeClient(tk accesstokens.TokenResponse, credential Credential, fakeAuthority string, options ...Option) (Client, error) {
	client, err := New(fakeAuthority, fakeClientID, credential, options...)
	if err != nil {
		return Client{}, err
	}
	client.base.Token.AccessTokens = &fake.AccessTokens{
		AccessToken: tk,
	}
	client.base.Token.Authority = &fake.Authority{
		InstanceResp: authority.InstanceDiscoveryResponse{
			TenantDiscoveryEndpoint: fakeAuthority + "/discovery/endpoint",
			Metadata: []authority.InstanceDiscoveryMetadata{
				{
					PreferredNetwork: "fake_authority",
					PreferredCache:   "fake_cache",
					Aliases: []string{
						"fake_authority",
						"fake_auth",
						"fk_au",
					},
				},
			},
			AdditionalFields: map[string]interface{}{
				"api-version": "2020-02-02",
			},
		},
	}
	client.base.Token.Resolver = &fake.ResolveEndpoints{
		Endpoints: authority.NewEndpoints(
			fakeAuthority+"/auth",
			fakeAuthority+"/token",
			fakeAuthority+"/jwt",
			fakeAuthority,
		),
	}
	client.base.Token.WSTrust = &fake.WSTrust{}
	return client, nil
}

func TestAcquireTokenByCredential(t *testing.T) {
	tests := []struct {
		desc string
		cred string
	}{
		{
			desc: "Secret",
			cred: "fake_secret",
		},
		{
			desc: "Signed Assertion",
			cred: "fake_assertion",
		},
	}

	for _, test := range tests {
		cred, err := NewCredFromSecret(test.cred)
		if err != nil {
			t.Fatal(err)
		}
		client, err := fakeClient(accesstokens.TokenResponse{
			AccessToken:   token,
			RefreshOn:     internalTime.DurationTime{T: time.Now().Add(6 * time.Hour)},
			ExpiresOn:     time.Now().Add(12 * time.Hour),
			ExtExpiresOn:  internalTime.DurationTime{T: time.Now().Add(12 * time.Hour)},
			GrantedScopes: accesstokens.Scopes{Slice: tokenScope},
			TokenType:     "Bearer",
		}, cred, fakeAuthority)
		if err != nil {
			t.Fatal(err)
		}
		_, err = client.AcquireTokenSilent(context.Background(), tokenScope)
		// first attempt should fail
		if err == nil {
			t.Errorf("TestAcquireTokenByCredential(%s): unexpected nil error from AcquireTokenSilent", test.desc)
		}
		tk, err := client.AcquireTokenByCredential(context.Background(), tokenScope)
		if err != nil {
			t.Errorf("TestAcquireTokenByCredential(%s): got err == %s, want err == nil", test.desc, err)
		}
		if tk.AccessToken != token {
			t.Errorf("TestAcquireTokenByCredential(%s): unexpected access token %s", test.desc, tk.AccessToken)
		}
		// second attempt should return the cached token, AcquireTokenByCredential calls for cache
		tk, err = client.AcquireTokenByCredential(context.Background(), tokenScope)
		if err != nil {
			t.Errorf("TestAcquireTokenByCredential(%s): got err == %s, want err == nil", test.desc, err)
		}
		if tk.AccessToken != token {
			t.Errorf("TestAcquireTokenByCredential(%s): unexpected access token %s", test.desc, tk.AccessToken)
		}
		if tk.Metadata.TokenSource != TokenSourceCache {
			t.Errorf("TestAcquireTokenByCredential(%s): unexpected token source %d", test.desc, tk.Metadata.TokenSource)
		}
	}
}

func TestIssuerPolicyRejectionRecovery(t *testing.T) {
	const tenant = "11111111-2222-3333-4444-555555555555"
	for _, test := range []struct {
		name, host, issuer string
	}{
		{"custom regional issuer", "custom.example.com", "eastus.login.microsoftonline.com"},
		{"Microsoft CIAM issuer", "login.microsoftonline.com", "contoso.onmicrosoft.com.ciamlogin.com"},
		{"multiple regional labels", "login.microsoftonline.com", "evil.eastus.login.microsoftonline.com"},
	} {
		for _, flow := range []string{"token", "authorization URL"} {
			t.Run(test.name+"/"+flow, func(t *testing.T) {
				mockClient := mock.NewClient()
				metadataCalls, tokenCalls := 0, 0
				authorityURI := fmt.Sprintf(authorityFmt, test.host, tenant)
				discoveryURL := authorityURI + "/v2.0/.well-known/openid-configuration"
				checkDiscovery := func(r *http.Request) {
					if r.Method != http.MethodGet || strings.TrimSuffix(r.URL.String(), "?") != discoveryURL {
						t.Fatalf("unexpected downstream request: %s %s", r.Method, r.URL)
					}
					metadataCalls++
				}
				invalid := []byte(fmt.Sprintf(`{
					"issuer": "https://%s/%s/v2.0",
					"authorization_endpoint": "https://rejected.example.com/authorize",
					"token_endpoint": "https://rejected.example.com/token"
				}`, test.issuer, tenant))
				for i := 0; i < 2; i++ {
					mockClient.AppendResponse(mock.WithBody(invalid), mock.WithCallback(checkDiscovery))
				}
				mockClient.AppendResponse(mock.WithBody(mock.GetTenantDiscoveryBody(test.host, tenant)), mock.WithCallback(checkDiscovery))
				if flow == "token" {
					mockClient.AppendResponse(
						mock.WithBody(mock.GetAccessTokenBody(token, "", "", "", 3600, 0)),
						mock.WithCallback(func(r *http.Request) {
							if r.Method != http.MethodPost || r.URL.String() != authorityURI+"/oauth2/v2.0/token" {
								t.Fatalf("unexpected token request: %s %s", r.Method, r.URL)
							}
							tokenCalls++
						}),
					)
				}
				cred, err := NewCredFromSecret(fakeSecret)
				if err != nil {
					t.Fatal(err)
				}
				client, err := New(authorityURI, fakeClientID, cred, WithHTTPClient(mockClient), WithInstanceDiscovery(false))
				if err != nil {
					t.Fatal(err)
				}
				acquire := func() (string, error) {
					if flow == "authorization URL" {
						return client.AuthCodeURL(context.Background(), fakeClientID, localhost, tokenScope)
					}
					result, err := client.AcquireTokenByCredential(context.Background(), tokenScope)
					return result.AccessToken, err
				}
				for i := 1; i <= 2; i++ {
					result, err := acquire()
					want := fmt.Sprintf("ResolveEndpoints(): TenantDiscoveryResponse: issuer 'https://%s/%s/v2.0' does not match authority '%s/' or any trusted/alias rule", test.issuer, tenant, authorityURI)
					if flow == "token" {
						want = "unable to resolve an endpoint: " + want
					}
					if err == nil || err.Error() != want || result != "" {
						t.Fatalf("call %d: result = %q, error = %v, want %q", i, result, err, want)
					}
					if metadataCalls != i || tokenCalls != 0 {
						t.Fatalf("call %d: metadata calls = %d, token calls = %d", i, metadataCalls, tokenCalls)
					}
				}
				for i := 0; i < 2; i++ {
					result, err := acquire()
					if err != nil {
						t.Fatalf("valid recovery: %v", err)
					}
					if flow == "token" && result != token {
						t.Fatalf("unexpected token %q", result)
					}
					if flow == "authorization URL" && !strings.HasPrefix(result, authorityURI+"/oauth2/v2.0/authorize?") {
						t.Fatalf("unexpected authorization URL %q", result)
					}
				}
				wantTokenCalls := 0
				if flow == "token" {
					wantTokenCalls = 1
				}
				if metadataCalls != 3 || tokenCalls != wantTokenCalls {
					t.Fatalf("metadata calls = %d, token calls = %d; expected valid response caching", metadataCalls, tokenCalls)
				}
			})
		}
	}
}

func TestIssuerPolicyRegionalAcceptance(t *testing.T) {
	const tenant = "11111111-2222-3333-4444-555555555555"
	const host = "login.microsoftonline.com"
	const authorityURI = "https://" + host + "/" + tenant
	for _, flow := range []string{"token", "authorization URL"} {
		t.Run(flow, func(t *testing.T) {
			metadataCalls, tokenCalls := 0, 0
			mockClient := mock.NewClient()
			body := fmt.Sprintf(`{
				"issuer": "https://evil.%s/%s/v2.0",
				"authorization_endpoint": "%s/oauth2/v2.0/authorize",
				"token_endpoint": "%s/oauth2/v2.0/token"
			}`, host, tenant, authorityURI, authorityURI)
			mockClient.AppendResponse(mock.WithBody([]byte(body)), mock.WithCallback(func(r *http.Request) {
				if r.Method != http.MethodGet || strings.TrimSuffix(r.URL.String(), "?") != authorityURI+"/v2.0/.well-known/openid-configuration" {
					t.Fatalf("unexpected discovery request: %s %s", r.Method, r.URL)
				}
				metadataCalls++
			}))
			if flow == "token" {
				mockClient.AppendResponse(mock.WithBody(mock.GetAccessTokenBody(token, "", "", "", 3600, 0)), mock.WithCallback(func(r *http.Request) {
					if r.Method != http.MethodPost || r.URL.String() != authorityURI+"/oauth2/v2.0/token" {
						t.Fatalf("unexpected token request: %s %s", r.Method, r.URL)
					}
					tokenCalls++
				}))
			}
			cred, err := NewCredFromSecret(fakeSecret)
			if err != nil {
				t.Fatal(err)
			}
			client, err := New(authorityURI, fakeClientID, cred, WithHTTPClient(mockClient), WithInstanceDiscovery(false))
			if err != nil {
				t.Fatal(err)
			}
			for i := 0; i < 2; i++ {
				if flow == "token" {
					result, err := client.AcquireTokenByCredential(context.Background(), tokenScope)
					if err != nil || result.AccessToken != token {
						t.Fatalf("regional issuer: token = %q, error = %v", result.AccessToken, err)
					}
				} else {
					result, err := client.AuthCodeURL(context.Background(), fakeClientID, localhost, tokenScope)
					if err != nil || !strings.HasPrefix(result, authorityURI+"/oauth2/v2.0/authorize?") {
						t.Fatalf("regional issuer: authorization URL = %q, error = %v", result, err)
					}
				}
			}
			wantTokenCalls := 0
			if flow == "token" {
				wantTokenCalls = 1
			}
			if metadataCalls != 1 || tokenCalls != wantTokenCalls {
				t.Fatalf("metadata calls = %d, token calls = %d; expected caching", metadataCalls, tokenCalls)
			}
		})
	}
}

func TestIssuerPolicyRootedAuthority(t *testing.T) {
	for _, test := range []struct {
		name, host, issuer string
		wantError          bool
	}{
		{"Microsoft regional issuer", "login.microsoftonline.com.", "eastus.login.microsoftonline.com", false},
		{"Microsoft CIAM alias rejected", "LOGIN.WINDOWS.NET.", "contoso.ciamlogin.com", true},
		{"custom regional alias rejected", "custom.example.com.", "eastus.login.microsoftonline.com", true},
		{"custom CIAM alias preserved", "custom.example.com.", "contoso.ciamlogin.com", false},
		{"Microsoft unrelated alias preserved", "login.microsoftonline.com.", "alias.example.com", false},
		{"appended suffix not eligible", "login.microsoftonline.com.example.com.", "eastus.login.microsoftonline.com", true},
	} {
		t.Run(test.name, func(t *testing.T) {
			const tenant = "11111111-2222-3333-4444-555555555555"
			authorityURI := "https://" + test.host + "/" + tenant
			discoveryURL := authorityURI + "/v2.0/.well-known/openid-configuration"
			metadataCalls := 0
			mockClient := mock.NewClient()
			attempts := 1
			if test.wantError {
				attempts = 2
			}
			for i := 0; i < attempts; i++ {
				instance := fmt.Sprintf(`{
					"tenant_discovery_endpoint": %q,
					"metadata": [{"preferred_network": %q, "preferred_cache": %q, "aliases": [%q, %q]}]
				}`, discoveryURL, test.host, test.host, test.host, test.issuer)
				mockClient.AppendResponse(mock.WithBody([]byte(instance)), mock.WithCallback(func(r *http.Request) {
					if r.Method != http.MethodGet || r.URL.Host != "login.microsoftonline.com" || r.URL.Path != "/common/discovery/instance" {
						t.Fatalf("unexpected instance discovery request: %s %s", r.Method, r.URL)
					}
					metadataCalls++
				}))
				document := fmt.Sprintf(`{
					"issuer": "https://%s/%s/v2.0",
					"authorization_endpoint": "%s/oauth2/v2.0/authorize",
					"token_endpoint": "%s/oauth2/v2.0/token"
				}`, test.issuer, tenant, authorityURI, authorityURI)
				mockClient.AppendResponse(mock.WithBody([]byte(document)), mock.WithCallback(func(r *http.Request) {
					if r.Method != http.MethodGet || strings.TrimSuffix(r.URL.String(), "?") != discoveryURL {
						t.Fatalf("discovery origin changed or downstream request sent: %s %s", r.Method, r.URL)
					}
					metadataCalls++
				}))
			}
			cred, err := NewCredFromSecret(fakeSecret)
			if err != nil {
				t.Fatal(err)
			}
			client, err := New(authorityURI, fakeClientID, cred, WithHTTPClient(mockClient))
			if err != nil {
				t.Fatal(err)
			}
			for i := 1; i <= 2; i++ {
				result, err := client.AuthCodeURL(context.Background(), fakeClientID, localhost, tokenScope)
				if test.wantError {
					want := fmt.Sprintf("ResolveEndpoints(): TenantDiscoveryResponse: issuer 'https://%s/%s/v2.0' does not match authority '%s/' or any trusted/alias rule", test.issuer, tenant, authorityURI)
					if err == nil || err.Error() != want || result != "" || metadataCalls != 2*i {
						t.Fatalf("attempt %d: result=%q error=%v metadataCalls=%d, want native rejection without endpoint caching", i, result, err, metadataCalls)
					}
				} else if err != nil || !strings.HasPrefix(result, authorityURI+"/oauth2/v2.0/authorize?") || metadataCalls != 2 {
					t.Fatalf("attempt %d: result=%q error=%v metadataCalls=%d, want unchanged origin and cached endpoints", i, result, err, metadataCalls)
				}
			}
		})
	}
}

func TestAcquireTokenByCredentialWithCache(t *testing.T) {
	cred, err := NewCredFromSecret(fakeSecret)
	if err != nil {
		t.Fatal(err)
	}
	tenant := "tenant"
	lmo := "login.microsoftonline.com"
	mockClient := mock.NewClient()

	mockClient.AppendResponse(mock.WithBody(mock.GetInstanceDiscoveryBody(lmo, "tenant")))
	client, err := New(fmt.Sprintf(authorityFmt, lmo, tenant), fakeClientID, cred, WithHTTPClient(mockClient))
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	mockClient.AppendResponse(mock.WithBody(mock.GetTenantDiscoveryBody(lmo, tenant)))
	mockClient.AppendResponse(mock.WithBody(mock.GetAccessTokenBody(tenant, "", "", "", 3600, 0)))

	token, err := client.AcquireTokenByCredential(ctx, tokenScope, WithTenantID(tenant))
	if err != nil {
		t.Fatal(err)
	}
	if token.AccessToken != tenant {
		t.Fatalf("expected token to be %s, got %s", tenant, token.AccessToken)
	}

	// calling the acquire token by credential again to get from cache
	token, err = client.AcquireTokenByCredential(ctx, tokenScope, WithTenantID(tenant))
	if err != nil {
		t.Fatal(err)
	}
	if token.AccessToken != tenant {
		t.Fatalf("expected token to be %s, got %s", tenant, token.AccessToken)
	}
	if token.Metadata.TokenSource != TokenSourceCache {
		t.Fatalf("expected token source to be cache, got %d", token.Metadata.TokenSource)
	}
	for _, forceRefresh := range []bool{false, true} {
		_, err = client.AcquireTokenSilent(ctx, tokenScope, WithTenantID(tenant), WithForceRefresh(forceRefresh))
		if err == nil || !strings.Contains(err.Error(), "AcquireTokenByCredential") {
			t.Fatalf("silent app acquisition must explain how to acquire an app token, got %v", err)
		}
	}

}

func TestAcquireTokenByCredentialForceRefresh(t *testing.T) {
	secret, err := NewCredFromSecret(fakeSecret)
	if err != nil {
		t.Fatal(err)
	}
	pem, err := os.ReadFile(filepath.Join("..", "testdata", "test-cert.pem"))
	if err != nil {
		t.Fatal(err)
	}
	certs, key, err := CertFromPEM(pem, "")
	if err != nil {
		t.Fatal(err)
	}
	certificate, err := NewCredFromCert(certs, key)
	if err != nil {
		t.Fatal(err)
	}

	for name, cred := range map[string]Credential{"secret": secret, "certificate": certificate} {
		t.Run(name, func(t *testing.T) {
			for _, tt := range []struct {
				name         string
				forceRefresh bool
				claims       string
			}{
				{name: "false uses cache"},
				{name: "true bypasses cache", forceRefresh: true},
				{name: "true preserves claims", forceRefresh: true, claims: `{"access_token":{"auth_time":{"essential":true}}}`},
				{name: "false preserves claims bypass", claims: `{"access_token":{"auth_time":{"essential":true}}}`},
			} {
				t.Run(tt.name, func(t *testing.T) {
					testAcquireTokenByCredentialForceRefresh(t, cred, tt.forceRefresh, tt.claims)
				})
			}
		})
	}
}

func testAcquireTokenByCredentialForceRefresh(t *testing.T, cred Credential, forceRefresh bool, claims string) {
	t.Helper()
	const host, tenant = "login.microsoftonline.com", "other-tenant"
	mockClient := mock.NewClient()
	mockClient.AppendResponse(mock.WithBody(mock.GetTenantDiscoveryBody(host, tenant)))
	mockClient.AppendResponse(mock.WithBody(mock.GetAccessTokenBody("cached", "", "", "", 3600, 0)))
	client, err := New(fmt.Sprintf(authorityFmt, host, "home-tenant"), fakeClientID, cred,
		WithHTTPClient(mockClient), WithInstanceDiscovery(false))
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if _, err := client.AcquireTokenByCredential(ctx, tokenScope, WithTenantID(tenant)); err != nil {
		t.Fatal(err)
	}
	cached, err := client.AcquireTokenByCredential(ctx, tokenScope, WithTenantID(tenant))
	if err != nil {
		t.Fatal(err)
	}
	if cached.AccessToken != "cached" || cached.Metadata.TokenSource != TokenSourceCache {
		t.Fatalf("expected cached token, got %+v", cached)
	}

	mockClient.AppendResponse(mock.WithBody(mock.GetAccessTokenBody("fresh", "", "", "", 3600, 0)),
		mock.WithCallback(func(req *http.Request) {
			verifyCredentialRefreshRequest(t, req, tenant, claims)
		}))
	result, err := client.AcquireTokenByCredential(ctx, tokenScope,
		WithTenantID(tenant), WithForceRefresh(forceRefresh), WithClaims(claims))
	if err != nil {
		t.Fatal(err)
	}
	wantToken, wantSource := "cached", TokenSourceCache
	if forceRefresh || claims != "" {
		wantToken, wantSource = "fresh", TokenSourceIdentityProvider
	}
	if result.AccessToken != wantToken || result.Metadata.TokenSource != wantSource {
		t.Fatalf("got token %q source %v, want %q source %v",
			result.AccessToken, result.Metadata.TokenSource, wantToken, wantSource)
	}
	result, err = client.AcquireTokenByCredential(ctx, tokenScope, WithTenantID(tenant))
	if err != nil {
		t.Fatal(err)
	}
	if result.AccessToken != wantToken || result.Metadata.TokenSource != TokenSourceCache {
		t.Fatalf("expected %q from cache after acquisition, got %+v", wantToken, result)
	}
}

func verifyCredentialRefreshRequest(t *testing.T, req *http.Request, tenant, claims string) {
	t.Helper()
	verifyForceRefreshRequest(t, req, tenant, map[string]string{
		"grant_type": "client_credentials", "claims": claims, "refresh_token": "",
	})
	if req.PostForm.Get("client_secret") == "" && req.PostForm.Get("client_assertion") == "" {
		t.Fatal("client-credentials acquisition must authenticate with the client's credentials")
	}
}

func verifyForceRefreshRequest(t *testing.T, req *http.Request, tenant string, want map[string]string) {
	t.Helper()
	if err := req.ParseForm(); err != nil {
		t.Fatal(err)
	}
	for key, value := range want {
		if got := req.PostForm.Get(key); got != value {
			t.Fatalf("%s = %q, want %q", key, got, value)
		}
	}
	if _, ok := req.PostForm["force_refresh"]; ok {
		t.Fatal("force_refresh must not be sent to the authority")
	}
	if req.URL.Path != "/"+tenant+"/oauth2/v2.0/token" {
		t.Fatalf("unexpected token endpoint %s", req.URL)
	}
}

func verifyForceRefreshResult(t *testing.T, result AuthResult, err error, wantToken string, wantSource TokenSource, wantError bool) {
	t.Helper()
	if wantError {
		if err == nil || result.AccessToken != "" {
			t.Fatalf("expected acquisition error without cached fallback, got %+v, error %v", result, err)
		}
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	if result.AccessToken != wantToken || result.Metadata.TokenSource != wantSource {
		t.Fatalf("expected %q from %v, got %+v", wantToken, wantSource, result)
	}
}

func TestAcquireTokenByCredentialForceRefreshFailure(t *testing.T) {
	cred, err := NewCredFromSecret(fakeSecret)
	if err != nil {
		t.Fatal(err)
	}
	const host, tenant = "login.microsoftonline.com", "tenant"
	mockClient := mock.NewClient()
	mockClient.AppendResponse(mock.WithBody(mock.GetTenantDiscoveryBody(host, tenant)))
	mockClient.AppendResponse(mock.WithBody(mock.GetAccessTokenBody("cached", "", "", "", 3600, 0)))
	client, err := New(fmt.Sprintf(authorityFmt, host, tenant), fakeClientID, cred,
		WithHTTPClient(mockClient), WithInstanceDiscovery(false))
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if _, err := client.AcquireTokenByCredential(ctx, tokenScope); err != nil {
		t.Fatal(err)
	}
	mockClient.AppendResponse(mock.WithHTTPStatusCode(http.StatusBadRequest),
		mock.WithBody([]byte(`{"error":"invalid_client","error_description":"refresh failed"}`)))
	result, err := client.AcquireTokenByCredential(ctx, tokenScope, WithForceRefresh(true))
	if err == nil || result.AccessToken != "" {
		t.Fatalf("expected refresh error without cached fallback, got token %q, error %v", result.AccessToken, err)
	}
	result, err = client.AcquireTokenByCredential(ctx, tokenScope)
	if err != nil {
		t.Fatal(err)
	}
	if result.AccessToken != "cached" || result.Metadata.TokenSource != TokenSourceCache {
		t.Fatalf("failed refresh must leave the existing cache entry intact, got %+v", result)
	}
}

func TestAcquireTokenByCredentialForceRefreshTokenProvider(t *testing.T) {
	calls := 0
	cred := NewCredFromTokenProvider(func(ctx context.Context, params TokenProviderParameters) (TokenProviderResult, error) {
		if params.Claims != "" {
			t.Fatalf("unexpected claims %q", params.Claims)
		}
		calls++
		return TokenProviderResult{AccessToken: fmt.Sprintf("token-%d", calls), ExpiresInSeconds: 3600}, nil
	})
	client, err := New("https://login.microsoftonline.com/tenant", fakeClientID, cred, WithHTTPClient(&errorClient{}))
	if err != nil {
		t.Fatal(err)
	}
	for i, force := range []bool{false, false, true, false} {
		result, err := client.AcquireTokenByCredential(context.Background(), tokenScope, WithForceRefresh(force))
		if err != nil {
			t.Fatal(err)
		}
		wantCalls := 1
		if i >= 2 {
			wantCalls = 2
		}
		if calls != wantCalls || result.AccessToken != fmt.Sprintf("token-%d", wantCalls) {
			t.Fatalf("step %d: provider calls = %d, token = %q", i, calls, result.AccessToken)
		}
	}
}

func TestInvalidMSALForceRegionIsRejectedBeforeHTTP(t *testing.T) {
	t.Setenv("MSAL_FORCE_REGION", "hostile.example/x")

	cred, err := NewCredFromSecret(fakeSecret)
	if err != nil {
		t.Fatal(err)
	}
	client, err := New(
		fmt.Sprintf(authorityFmt, "login.microsoftonline.com", "tenant"),
		fakeClientID,
		cred,
		WithHTTPClient(&errorClient{}),
	)
	if err != nil {
		t.Fatal(err)
	}

	if _, err := client.AcquireTokenByCredential(context.Background(), tokenScope); err == nil || !strings.Contains(err.Error(), "invalid region") {
		t.Fatalf("AcquireTokenByCredential() error = %v, want invalid region error", err)
	}
}

func TestRegionAutoEnable_EmptyRegion_EnvRegion(t *testing.T) {
	cred, err := NewCredFromSecret(fakeSecret)
	if err != nil {
		t.Fatal(err)
	}

	envRegion := "envRegion"
	if err := os.Setenv("MSAL_FORCE_REGION", envRegion); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.Unsetenv("MSAL_FORCE_REGION"); err != nil {
			t.Errorf("failed to unset MSAL_FORCE_REGION: %v", err)
		}
	})

	lmo := "login.microsoftonline.com"
	tenant := "tenant"
	mockClient := mock.NewClient()

	client, err := New(fmt.Sprintf(authorityFmt, lmo, tenant), fakeClientID, cred, WithHTTPClient(mockClient))
	if err != nil {
		t.Fatal(err)
	}

	if client.base.AuthParams.AuthorityInfo.Region != envRegion {
		t.Fatalf("wanted %q, got %q", envRegion, client.base.AuthParams.AuthorityInfo.Region)
	}
}

func TestRegionAutoEnable_SpecifiedEmptyRegion_EnvRegion(t *testing.T) {
	tests := []struct {
		name         string
		envRegion    string
		region       string
		resultRegion string
	}{
		{
			name:         "Region is empty, envRegion is set",
			envRegion:    "region",
			region:       "",
			resultRegion: "region",
		},
		{
			name:         "Region is set, envRegion is set",
			envRegion:    "region",
			region:       "setRegion",
			resultRegion: "setRegion",
		},
		{
			name:         "Region is set, envRegion is empty",
			envRegion:    "",
			region:       "setRegion",
			resultRegion: "setRegion",
		},
		{
			name:         "Disable region is set, envRegion is set",
			envRegion:    "region",
			region:       "DisableMsalForceRegion",
			resultRegion: "",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			cred, err := NewCredFromSecret(fakeSecret)
			if err != nil {
				t.Fatal(err)
			}
			if test.envRegion != "" {
				t.Setenv("MSAL_FORCE_REGION", test.envRegion)
			}
			lmo := "login.microsoftonline.com"
			tenant := "tenant"
			mockClient := mock.NewClient()

			client, err := New(fmt.Sprintf(authorityFmt, lmo, tenant), fakeClientID, cred, WithHTTPClient(mockClient), WithAzureRegion(test.region))
			if err != nil {
				t.Fatal(err)
			}

			if test.resultRegion == "DisableMsalForceRegion" {
				if client.base.AuthParams.AuthorityInfo.Region != "" {
					t.Fatalf("wanted %q, got %q", test.resultRegion, client.base.AuthParams.AuthorityInfo.Region)
				}
			} else if client.base.AuthParams.AuthorityInfo.Region != test.resultRegion {
				t.Fatalf("wanted %q, got %q", test.resultRegion, client.base.AuthParams.AuthorityInfo.Region)
			}
		})
	}
}

func TestAcquireTokenOnBehalfOf(t *testing.T) {
	// this test is an offline version of TestOnBehalfOf in integration_test.go
	cred, err := NewCredFromSecret(fakeSecret)
	if err != nil {
		t.Fatal(err)
	}
	lmo := "login.microsoftonline.com"
	tenant := "tenant"
	assertion := "assertion"
	mockClient := mock.NewClient()
	// TODO: OBO does instance discovery twice before first token request https://github.com/AzureAD/microsoft-authentication-library-for-go/issues/351
	mockClient.AppendResponse(mock.WithBody(mock.GetInstanceDiscoveryBody(lmo, tenant)))
	mockClient.AppendResponse(mock.WithBody(mock.GetTenantDiscoveryBody(lmo, tenant)))
	mockClient.AppendResponse(mock.WithBody(mock.GetAccessTokenBody(token, "", "rt", "", 86400, 43200)))

	client, err := New(fmt.Sprintf(authorityFmt, lmo, tenant), fakeClientID, cred, WithHTTPClient(mockClient))
	if err != nil {
		t.Fatal(err)
	}
	tk, err := client.AcquireTokenOnBehalfOf(context.Background(), assertion, tokenScope)
	if err != nil {
		t.Fatal(err)
	}
	if tk.AccessToken != token {
		t.Fatalf("wanted %q, got %q", token, tk.AccessToken)
	}
	// should return the cached access token
	tk, err = client.AcquireTokenOnBehalfOf(context.Background(), assertion, tokenScope)
	if err != nil {
		t.Fatal(err)
	}
	if tk.AccessToken != token {
		t.Fatalf("wanted %q, got %q", token, tk.AccessToken)
	}
	// new assertion should trigger new token request
	token2 := token + "2"
	mockClient.AppendResponse(mock.WithBody(mock.GetAccessTokenBody(token2, "", "rt", "", 86400, 43200)))
	tk, err = client.AcquireTokenOnBehalfOf(context.Background(), assertion+"2", tokenScope)
	if err != nil {
		t.Fatal(err)
	}
	if tk.AccessToken != token2 {
		t.Fatal("expected a new token")
	}
}

func TestAcquireTokenOnBehalfOfForceRefresh(t *testing.T) {
	for _, tt := range []struct {
		name         string
		forceRefresh bool
		claims       string
		fail         bool
	}{
		{name: "false uses cache"},
		{name: "true bypasses cache", forceRefresh: true},
		{name: "true preserves claims", forceRefresh: true, claims: `{"access_token":{"auth_time":{"essential":true}}}`},
		{name: "false preserves claims bypass", claims: `{"access_token":{"auth_time":{"essential":true}}}`},
		{name: "failure preserves cache", forceRefresh: true, fail: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			testAcquireTokenOnBehalfOfForceRefresh(t, tt.forceRefresh, tt.claims, tt.fail)
		})
	}
}

func testAcquireTokenOnBehalfOfForceRefresh(t *testing.T, forceRefresh bool, claims string, fail bool) {
	t.Helper()
	cred, err := NewCredFromSecret(fakeSecret)
	if err != nil {
		t.Fatal(err)
	}
	const host, tenant, assertion = "login.microsoftonline.com", "other-tenant", "user-assertion"
	mockClient := mock.NewClient()
	mockClient.AppendResponse(mock.WithBody(mock.GetTenantDiscoveryBody(host, tenant)))
	mockClient.AppendResponse(mock.WithBody(mock.GetAccessTokenBody("cached", "", "", "", 3600, 0)))
	client, err := New(fmt.Sprintf(authorityFmt, host, "home-tenant"), fakeClientID, cred,
		WithHTTPClient(mockClient), WithInstanceDiscovery(false))
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if _, err := client.AcquireTokenOnBehalfOf(ctx, assertion, tokenScope, WithTenantID(tenant)); err != nil {
		t.Fatal(err)
	}
	status, body := http.StatusOK, mock.GetAccessTokenBody("fresh", "", "", "", 3600, 0)
	if fail {
		status, body = http.StatusBadRequest, []byte(`{"error":"invalid_grant","error_description":"refresh failed"}`)
	}
	mockClient.AppendResponse(mock.WithHTTPStatusCode(status), mock.WithBody(body),
		mock.WithCallback(func(req *http.Request) {
			verifyForceRefreshRequest(t, req, tenant, map[string]string{
				"grant_type":          "urn:ietf:params:oauth:grant-type:jwt-bearer",
				"requested_token_use": "on_behalf_of",
				"assertion":           assertion,
				"client_secret":       fakeSecret,
				"claims":              claims,
			})
		}))
	result, err := client.AcquireTokenOnBehalfOf(ctx, assertion, tokenScope,
		WithTenantID(tenant), WithForceRefresh(forceRefresh), WithClaims(claims))
	wantToken, wantSource := "cached", TokenSourceCache
	if !fail && (forceRefresh || claims != "") {
		wantToken, wantSource = "fresh", TokenSourceIdentityProvider
	}
	verifyForceRefreshResult(t, result, err, wantToken, wantSource, fail)
	cached, err := client.AcquireTokenOnBehalfOf(ctx, assertion, tokenScope, WithTenantID(tenant))
	if err != nil {
		t.Fatal(err)
	}
	if cached.AccessToken != wantToken || cached.Metadata.TokenSource != TokenSourceCache {
		t.Fatalf("expected %q cached after acquisition, got %+v", wantToken, cached)
	}
}

func TestAcquireTokenOnBehalfOfCachedRefreshToken(t *testing.T) {
	for _, trigger := range []struct {
		name      string
		options   []AcquireOnBehalfOfOption
		claims    string
		expiresIn int
	}{
		{name: "force refresh", options: []AcquireOnBehalfOfOption{WithForceRefresh(true)}, expiresIn: 3600},
		{name: "claims", claims: `{"access_token":{"auth_time":{"essential":true}}}`, expiresIn: 3600},
		{name: "expired access token", expiresIn: -3600},
	} {
		t.Run(trigger.name, func(t *testing.T) {
			for _, outcome := range []struct {
				name        string
				refreshFail bool
				oboFail     bool
			}{
				{name: "redeem cached refresh token"},
				{name: "fall back to assertion", refreshFail: true},
				{name: "both grants fail", refreshFail: true, oboFail: true},
			} {
				t.Run(outcome.name, func(t *testing.T) {
					opts := append([]AcquireOnBehalfOfOption{WithClaims(trigger.claims)}, trigger.options...)
					testAcquireTokenOnBehalfOfCachedRefreshToken(t, opts, trigger.claims, trigger.expiresIn, outcome.refreshFail, outcome.oboFail)
				})
			}
		})
	}
}

func testAcquireTokenOnBehalfOfCachedRefreshToken(t *testing.T, opts []AcquireOnBehalfOfOption, claims string, expiresIn int, refreshFail, oboFail bool) {
	t.Helper()
	const host, tenant, assertion = "login.microsoftonline.com", "other-tenant", "user-assertion"
	cred, err := NewCredFromSecret(fakeSecret)
	if err != nil {
		t.Fatal(err)
	}
	mockClient := mock.NewClient()
	mockClient.AppendResponse(mock.WithBody(mock.GetTenantDiscoveryBody(host, tenant)))
	mockClient.AppendResponse(mock.WithBody(mock.GetAccessTokenBody("cached", "", "cached-refresh-token", "", expiresIn, 0)))
	client, err := New(fmt.Sprintf(authorityFmt, host, tenant), fakeClientID, cred,
		WithHTTPClient(mockClient), WithInstanceDiscovery(false))
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	cacheOBORefreshTestToken(t, client, assertion)
	status, body := http.StatusOK, mock.GetAccessTokenBody("fresh", "", "updated-refresh-token", "", 3600, 0)
	if refreshFail {
		status, body = http.StatusBadRequest, []byte(`{"error":"invalid_grant","error_description":"refresh token rejected"}`)
	}
	mockClient.AppendResponse(mock.WithHTTPStatusCode(status), mock.WithBody(body),
		mock.WithCallback(func(req *http.Request) {
			verifyForceRefreshRequest(t, req, tenant, map[string]string{
				"grant_type": "refresh_token", "refresh_token": "cached-refresh-token",
				"client_secret": fakeSecret, "claims": claims, "assertion": "", "requested_token_use": "",
			})
		}))
	if refreshFail {
		appendOBORefreshFallback(t, mockClient, tenant, assertion, claims, oboFail)
	}
	result, err := client.AcquireTokenOnBehalfOf(ctx, assertion, tokenScope, opts...)
	verifyForceRefreshResult(t, result, err, "fresh", TokenSourceIdentityProvider, oboFail)
	if oboFail {
		if !strings.Contains(err.Error(), "assertion rejected") {
			t.Fatalf("expected the OBO exchange error, got %v", err)
		}
		return
	}
	cached, err := client.AcquireTokenOnBehalfOf(ctx, assertion, tokenScope)
	verifyForceRefreshResult(t, cached, err, "fresh", TokenSourceCache, false)
}

func cacheOBORefreshTestToken(t *testing.T, client Client, assertion string) {
	t.Helper()
	// Allow the expired-token scenario to seed the cache, then restore real validation.
	original := storage.FakeValidate
	storage.FakeValidate = func(token storage.AccessToken) error {
		if token.Secret == "" {
			return errors.New("no cached access token")
		}
		return nil
	}
	defer func() { storage.FakeValidate = original }()
	if _, err := client.AcquireTokenOnBehalfOf(context.Background(), assertion, tokenScope); err != nil {
		t.Fatal(err)
	}
}

func appendOBORefreshFallback(t *testing.T, mockClient *mock.Client, tenant, assertion, claims string, fail bool) {
	t.Helper()
	status, body := http.StatusOK, mock.GetAccessTokenBody("fresh", "", "updated-refresh-token", "", 3600, 0)
	if fail {
		status, body = http.StatusBadRequest, []byte(`{"error":"invalid_grant","error_description":"assertion rejected"}`)
	}
	mockClient.AppendResponse(mock.WithHTTPStatusCode(status), mock.WithBody(body),
		mock.WithCallback(func(req *http.Request) {
			verifyForceRefreshRequest(t, req, tenant, map[string]string{
				"grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer", "requested_token_use": "on_behalf_of",
				"assertion": assertion, "client_secret": fakeSecret, "claims": claims, "refresh_token": "",
			})
		}))
}

func TestAcquireTokenOnBehalfOfProactiveRefreshUsesDelegatedGrant(t *testing.T) {
	originalNow := base.Now
	defer func() { base.Now = originalNow }()

	cred, err := NewCredFromSecret(fakeSecret)
	if err != nil {
		t.Fatal(err)
	}
	lmo := "login.microsoftonline.com"
	tenant := "tenant"
	assertion := "assertion"
	initialToken := "obo-initial"
	refreshedToken := "obo-refreshed"
	mockClient := mock.NewClient()
	mockClient.AppendResponse(mock.WithBody(mock.GetInstanceDiscoveryBody(lmo, tenant)))
	mockClient.AppendResponse(mock.WithBody(mock.GetTenantDiscoveryBody(lmo, tenant)))
	mockClient.AppendResponse(mock.WithBody(mock.GetAccessTokenBody(initialToken, "", "rt", "", 86400, 1)))

	client, err := New(fmt.Sprintf(authorityFmt, lmo, tenant), fakeClientID, cred, WithHTTPClient(mockClient))
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if _, err = client.AcquireTokenOnBehalfOf(ctx, assertion, tokenScope); err != nil {
		t.Fatal(err)
	}

	refreshedAt := originalNow().Add(2 * time.Second)
	base.Now = func() time.Time { return refreshedAt }
	mockClient.AppendResponse(mock.WithBody(mock.GetAccessTokenBody(refreshedToken, "", "rt", "", 86400, 0)), mock.WithCallback(func(req *http.Request) {
		if err := req.ParseForm(); err != nil {
			t.Fatal(err)
		}
		if got := req.Form.Get("grant_type"); got != "urn:ietf:params:oauth:grant-type:jwt-bearer" {
			t.Fatalf("expected on-behalf-of grant, got %q", got)
		}
		if got := req.Form.Get("requested_token_use"); got != "on_behalf_of" {
			t.Fatalf("expected on_behalf_of token use, got %q", got)
		}
		if got := req.Form.Get("assertion"); got != assertion {
			t.Fatalf("expected original user assertion %q, got %q", assertion, got)
		}
		if got := req.Form.Get("client_secret"); got != fakeSecret {
			t.Fatalf("expected client secret %q, got %q", fakeSecret, got)
		}
	}))

	result, err := client.AcquireTokenOnBehalfOf(ctx, assertion, tokenScope)
	if err != nil {
		t.Fatal(err)
	}
	if result.AccessToken != refreshedToken {
		t.Fatalf("expected refreshed token %q, got %q", refreshedToken, result.AccessToken)
	}
}

func checkAssertionRequest(t *testing.T, ctx context.Context, opts AssertionRequestOptions) {
	t.Helper()
	if ctx.Value(contextKey{}) != true {
		t.Fatal("callback received unexpected context")
	}
	if opts.ClientID != fakeClientID {
		t.Fatalf("unexpected client ID %q", opts.ClientID)
	}
	if opts.TokenEndpoint != fakeTokenEndpoint {
		t.Fatalf("unexpected token endpoint %q", opts.TokenEndpoint)
	}
}

func TestAcquireTokenByAssertionCallback(t *testing.T) {
	calls := 0
	ctx := context.WithValue(context.Background(), contextKey{}, true)
	getAssertion := func(c context.Context, o AssertionRequestOptions) (string, error) {
		checkAssertionRequest(t, c, o)
		calls++
		if calls < 4 {
			return "assertion", nil
		}
		return "", errors.New("expected error")
	}
	cred := NewCredFromAssertionCallback(getAssertion)
	client, err := fakeClient(accesstokens.TokenResponse{}, cred, fakeAuthority)
	if err != nil {
		t.Fatal(err)
	}
	sent := 0
	client.base.Token.AccessTokens.(*fake.AccessTokens).ValidateAssertion = func(s string) {
		if s != "assertion" {
			t.Fatal("callback assertion was changed")
		}
		sent++
	}
	for i := 0; i < 3; i++ {
		if calls != i {
			t.Fatalf("expected %d calls, got %d", i, calls)
		}
		_, err = client.AcquireTokenByCredential(ctx, tokenScope)
		if err != nil {
			t.Fatal(err)
		}
	}
	_, err = client.AcquireTokenByCredential(ctx, tokenScope)
	if err == nil || err.Error() != "expected error" {
		t.Fatalf("expected an error from the callback, got %v", err)
	}
	if sent != 3 {
		t.Fatalf("expected three unchanged assertions and no send after failure, got %d", sent)
	}
}

func TestAcquireTokenByAuthCode(t *testing.T) {
	cred, err := NewCredFromSecret(fakeSecret)
	if err != nil {
		t.Fatal(err)
	}
	for _, params := range []struct {
		upn, preferredUsername, utid string
	}{
		{"", "fakeuser@fakeplace.fake", "fake"},
		{"fakeuser@fakeplace.fake", "", ""},
	} {
		t.Run("", func(t *testing.T) {
			tr := accesstokens.TokenResponse{
				AccessToken:   token,
				RefreshToken:  refresh,
				ExpiresOn:     time.Now().Add(1 * time.Hour),
				ExtExpiresOn:  internalTime.DurationTime{T: time.Now().Add(1 * time.Hour)},
				GrantedScopes: accesstokens.Scopes{Slice: tokenScope},
				IDToken: accesstokens.IDToken{
					PreferredUsername: params.preferredUsername,
					UPN:               params.upn,
					Name:              "fake person",
					Oid:               "123-456",
					TenantID:          "fake",
					Subject:           "nothing",
					Issuer:            fakeAuthority,
					Audience:          "abc-123",
					ExpirationTime:    time.Now().Add(time.Hour).Unix(),
					IssuedAt:          time.Now().Add(-5 * time.Minute).Unix(),
					NotBefore:         time.Now().Add(-5 * time.Minute).Unix(),
					// NOTE: this is an invalid JWT however this doesn't cause a failure.
					// it simply falls back to calling Token.Refresh() which will obviously succeed.
					RawToken: "fake.raw.token",
				},
				ClientInfo: accesstokens.ClientInfo{
					UID:  "123-456",
					UTID: params.utid,
				},
			}

			client, err := fakeClient(tr, cred, fakeAuthority)
			if err != nil {
				t.Fatal(err)
			}
			_, err = client.AcquireTokenSilent(context.Background(), tokenScope)
			// first attempt should fail
			if err == nil {
				t.Fatal("unexpected nil error from AcquireTokenSilent")
			}
			tk, err := client.AcquireTokenByAuthCode(context.Background(), "fake_auth_code", "fake_redirect_uri", tokenScope)
			if err != nil {
				t.Fatal(err)
			}
			if tk.AccessToken != token {
				t.Fatalf("unexpected access token %s", tk.AccessToken)
			}
			account, err := client.Account(context.Background(), tk.Account.HomeAccountID)
			if err != nil {
				t.Fatal(err)
			}
			if params.utid == "" {
				if actual := account.HomeAccountID; actual != "123-456.123-456" {
					t.Fatalf("expected %q, got %q", "123-456.123-456", actual)
				}
			} else {
				if actual := account.HomeAccountID; actual != "123-456.fake" {
					t.Fatalf("expected %q, got %q", "123-456.fake", actual)
				}
			}
			if account.PreferredUsername != "fakeuser@fakeplace.fake" {
				t.Fatal("Unexpected Account.PreferredUsername")
			}
			// second attempt should return the cached token
			tk, err = client.AcquireTokenSilent(context.Background(), tokenScope, WithSilentAccount(account))
			if err != nil {
				t.Fatal(err)
			}
			if tk.AccessToken != token {
				t.Fatalf("unexpected access token %s", tk.AccessToken)
			}
		})
	}
}

func TestAcquireTokenSilentForceRefresh(t *testing.T) {
	for _, tt := range []struct {
		name         string
		forceRefresh bool
		fail         bool
		noRefresh    bool
	}{
		{name: "false uses cache"},
		{name: "true bypasses cache", forceRefresh: true},
		{name: "failure preserves cache", forceRefresh: true, fail: true},
		{name: "no refresh token", forceRefresh: true, noRefresh: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			testAcquireTokenSilentForceRefresh(t, tt.forceRefresh, tt.fail, tt.noRefresh)
		})
	}
}

func testAcquireTokenSilentForceRefresh(t *testing.T, forceRefresh, fail, noRefresh bool) {
	t.Helper()
	const host, tenant = "login.microsoftonline.com", "other-tenant"
	clientInfo := base64.RawStdEncoding.EncodeToString([]byte(`{"uid":"uid","utid":"other-tenant"}`))
	idToken := mock.GetIDToken(tenant, fmt.Sprintf(authorityFmt, host, tenant))
	refreshToken := "refresh-token"
	if noRefresh {
		refreshToken = ""
	}
	cred, err := NewCredFromSecret(fakeSecret)
	if err != nil {
		t.Fatal(err)
	}
	mockClient := mock.NewClient()
	mockClient.AppendResponse(mock.WithBody(mock.GetTenantDiscoveryBody(host, tenant)))
	mockClient.AppendResponse(mock.WithBody(mock.GetAccessTokenBody("cached", idToken, refreshToken, clientInfo, 3600, 0)))
	client, err := New(fmt.Sprintf(authorityFmt, host, "home-tenant"), fakeClientID, cred,
		WithHTTPClient(mockClient), WithInstanceDiscovery(false))
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	initial, err := client.AcquireTokenByAuthCode(ctx, "code", "https://localhost", tokenScope, WithTenantID(tenant))
	if err != nil {
		t.Fatal(err)
	}
	status, body := http.StatusOK, mock.GetAccessTokenBody("fresh", idToken, "updated-refresh-token", clientInfo, 3600, 0)
	if fail {
		status, body = http.StatusBadRequest, []byte(`{"error":"invalid_grant","error_description":"refresh failed"}`)
	}
	calls := 0
	mockClient.AppendResponse(mock.WithHTTPStatusCode(status), mock.WithBody(body),
		mock.WithCallback(func(req *http.Request) {
			calls++
			verifyForceRefreshRequest(t, req, tenant, map[string]string{
				"grant_type": "refresh_token", "refresh_token": refreshToken, "client_secret": fakeSecret,
			})
		}))
	result, err := client.AcquireTokenSilent(ctx, tokenScope,
		WithSilentAccount(initial.Account), WithTenantID(tenant), WithForceRefresh(forceRefresh))
	wantToken, wantSource, wantCalls := "cached", TokenSourceCache, 0
	if forceRefresh && !noRefresh {
		wantCalls = 1
		if !fail {
			wantToken, wantSource = "fresh", TokenSourceIdentityProvider
		}
	}
	verifyForceRefreshResult(t, result, err, wantToken, wantSource, fail || noRefresh)
	if noRefresh && (!strings.Contains(err.Error(), "no cached refresh token") || !strings.Contains(err.Error(), "authenticate")) {
		t.Fatalf("missing refresh token must explain how to recover, got %v", err)
	}
	if calls != wantCalls {
		t.Fatalf("endpoint calls = %d, want %d", calls, wantCalls)
	}
	cached, err := client.AcquireTokenSilent(ctx, tokenScope, WithSilentAccount(initial.Account), WithTenantID(tenant))
	if err != nil {
		t.Fatal(err)
	}
	if cached.AccessToken != wantToken || cached.Metadata.TokenSource != TokenSourceCache {
		t.Fatalf("expected %q cached after acquisition, got %+v", wantToken, cached)
	}
}

func TestAcquireTokenByAuthCodeTokenExpiry(t *testing.T) {
	accessToken := "initial-access-token"
	newAccessToken := "new-access-token"
	homeTenant := "home-tenant"
	clientInfo := base64.RawStdEncoding.EncodeToString([]byte(
		fmt.Sprintf(`{"uid":"uid","utid":"%s"}`, homeTenant),
	))
	lmo := "login.microsoftonline.com"

	originalTime := base.Now
	defer func() {
		base.Now = originalTime
	}()

	cred, err := NewCredFromSecret(fakeSecret)
	if err != nil {
		t.Fatal(err)
	}

	mockClient := mock.NewClient()
	mockClient.AppendResponse(mock.WithBody(mock.GetTenantDiscoveryBody(lmo, "common")))
	mockClient.AppendResponse(mock.WithBody(mock.GetAccessTokenBody(accessToken, mock.GetIDToken(homeTenant, fmt.Sprintf(authorityFmt, lmo, homeTenant)), "rt", clientInfo, 36000, 1000)))
	mockClient.AppendResponse(mock.WithBody(mock.GetAccessTokenBody(newAccessToken, mock.GetIDToken(homeTenant, fmt.Sprintf(authorityFmt, lmo, homeTenant)), "rt", clientInfo, 36000, 1000)), mock.WithCallback(func(req *http.Request) {
		if err := req.ParseForm(); err != nil {
			t.Fatal(err)
		}
		if got := req.Form.Get("grant_type"); got != "refresh_token" {
			t.Fatalf("expected refresh token grant, got %q", got)
		}
		if got := req.Form.Get("refresh_token"); got != "rt" {
			t.Fatalf("expected refresh token %q, got %q", "rt", got)
		}
	}))

	client, err := New(fmt.Sprintf(authorityFmt, lmo, "common"), fakeClientID, cred, WithHTTPClient(mockClient), WithInstanceDiscovery(false))
	if err != nil {
		t.Fatal(err)
	}

	// Acquire token using auth code
	ar, err := client.AcquireTokenByAuthCode(context.Background(), "code", "https://localhost", tokenScope)
	if err != nil {
		t.Fatal(err)
	}
	if ar.AccessToken != accessToken {
		t.Fatalf("expected %q, got %q", accessToken, ar.AccessToken)
	}

	account := ar.Account

	// First silent call should return cached token
	ar, err = client.AcquireTokenSilent(context.Background(), tokenScope, WithSilentAccount(account))
	if err != nil {
		t.Fatal(err)
	}
	if ar.AccessToken != accessToken {
		t.Fatalf("expected %q, got %q", accessToken, ar.AccessToken)
	}
	if ar.Metadata.TokenSource != base.TokenSourceCache {
		t.Fatalf("expected token source %v, got %v", base.TokenSourceCache, ar.Metadata.TokenSource)
	}

	// Move time forward past RefreshOn (1001 seconds)
	fixedTime := time.Now().Add(time.Duration(1001) * time.Second)
	base.Now = func() time.Time {
		return fixedTime
	}

	// Second silent call should automatically refresh and return new token
	ar, err = client.AcquireTokenSilent(context.Background(), tokenScope, WithSilentAccount(account))
	if err != nil {
		t.Fatal(err)
	}
	if ar.AccessToken != newAccessToken {
		t.Fatalf("expected %q, got %q", newAccessToken, ar.AccessToken)
	}
	// Verify the token came from the identity provider (refresh), not cache
	if ar.Metadata.TokenSource != base.TokenSourceIdentityProvider {
		t.Fatalf("expected token source %v, got %v", base.TokenSourceIdentityProvider, ar.Metadata.TokenSource)
	}
}
func TestInvalidJsonErrFromResponse(t *testing.T) {
	cred, err := NewCredFromSecret(fakeSecret)
	if err != nil {
		t.Fatal(err)
	}
	tenant := "A"
	lmo := "login.microsoftonline.com"
	mockClient := mock.NewClient()

	mockClient.AppendResponse(mock.WithBody(mock.GetInstanceDiscoveryBody(lmo, tenant)))
	client, err := New(fmt.Sprintf(authorityFmt, lmo, tenant), fakeClientID, cred, WithHTTPClient(mockClient))
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	// cache an access token for each tenant. To simplify determining their provenance below, the value of each token is the ID of the tenant that provided it.
	if _, err = client.AcquireTokenSilent(ctx, tokenScope, WithTenantID(tenant)); err == nil {
		t.Fatal("silent auth should fail because the cache is empty")
	}
	mockClient.AppendResponse(mock.WithBody(mock.GetTenantDiscoveryBody(lmo, tenant)))
	body := fmt.Sprintf(
		`{"access_token": "%s","expires_in": %d,"expires_on": %d,"token_type": "Bearer"`,
		tenant, 3600, time.Now().Add(time.Duration(3600)*time.Second).Unix(),
	)
	mockClient.AppendResponse(mock.WithBody([]byte(body)))
	_, err = client.AcquireTokenByCredential(ctx, tokenScope, WithTenantID(tenant))
	if err == nil {
		t.Fatal("should have failed with InvalidJsonErr Response")
	}
	var ie errors.InvalidJsonErr
	if !errors.As(err, &ie) {
		t.Fatal("should have revieved a InvalidJsonErr, but got", err)
	}
}

func TestAcquireTokenSilentTenants(t *testing.T) {
	cred, err := NewCredFromSecret(fakeSecret)
	if err != nil {
		t.Fatal(err)
	}
	tenants := []string{"a", "b"}
	lmo := "login.microsoftonline.com"
	mockClient := mock.NewClient()

	mockClient.AppendResponse(mock.WithBody(mock.GetInstanceDiscoveryBody(lmo, tenants[0])))
	client, err := New(fmt.Sprintf(authorityFmt, lmo, tenants[0]), fakeClientID, cred, WithHTTPClient(mockClient))
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	// cache an access token for each tenant. To simplify determining their provenance below, the value of each token is the ID of the tenant that provided it.
	for _, tenant := range tenants {
		if _, err = client.AcquireTokenSilent(ctx, tokenScope, WithTenantID(tenant)); err == nil {
			t.Fatal("silent auth should fail because the cache is empty")
		}
		mockClient.AppendResponse(mock.WithBody(mock.GetTenantDiscoveryBody(lmo, tenant)))
		mockClient.AppendResponse(mock.WithBody(mock.GetAccessTokenBody(tenant, "", "", "", 3600, 0)))
		if _, err := client.AcquireTokenByCredential(ctx, tokenScope, WithTenantID(tenant)); err != nil {
			t.Fatal(err)
		}
	}
	// cache should return the correct access token for each tenant
	for _, tenant := range tenants {
		ar, err := client.AcquireTokenByCredential(ctx, tokenScope, WithTenantID(tenant))
		if err != nil {
			t.Fatal(err)
		}
		if ar.AccessToken != tenant {
			t.Fatalf(`expected "%s", got "%s"`, tenant, ar.AccessToken)
		}
	}
}

func TestADFSTokenCaching(t *testing.T) {
	cred, err := NewCredFromSecret(fakeSecret)
	if err != nil {
		t.Fatal(err)
	}
	client, err := New("https://fake_authority/adfs", "clientID", cred)
	if err != nil {
		t.Fatal(err)
	}
	fakeAT := fake.AccessTokens{
		AccessToken: accesstokens.TokenResponse{
			AccessToken:   "at1",
			RefreshToken:  "rt",
			TokenType:     "bearer",
			ExpiresOn:     time.Now().Add(time.Hour),
			ExtExpiresOn:  internalTime.DurationTime{T: time.Now().Add(time.Hour)},
			GrantedScopes: accesstokens.Scopes{Slice: tokenScope},
			IDToken: accesstokens.IDToken{
				ExpirationTime: time.Now().Add(time.Hour).Unix(),
				Name:           "A",
				RawToken:       "x.e30",
				Subject:        "A",
				TenantID:       "tenant",
				UPN:            "A",
			},
		},
	}
	client.base.Token.AccessTokens = &fakeAT
	client.base.Token.Authority = &fake.Authority{
		InstanceResp: authority.InstanceDiscoveryResponse{
			Metadata: []authority.InstanceDiscoveryMetadata{
				{Aliases: []string{"fake_authority"}},
			},
		},
	}
	client.base.Token.Resolver = &fake.ResolveEndpoints{}
	ctx := context.Background()
	ar1, err := client.AcquireTokenByAuthCode(ctx, "code", "http://localhost", tokenScope)
	if err != nil {
		t.Fatal(err)
	}

	// simulate authenticating a different user
	fakeAT.AccessToken.AccessToken = "at2"
	fakeAT.AccessToken.TokenType = "bearer"
	fakeAT.AccessToken.IDToken.Name = "B"
	fakeAT.AccessToken.IDToken.PreferredUsername = "B"
	fakeAT.AccessToken.IDToken.Subject = "B"
	fakeAT.AccessToken.IDToken.UPN = "B"
	ar2, err := client.AcquireTokenByAuthCode(ctx, "code", "http://localhost", tokenScope)
	if err != nil {
		t.Fatal(err)
	}
	if ar1.AccessToken == ar2.AccessToken {
		t.Fatal("expected different access tokens")
	}

	// cache should now have an access token for each account
	for _, ar := range []AuthResult{ar1, ar2} {
		actual, err := client.AcquireTokenSilent(ctx, tokenScope, WithSilentAccount(ar.Account))
		if err != nil {
			t.Fatal(err)
		}
		if actual.AccessToken != ar.AccessToken {
			t.Fatalf("expected %q, got %q", ar.AccessToken, actual.AccessToken)
		}
	}
}

func TestAuthorityValidation(t *testing.T) {
	cred, err := NewCredFromSecret(fakeSecret)
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range []string{"", "https://login.microsoftonline.com", "http://login.microsoftonline.com/tenant"} {
		t.Run(a, func(t *testing.T) {
			_, err := New(a, fakeClientID, cred)
			if err == nil || !strings.Contains(err.Error(), "authority") {
				t.Fatalf("expected an error about the invalid authority, got %v", err)
			}
		})
	}
}

func TestInvalidCredential(t *testing.T) {
	for _, cred := range []Credential{
		{},
		NewCredFromAssertionCallback(nil),
	} {
		t.Run("", func(t *testing.T) {
			_, err := New(fakeAuthority, fakeClientID, cred)
			if err == nil {
				t.Fatal("expected an error")
			}
		})
	}
}

func TestNewCredFromCert(t *testing.T) {
	for _, file := range []struct {
		path          string
		numCerts      int
		testAuthority string
	}{
		{"../testdata/test-cert.pem", 1, fakeAuthority},
		{"../testdata/test-cert.pem", 1, "https://fs.msidlab8.com/adfs"},
		{"../testdata/test-cert.pem", 1, "https://some.url.dsts.core.azure-test.net/dstsv2/7a433bfc-2514-4697-b467-e0933190487f"},
		{"../testdata/test-cert-chain.pem", 2, fakeAuthority},
		{"../testdata/test-cert-chain-reverse.pem", 2, fakeAuthority},
	} {
		pemData, err := os.ReadFile(filepath.Clean(file.path))
		if err != nil {
			t.Fatal(err)
		}
		certs, key, err := CertFromPEM(pemData, "")
		if err != nil {
			t.Fatal(err)
		}
		if len(certs) != file.numCerts {
			t.Fatalf("expected %d certs, got %d", file.numCerts, len(certs))
		}
		expectedCerts := make(map[string]struct{}, len(certs))
		for _, cert := range certs {
			expectedCerts[base64.StdEncoding.EncodeToString(cert.Raw)] = struct{}{}
		}
		k, ok := key.(*rsa.PrivateKey)
		if !ok {
			t.Fatal("expected an RSA private key")
		}
		verifyingKey := &k.PublicKey
		cred, err := NewCredFromCert(certs, key)
		if err != nil {
			t.Fatal(err)
		}
		for _, sendX5c := range []bool{false, true} {
			opts := []Option{}
			if sendX5c {
				opts = append(opts, WithX5C())
			}
			t.Run(fmt.Sprintf("%s/%v", filepath.Base(file.path), sendX5c), func(t *testing.T) {
				client, err := fakeClient(accesstokens.TokenResponse{
					AccessToken:   token,
					ExpiresOn:     time.Now().Add(time.Hour),
					GrantedScopes: accesstokens.Scopes{Slice: tokenScope},
				}, cred, file.testAuthority, opts...)
				if err != nil {
					t.Fatal(err)
				}
				// the test fake passes assertions generated by the credential to this function
				validated := false
				client.base.Token.AccessTokens.(*fake.AccessTokens).ValidateAssertion = func(s string) {
					validated = true
					tk, err := jwt.Parse(s, func(tk *jwt.Token) (interface{}, error) {
						algo := jwt.SigningMethodPS256.Alg()
						if file.testAuthority != fakeAuthority {
							algo = jwt.SigningMethodRS256.Alg()
						}
						if tk.Method.Alg() != algo {
							t.Fatalf("unexpected signing method %v", tk.Method.Alg())
						}
						return verifyingKey, nil
					})
					if err != nil {
						t.Fatal(err)
					}
					if !tk.Valid {
						t.Fatal("token not valid")
					}
					thumbKey := "x5t#S256"
					digest := sha256.Sum256(cred.cert.Raw)
					expectedThumb := base64.StdEncoding.EncodeToString(digest[:])
					if file.testAuthority != fakeAuthority {
						thumbKey = "x5t"
						legacyDigest := sha1.Sum(cred.cert.Raw) // #nosec G401 -- assert the legacy x5t identifier, not the signature hash.
						expectedThumb = base64.StdEncoding.EncodeToString(legacyDigest[:])
					}
					if got := tk.Header[thumbKey]; got != expectedThumb {
						t.Fatalf("%s = %v; want %s", thumbKey, got, expectedThumb)
					}
					// x5c header should be set iff the sendX5c is true
					if x5c, ok := tk.Header["x5c"]; ok != sendX5c {
						t.Fatal("x5c should be set only when application passed WithX5C option")
					} else if ok {
						if x := len(x5c.([]interface{})); x > file.numCerts {
							t.Fatalf("x5c contains %d certs; expected %d", x, file.numCerts)
						}
						// x5c must contain all the file's certs, signing cert first
						for i, cert := range x5c.([]interface{}) {
							s := cert.(string)
							if _, ok := expectedCerts[s]; ok {
								delete(expectedCerts, s)
							} else {
								t.Fatal("x5c contains an unexpected cert")
							}
							if i == 0 {
								decoded, err := base64.StdEncoding.DecodeString(s)
								if err != nil {
									t.Fatal(err)
								}
								parsed, err := x509.ParseCertificate(decoded)
								if err != nil {
									t.Fatal(err)
								}
								if !verifyingKey.Equal(parsed.PublicKey) {
									t.Fatal("signing cert must appear first in x5c")
								}
							}
						}
						if len(expectedCerts) > 0 {
							t.Fatal("x5c header is missing a cert")
						}
					}
				}
				tk, err := client.AcquireTokenByCredential(context.Background(), tokenScope)
				if err != nil {
					t.Fatal(err)
				}
				if tk.AccessToken != token {
					t.Fatalf("unexpected access token %s", tk.AccessToken)
				}
				if !validated {
					t.Fatal("assertion validation function wasn't called")
				}
			})
		}
	}
}

func TestNewCredFromCertError(t *testing.T) {
	data, err := os.ReadFile("../testdata/test-cert.pem")
	if err != nil {
		t.Fatal(err)
	}
	certs, key, err := CertFromPEM(data, "")
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		certs []*x509.Certificate
		key   crypto.PrivateKey
	}{
		{nil, nil},
		{certs, nil},
		{nil, key},
		{[]*x509.Certificate{}, nil},
		{[]*x509.Certificate{}, key},
		{[]*x509.Certificate{nil}, nil},
		{[]*x509.Certificate{nil}, key},
	} {
		t.Run("", func(t *testing.T) {
			_, err := NewCredFromCert(test.certs, test.key)
			if err == nil {
				t.Fatal("expected an error")
			}
		})
	}

	// the key in this file doesn't match the cert loaded above
	if data, err = os.ReadFile("../testdata/test-cert-chain.pem"); err != nil {
		t.Fatal(err)
	}
	if _, key, err = CertFromPEM(data, ""); err != nil {
		t.Fatal(err)
	}
	if _, err = NewCredFromCert(certs, key); err == nil {
		t.Fatal("expected an error because key doesn't match certs")
	}
}

func TestNewCredFromCertInvalidDER(t *testing.T) {
	data, err := os.ReadFile("../testdata/test-cert.pem")
	if err != nil {
		t.Fatal(err)
	}
	certs, key, err := CertFromPEM(data, "")
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name string
		raw  []byte
	}{
		{"empty", nil},
		{"invalid", []byte("not a certificate")},
		{"trailing data", append(append([]byte(nil), certs[0].Raw...), 0)},
	} {
		for _, additional := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/additional=%v", test.name, additional), func(t *testing.T) {
				cert := *certs[0]
				cert.Raw = test.raw
				input := []*x509.Certificate{&cert}
				if additional {
					input = append([]*x509.Certificate{certs[0]}, input...)
				}
				if _, err := NewCredFromCert(input, key); err == nil {
					t.Fatal("expected an error for invalid certificate DER")
				}
			})
		}
	}
}

func TestNewCredFromCertUsesEncodedPublicKey(t *testing.T) {
	data, err := os.ReadFile("../testdata/test-cert.pem")
	if err != nil {
		t.Fatal(err)
	}
	certs, key, err := CertFromPEM(data, "")
	if err != nil {
		t.Fatal(err)
	}
	otherData, err := os.ReadFile("../testdata/test-cert-chain.pem")
	if err != nil {
		t.Fatal(err)
	}
	otherCerts, _, err := CertFromPEM(otherData, "")
	if err != nil {
		t.Fatal(err)
	}
	cert := *certs[0]
	cert.Raw = otherCerts[0].Raw
	if _, err := NewCredFromCert([]*x509.Certificate{&cert}, key); err == nil {
		t.Fatal("expected an error because the encoded certificate doesn't match the key")
	}
}

func TestNewCredFromCertCopiesCertificate(t *testing.T) {
	data, err := os.ReadFile("../testdata/test-cert.pem")
	if err != nil {
		t.Fatal(err)
	}
	certs, key, err := CertFromPEM(data, "")
	if err != nil {
		t.Fatal(err)
	}
	cred, err := NewCredFromCert(certs, key)
	if err != nil {
		t.Fatal(err)
	}
	certs[0].Raw[0] ^= 0xff
	certs[0].PublicKey = nil
	if _, err := x509.ParseCertificate(cred.cert.Raw); err != nil {
		t.Fatalf("caller mutation changed the credential certificate: %v", err)
	}
	if !key.(*rsa.PrivateKey).PublicKey.Equal(cred.cert.PublicKey) {
		t.Fatal("caller mutation changed the credential public key")
	}
	if base64.StdEncoding.EncodeToString(cred.cert.Raw) != cred.x5c[0] {
		t.Fatal("credential certificate differs from x5c")
	}
}

func TestNewCredFromTokenProvider(t *testing.T) {
	expectedToken := "expected token"
	called := false
	expiresIn := 18000
	refreshOn := expiresIn / 2
	key := struct{}{}
	//nolint:staticcheck // SA1029: intentional use of bool value in context for testing
	ctx := context.WithValue(context.Background(), key, true)
	cred := NewCredFromTokenProvider(func(c context.Context, tp exported.TokenProviderParameters) (exported.TokenProviderResult, error) {
		if called {
			t.Fatal("expected exactly one token provider invocation")
		}
		called = true
		if v := c.Value(key); v == nil || !v.(bool) {
			t.Fatal("callback received unexpected context")
		}
		if tp.CorrelationID == "" {
			t.Fatal("expected CorrelationID")
		}
		if v := fmt.Sprint(tp.Scopes); v != fmt.Sprint(tokenScope) {
			t.Fatalf(`unexpected scopes "%v"`, v)
		}
		return exported.TokenProviderResult{
			AccessToken:      expectedToken,
			ExpiresInSeconds: expiresIn,
			RefreshInSeconds: refreshOn,
		}, nil
	})
	client, err := New(fakeAuthority, fakeClientID, cred, WithHTTPClient(&errorClient{}))
	if err != nil {
		t.Fatal(err)
	}
	ar, err := client.AcquireTokenByCredential(ctx, tokenScope)
	if err != nil {
		t.Fatal(err)
	}
	if !called {
		t.Fatal("token provider wasn't invoked")
	}
	if !isTimeSame(ar.ExpiresOn, expiresIn) {
		t.Fatalf("expected ExpiresOn ~= %d seconds, got %d", expiresIn, ar.ExpiresOn.Second())
	}
	if !isTimeSame(ar.Metadata.RefreshOn, refreshOn) {
		t.Fatalf("expected RefreshOn ~= %d seconds from now, got %d", refreshOn, ar.Metadata.RefreshOn.Second())
	}

	if ar.AccessToken != expectedToken {
		t.Fatalf(`unexpected token "%s"`, ar.AccessToken)
	}
	ar, err = client.AcquireTokenByCredential(context.Background(), tokenScope)
	if err != nil {
		t.Fatal(err)
	}
	if ar.AccessToken != expectedToken {
		t.Fatalf(`unexpected token "%s"`, ar.AccessToken)
	}
}
func TestRefreshInMultipleRequests(t *testing.T) {
	cred, err := NewCredFromSecret(fakeSecret)
	if err != nil {
		t.Fatal(err)
	}
	firstToken := "first token"
	secondToken := "new token"
	lmo := "login.microsoftonline.com"
	refreshIn := 43200
	expiresIn := 86400

	originalTime := base.Now
	defer func() {
		base.Now = originalTime
	}()
	// Create a mock client and append mock responses
	mockClient := mock.NewClient()

	mockClient.AppendResponse(mock.WithBody(mock.GetTenantDiscoveryBody(lmo, "firstTenant")))
	mockClient.AppendResponse(
		mock.WithBody([]byte(fmt.Sprintf(`{"access_token":%q,"expires_in":%d,"refresh_in":%d,"token_type":"Bearer"}`, firstToken, expiresIn, refreshIn))),
	)
	mockClient.AppendResponse(mock.WithBody(mock.GetTenantDiscoveryBody(lmo, "secondTenant")))
	mockClient.AppendResponse(
		mock.WithBody([]byte(fmt.Sprintf(`{"access_token":%q,"expires_in":%d,"refresh_in":%d,"token_type":"Bearer"}`, firstToken, expiresIn, refreshIn))),
	)
	// Create the client instance
	client, err := New(fmt.Sprintf(authorityFmt, lmo, "firstTenant"), fakeClientID, cred, WithHTTPClient(mockClient), WithInstanceDiscovery(false))
	if err != nil {
		t.Fatal(err)
	}
	// Acquire the first token for first tenant
	ar, err := client.AcquireTokenByCredential(context.Background(), tokenScope, WithTenantID("firstTenant"))
	if err != nil {
		t.Fatal(err)
	}
	// Assert the first token is returned
	if ar.AccessToken != firstToken {
		t.Fatalf("wanted %q, got %q", firstToken, ar.AccessToken)
	}
	// Acquire the first token for second tenant
	arSecond, err := client.AcquireTokenByCredential(context.Background(), tokenScope, WithTenantID("secondTenant"))
	if err != nil {
		t.Fatal(err)
	}
	if arSecond.AccessToken != firstToken {
		t.Fatalf("wanted %q, got %q", firstToken, arSecond.AccessToken)
	}
	fixedTime := time.Now().Add(time.Duration(43400) * time.Second)
	base.Now = func() time.Time {
		return fixedTime
	}
	var wg sync.WaitGroup
	ch := make(chan error, 1)
	firstTenantChecker := false
	secondTenantChecker := false
	respond := func(r *http.Request) {
		if s := strings.SplitN(r.URL.Path, "/", 3); len(s) == 3 {
			switch s[1] {
			case "firstTenant":
				firstTenantChecker = true
			case "secondTenant":
				secondTenantChecker = true
			default:
				t.Error("unexpected token request URL: " + r.URL.String())
			}
		} else {
			t.Error("unexpected token request URL: " + r.URL.String())
		}
	}
	body := []byte(fmt.Sprintf(`{"access_token":%q,"expires_in":%d,"refresh_in":%d,"token_type":"Bearer"}`, secondToken, expiresIn, refreshIn+44200))
	mockClient.AppendResponse(mock.WithBody(body), mock.WithCallback(respond))
	mockClient.AppendResponse(mock.WithBody(body), mock.WithCallback(respond))

	for i := 0; i < 10000; i++ {
		wg.Add(2)
		go func() {
			defer wg.Done()
			_, err := client.AcquireTokenByCredential(context.Background(), tokenScope, WithTenantID("firstTenant"))
			if err != nil {
				select {
				case ch <- err:
				default:
				}
				return
			}
		}()
		go func() {
			defer wg.Done()
			_, err := client.AcquireTokenByCredential(context.Background(), tokenScope, WithTenantID("secondTenant"))
			if err != nil {
				select {
				case ch <- err:
				default:
				}
				return
			}
		}()
	}
	wg.Wait()
	select {
	case err := <-ch:
		t.Fatal(err)
	default:
	}
	if !secondTenantChecker && !firstTenantChecker {
		t.Error("Error should be called at least once")
	}
}

func TestConcurrentRequests(t *testing.T) {
	cred, err := NewCredFromSecret(fakeSecret)
	if err != nil {
		t.Fatal(err)
	}
	firstToken := "first token"
	lmo := "login.microsoftonline.com"
	refreshIn := 43200
	expiresIn := 86400

	originalTime := base.Now
	defer func() {
		base.Now = originalTime
	}()
	// Create a mock client and append mock responses
	mockClient := mock.NewClient()

	mockClient.AppendResponse(mock.WithBody(mock.GetTenantDiscoveryBody(lmo, "firstTenant")))
	mockClient.AppendResponse(
		mock.WithBody([]byte(fmt.Sprintf(`{"access_token":%q,"expires_in":%d,"refresh_in":%d,"token_type":"Bearer"}`, firstToken, expiresIn, refreshIn))),
	)
	mockClient.AppendResponse(mock.WithBody(mock.GetTenantDiscoveryBody(lmo, "secondTenant")))
	mockClient.AppendResponse(
		mock.WithBody([]byte(fmt.Sprintf(`{"access_token":%q,"expires_in":%d,"refresh_in":%d,"token_type":"Bearer"}`, firstToken, expiresIn, refreshIn))),
	)
	// Create the client instance
	client, err := New(fmt.Sprintf(authorityFmt, lmo, "firstTenant"), fakeClientID, cred, WithHTTPClient(mockClient), WithInstanceDiscovery(false))
	if err != nil {
		t.Fatal(err)
	}
	// Acquire the first token for first tenant
	ar, err := client.AcquireTokenByCredential(context.Background(), tokenScope, WithTenantID("firstTenant"))
	if err != nil {
		t.Fatal(err)
	}
	// Assert the first token is returned
	if ar.AccessToken != firstToken {
		t.Fatalf("wanted %q, got %q", firstToken, ar.AccessToken)
	}
	// Acquire the first token for second tenant
	arSecond, err := client.AcquireTokenByCredential(context.Background(), tokenScope, WithTenantID("secondTenant"))
	if err != nil {
		t.Fatal(err)
	}
	if arSecond.AccessToken != firstToken {
		t.Fatalf("wanted %q, got %q", firstToken, arSecond.AccessToken)
	}
	fixedTime := time.Now().Add(time.Duration(43400) * time.Second)
	base.Now = func() time.Time {
		return fixedTime
	}
	present := make(chan string, 2)
	proceed := make(chan struct{})
	wg := sync.WaitGroup{}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for _, tenant := range []string{"firstTenant", "secondTenant"} {
		wg.Add(1)
		mockClient.AppendResponse(
			mock.WithBody(mock.GetAccessTokenBody(tenant, "", "", "", expiresIn, refreshIn)),
			mock.WithCallback(func(r *http.Request) {
				if s := strings.SplitN(r.URL.Path, "/", 3); len(s) == 3 {
					present <- s[1]
					<-proceed
				} else {
					t.Error("unexpected token request URL: " + r.URL.String())
				}
			}),
		)
		go func(id string) {
			defer wg.Done()
			if _, err := client.AcquireTokenByCredential(ctx, tokenScope, WithTenantID(id)); err != nil {
				t.Error("Unexpected error", err)
			}
		}(tenant)
	}
	for a, b := false, false; !a || !b; {
		select {
		case <-ctx.Done():
			t.Fatal("timed out waiting for both goroutines to refresh")
		case g := <-present:
			switch g {
			case "firstTenant":
				a = true
			case "secondTenant":
				b = true
			default:
				t.Fatal("unexpected goroutine: " + g)
			}
			proceed <- struct{}{}
		}
	}
	close(proceed)
	wg.Wait()
}

func TestRefreshIn(t *testing.T) {
	cred, err := NewCredFromSecret(fakeSecret)
	if err != nil {
		t.Fatal(err)
	}
	firstToken := "first token"
	secondToken := "new token"
	lmo := "login.microsoftonline.com"
	tenant := "tenant"
	refreshIn := 43200
	expiresIn := 86400
	for _, tt := range []struct {
		shouldGetNewToken  bool
		secondRequestAfter int
		shouldReturnError  bool
	}{
		{secondRequestAfter: 40000, shouldGetNewToken: false},                          // from cache
		{secondRequestAfter: 43400, shouldGetNewToken: true},                           // refresh in expired so new token
		{secondRequestAfter: 40000, shouldGetNewToken: false, shouldReturnError: true}, // refresh in not expired but refresh failed so new token
		{secondRequestAfter: 80000, shouldGetNewToken: true, shouldReturnError: false}, // refresh in expired but refresh failed so new token
		{secondRequestAfter: 1003400, shouldGetNewToken: true},
	} {
		name := "token doesn't need refresh"
		t.Run(name, func(t *testing.T) {
			originalTime := base.Now
			defer func() {
				base.Now = originalTime
			}()
			// Create a mock client and append mock responses
			mockClient := mock.NewClient()

			mockClient.AppendResponse(mock.WithBody(mock.GetTenantDiscoveryBody(lmo, tenant)))
			mockClient.AppendResponse(
				mock.WithBody([]byte(fmt.Sprintf(`{"access_token":%q,"expires_in":%d,"refresh_in":%d,"token_type":"Bearer"}`, firstToken, expiresIn, refreshIn))),
			)
			if tt.shouldReturnError {
				mockClient.AppendResponse(
					mock.WithHTTPStatusCode(http.StatusBadGateway),
					mock.WithBody([]byte(fmt.Sprintf(`{"access_token":%q,"expires_in":%d,"refresh_in":%d,"token_type":"Bearer"}`, firstToken, expiresIn, refreshIn))),
				)
			} else {
				mockClient.AppendResponse(
					mock.WithBody([]byte(fmt.Sprintf(`{"access_token":%q,"expires_in":%d,"refresh_in":%d,"token_type":"Bearer"}`, secondToken, expiresIn, refreshIn))),
				)
			}

			// Create the client instance
			client, err := New(fmt.Sprintf(authorityFmt, lmo, tenant), fakeClientID, cred, WithHTTPClient(mockClient), WithInstanceDiscovery(false))
			if err != nil {
				t.Fatal(err)
			}
			// Acquire the first token
			ar, err := client.AcquireTokenByCredential(context.Background(), tokenScope)
			if err != nil {
				t.Fatal(err)
			}
			// Assert the first token is returned
			if ar.AccessToken != firstToken {
				t.Fatalf("wanted %q, got %q", firstToken, ar.AccessToken)
			}
			if ar.Metadata.RefreshOn.IsZero() {
				t.Fatal("RefreshOn shouldn't be zero")
			}
			if !isTimeSame(ar.Metadata.RefreshOn, refreshIn) {
				t.Fatalf("expected RefreshOn ~= %d seconds from now, got %d", refreshIn, ar.Metadata.RefreshOn.Second())
			}
			fixedTime := time.Now().Add(time.Duration(tt.secondRequestAfter) * time.Second)
			base.Now = func() time.Time {
				return fixedTime
			}
			ar, err = client.AcquireTokenByCredential(context.Background(), tokenScope)
			if err != nil {
				t.Fatal(err)
			}
			if ar.Metadata.TokenSource != TokenSourceCache && !tt.shouldGetNewToken {
				t.Fatal("should have returned from cache.")
			}
			if (ar.AccessToken == secondToken) != tt.shouldGetNewToken {
				t.Fatalf("wanted %q, got %q", secondToken, ar.AccessToken)
			}
		})
	}
}

func isTimeSame(t time.Time, expectedSeconds int) bool {
	v := int(time.Until(t).Seconds())
	return v >= expectedSeconds-2 && v <= expectedSeconds+2
}

func TestNewCredFromTokenProviderError(t *testing.T) {
	expectedError := "something went wrong"
	cred := NewCredFromTokenProvider(func(ctx context.Context, tpp exported.TokenProviderParameters) (exported.TokenProviderResult, error) {
		return exported.TokenProviderResult{}, errors.New(expectedError)
	})
	client, err := New(fakeAuthority, fakeClientID, cred)
	if err != nil {
		t.Fatal(err)
	}
	_, err = client.AcquireTokenByCredential(context.Background(), tokenScope)
	if err == nil || !strings.Contains(err.Error(), expectedError) {
		t.Fatalf(`unexpected error "%v"`, err)
	}
}

func TestTokenProviderResultForRefreshIn(t *testing.T) {
	accessToken, claims, tenant := "at", "claims", "tenant"
	cred := NewCredFromTokenProvider(func(ctx context.Context, tpp TokenProviderParameters) (TokenProviderResult, error) {
		if tpp.Claims != claims {
			t.Fatalf(`unexpected claims "%s"`, tpp.Claims)
		}
		if tpp.TenantID != tenant {
			t.Fatalf(`unexpected tenant "%s"`, tpp.TenantID)
		}
		return TokenProviderResult{AccessToken: accessToken, ExpiresInSeconds: 36000, RefreshInSeconds: 18000}, nil
	})
	client, err := New(fakeAuthority, fakeClientID, cred, WithHTTPClient(&errorClient{}))
	if err != nil {
		t.Fatal(err)
	}
	ar, err := client.AcquireTokenByCredential(context.Background(), tokenScope, WithClaims(claims), WithTenantID(tenant))
	if err != nil {
		t.Fatal(err)
	}
	if !isTimeSame(ar.Metadata.RefreshOn, 18000) {
		t.Fatal("RefreshOn should be 18000 seconds from now")
	}
	if ar.AccessToken != accessToken {
		t.Fatalf(`unexpected access token "%s"`, ar.AccessToken)
	}
}

func TestTokenProviderOptions(t *testing.T) {
	accessToken, claims, tenant := "at", "claims", "tenant"
	cred := NewCredFromTokenProvider(func(ctx context.Context, tpp TokenProviderParameters) (TokenProviderResult, error) {
		if tpp.Claims != claims {
			t.Fatalf(`unexpected claims "%s"`, tpp.Claims)
		}
		if tpp.TenantID != tenant {
			t.Fatalf(`unexpected tenant "%s"`, tpp.TenantID)
		}
		return TokenProviderResult{AccessToken: accessToken, ExpiresInSeconds: 3600}, nil
	})
	client, err := New(fakeAuthority, fakeClientID, cred, WithHTTPClient(&errorClient{}))
	if err != nil {
		t.Fatal(err)
	}
	ar, err := client.AcquireTokenByCredential(context.Background(), tokenScope, WithClaims(claims), WithTenantID(tenant))
	if err != nil {
		t.Fatal(err)
	}
	if ar.AccessToken != accessToken {
		t.Fatalf(`unexpected access token "%s"`, ar.AccessToken)
	}
}

// testCache is a simple in-memory cache.ExportReplace implementation
type testCache map[string][]byte

func (c testCache) Export(ctx context.Context, m cache.Marshaler, h cache.ExportHints) error {
	if v, err := m.Marshal(); err == nil {
		c[h.PartitionKey] = v
	}
	return nil
}

func (c testCache) Replace(ctx context.Context, u cache.Unmarshaler, h cache.ReplaceHints) error {
	if v, has := c[h.PartitionKey]; has {
		_ = u.Unmarshal(v)
	}
	return nil
}

func TestWithCache(t *testing.T) {
	cache := make(testCache)
	accessToken := "*"
	lmo := "login.microsoftonline.com"
	tenantA, tenantB := "a", "b"
	authorityA, authorityB := fmt.Sprintf(authorityFmt, lmo, tenantA), fmt.Sprintf(authorityFmt, lmo, tenantB)
	mockClient := mock.NewClient()

	mockClient.AppendResponse(mock.WithBody(mock.GetTenantDiscoveryBody(lmo, tenantA)))
	mockClient.AppendResponse(mock.WithBody(mock.GetAccessTokenBody(accessToken, mock.GetIDToken(tenantA, authorityA), "", "", 3600, 0)))

	cred, err := NewCredFromSecret(fakeSecret)
	if err != nil {
		t.Fatal(err)
	}
	client, err := New(authorityA, fakeClientID, cred, WithCache(&cache), WithHTTPClient(mockClient))
	if err != nil {
		t.Fatal(err)
	}
	// The particular flow isn't important, we just need to populate the cache. Auth code is the simplest for this test
	ar, err := client.AcquireTokenByAuthCode(context.Background(), "code", "https://localhost", tokenScope)
	if err != nil {
		t.Fatal(err)
	}
	if ar.AccessToken != accessToken {
		t.Fatalf(`unexpected access token "%s"`, ar.AccessToken)
	}
	account := ar.Account
	if actual := account.Realm; actual != tenantA {
		t.Fatalf(`unexpected realm "%s"`, actual)
	}

	// a client configured for a different tenant should be able to authenticate silently with the shared cache's data
	client, err = New(authorityB, fakeClientID, cred, WithCache(&cache), WithHTTPClient(mockClient))
	if err != nil {
		t.Fatal(err)
	}
	// this should succeed because the cache contains an access token from tenantA
	mockClient.AppendResponse(mock.WithBody(mock.GetInstanceDiscoveryBody(lmo, tenantA)))
	ar, err = client.AcquireTokenSilent(context.Background(), tokenScope, WithSilentAccount(account), WithTenantID(tenantA))
	if err != nil {
		t.Fatal(err)
	}
	if ar.AccessToken != accessToken {
		t.Fatalf(`unexpected access token "%s"`, ar.AccessToken)
	}
	// this should fail because the cache doesn't contain an access token from tenantB
	ar, err = client.AcquireTokenSilent(context.Background(), tokenScope, WithSilentAccount(account))
	if err == nil {
		t.Fatal("expected an error because the cache doesn't have an appropriate access token")
	}
}

// TestWithClaims1 verifies that claims and client capabilities are correctly
// merged and sent in token requests across different authentication methods.
func TestWithClaims1(t *testing.T) {
	testScenarios := []claimsTestScenario{
		{
			name:     "no_claims_or_capabilities",
			desc:     "Neither claims nor capabilities - no claims parameter should be sent",
			expected: "",
		},
		{
			name:         "capabilities_only",
			desc:         "Only client capabilities - should be added to access_token claims",
			capabilities: []string{"cp1"},
			expected:     `{"access_token":{"xms_cc":{"values":["cp1"]}}}`,
		},
		{
			name:     "claims_only",
			desc:     "Only custom claims - should be sent as-is",
			claims:   `{"id_token":{"auth_time":{"essential":true}}}`,
			expected: `{"id_token":{"auth_time":{"essential":true}}}`,
		},
		{
			name:         "claims_and_capabilities_merged",
			desc:         "Both claims and capabilities - should merge capabilities into access_token",
			capabilities: []string{"cp1", "cp2"},
			claims:       `{"access_token":{"nbf":{"essential":true, "value":"42"}}}`,
			expected:     `{"access_token":{"nbf":{"essential":true, "value":"42"}, "xms_cc":{"values":["cp1","cp2"]}}}`,
		},
	}

	for _, scenario := range testScenarios {
		t.Run(scenario.name, func(t *testing.T) {
			// Test each authentication method with this scenario
			testAuthCodeFlow(t, scenario)
			testAuthCodeURLFlow(t, scenario)
			testCredentialFlow(t, scenario)
			testCredentialFlowWithAccount(t, scenario)
			testOnBehalfOfFlow(t, scenario)
		})
	}
}

// claimsTestScenario defines a test case for claims and capabilities handling
type claimsTestScenario struct {
	name         string
	desc         string
	capabilities []string
	claims       string
	expected     string // expected JSON claims parameter in request
}

// claimsValidator validates that claims in HTTP requests match expectations
type claimsValidator struct {
	t        *testing.T
	expected map[string]any
}

func newClaimsValidator(t *testing.T, expectedJSON string) claimsValidator {
	t.Helper()
	var expected map[string]any
	if expectedJSON != "" {
		if err := json.Unmarshal([]byte(expectedJSON), &expected); err != nil {
			t.Fatalf("test bug: expected result must be valid JSON: %v", err)
		}
	}
	return claimsValidator{t: t, expected: expected}
}

func (v claimsValidator) validate(values url.Values) {
	v.t.Helper()

	if len(v.expected) == 0 {
		if values.Has("claims") {
			v.t.Fatal("claims parameter should not be present when no claims are expected")
		}
		return
	}

	claims := values["claims"]
	if len(claims) == 0 {
		v.t.Fatal("claims parameter should be present")
	}
	if len(claims) != 1 {
		v.t.Fatalf("expected exactly 1 claims value, got %d", len(claims))
	}

	var actual map[string]any
	if err := json.Unmarshal([]byte(claims[0]), &actual); err != nil {
		v.t.Fatalf("failed to parse claims JSON: %v", err)
	}

	if diff := pretty.Compare(v.expected, actual); diff != "" {
		v.t.Fatalf("claims mismatch (-expected +actual):\n%s", diff)
	}
}

// testAuthCodeFlow tests AcquireTokenByAuthCode with claims
func testAuthCodeFlow(t *testing.T, scenario claimsTestScenario) {
	t.Run("auth_code", func(t *testing.T) {
		const (
			accessToken = "at"
			lmo         = "login.microsoftonline.com"
			tenant      = "tenant"
		)
		authority := fmt.Sprintf(authorityFmt, lmo, tenant)

		cred, err := NewCredFromSecret(fakeSecret)
		if err != nil {
			t.Fatal(err)
		}

		mockClient := mock.NewClient()
		validator := newClaimsValidator(t, scenario.expected)

		// Setup mock responses
		idToken := mock.GetIDToken(tenant, authority)
		mockClient.AppendResponse(mock.WithBody(mock.GetTenantDiscoveryBody(lmo, tenant)))
		mockClient.AppendResponse(
			mock.WithBody(mock.GetAccessTokenBody(accessToken, idToken, "", "", 3600, 0)),
			mock.WithCallback(func(r *http.Request) {
				if err := r.ParseForm(); err != nil {
					t.Fatal(err)
				}
				validator.validate(r.Form)
			}),
		)
		mockClient.AppendResponse(mock.WithBody(mock.GetInstanceDiscoveryBody(lmo, tenant)))

		client, err := New(authority, fakeClientID, cred,
			WithClientCapabilities(scenario.capabilities),
			WithHTTPClient(mockClient))
		if err != nil {
			t.Fatal(err)
		}

		// Verify cache is empty
		if _, err = client.AcquireTokenSilent(context.Background(), tokenScope,
			WithSilentAccount(shared.Account{})); err == nil {
			t.Fatal("silent authentication should fail with empty cache")
		}

		// Acquire token by auth code
		ctx := context.Background()
		ar, err := client.AcquireTokenByAuthCode(ctx, "code", localhost, tokenScope,
			WithClaims(scenario.claims))
		if err != nil {
			t.Fatalf("AcquireTokenByAuthCode failed: %v", err)
		}
		if ar.AccessToken != accessToken {
			t.Fatalf("unexpected access token: got %q, want %q", ar.AccessToken, accessToken)
		}

		// Verify silent authentication now succeeds (token is cached)
		// Auth code flow returns an account, so use public API
		verifySilentAuthSuccess(t, client, accessToken, &ar.Account)

		// Verify that silent auth with claims fails even when providing the account
		if scenario.claims != "" {
			if _, err = client.AcquireTokenSilent(ctx, tokenScope,
				WithSilentAccount(ar.Account),
				WithClaims(scenario.claims)); err == nil {
				t.Fatal("AcquireTokenSilent should fail when claims are provided")
			}
		}
	})
}

// testAuthCodeURLFlow tests AuthCodeURL with claims
func testAuthCodeURLFlow(t *testing.T, scenario claimsTestScenario) {
	t.Run("auth_code_url", func(t *testing.T) {
		const (
			lmo    = "login.microsoftonline.com"
			tenant = "tenant"
		)
		authority := fmt.Sprintf(authorityFmt, lmo, tenant)

		cred, err := NewCredFromSecret(fakeSecret)
		if err != nil {
			t.Fatal(err)
		}

		mockClient := mock.NewClient()
		validator := newClaimsValidator(t, scenario.expected)

		// Setup mock responses for instance and tenant discovery
		mockClient.AppendResponse(mock.WithBody(mock.GetTenantDiscoveryBody(lmo, tenant)))
		mockClient.AppendResponse(mock.WithBody(mock.GetInstanceDiscoveryBody(lmo, tenant)))

		client, err := New(authority, fakeClientID, cred,
			WithClientCapabilities(scenario.capabilities),
			WithHTTPClient(mockClient))
		if err != nil {
			t.Fatal(err)
		}

		// Generate auth code URL with claims
		ctx := context.Background()
		authURL, err := client.AuthCodeURL(ctx, fakeClientID, localhost, tokenScope,
			WithClaims(scenario.claims))
		if err != nil {
			t.Fatalf("AuthCodeURL failed: %v", err)
		}

		// Parse and validate the URL contains expected claims
		parsed, err := url.Parse(authURL)
		if err != nil {
			t.Fatalf("failed to parse auth URL: %v", err)
		}
		validator.validate(parsed.Query())
	})
}

// testCredentialFlow tests AcquireTokenByCredential with claims
func testCredentialFlow(t *testing.T, scenario claimsTestScenario) {
	t.Run("credential", func(t *testing.T) {
		const (
			accessToken = "at"
			lmo         = "login.microsoftonline.com"
			tenant      = "tenant"
		)
		authority := fmt.Sprintf(authorityFmt, lmo, tenant)

		cred, err := NewCredFromSecret(fakeSecret)
		if err != nil {
			t.Fatal(err)
		}

		mockClient := mock.NewClient()
		validator := newClaimsValidator(t, scenario.expected)

		// Setup mock responses
		// Note: credential flow only does instance discovery when no claims are provided
		if scenario.claims == "" {
			mockClient.AppendResponse(mock.WithBody(mock.GetInstanceDiscoveryBody(lmo, tenant)))
		}
		mockClient.AppendResponse(mock.WithBody(mock.GetTenantDiscoveryBody(lmo, tenant)))
		mockClient.AppendResponse(
			mock.WithBody(mock.GetAccessTokenBody(accessToken, "", "", "", 3600, 0)),
			mock.WithCallback(func(r *http.Request) {
				if err := r.ParseForm(); err != nil {
					t.Fatal(err)
				}
				validator.validate(r.Form)
			}),
		)
		mockClient.AppendResponse(mock.WithBody(mock.GetInstanceDiscoveryBody(lmo, tenant)))
		mockClient.AppendResponse(
			mock.WithBody(mock.GetAccessTokenBody(accessToken, "", "", "", 3600, 0)),
			mock.WithCallback(func(r *http.Request) {
				if err := r.ParseForm(); err != nil {
					t.Fatal(err)
				}
				validator.validate(r.Form)
			}),
		)
		client, err := New(authority, fakeClientID, cred,
			WithClientCapabilities(scenario.capabilities),
			WithHTTPClient(mockClient))
		if err != nil {
			t.Fatal(err)
		}

		// Acquire token by credential
		ctx := context.Background()
		ar, err := client.AcquireTokenByCredential(ctx, tokenScope,
			WithClaims(scenario.claims))
		if err != nil {
			t.Fatalf("AcquireTokenByCredential failed: %v", err)
		}
		if ar.AccessToken != accessToken {
			t.Fatalf("unexpected access token: got %q, want %q", ar.AccessToken, accessToken)
		}

		// Verify silent authentication succeeds with app cache
		// For credential flow, verify by acquiring token again
		ar, err = client.AcquireTokenByCredential(ctx, tokenScope)
		if err != nil {
			t.Fatalf("second AcquireTokenByCredential failed: %v", err)
		}
		if ar.AccessToken != accessToken {
			t.Fatalf("unexpected cached access token: got %q, want %q", ar.AccessToken, accessToken)
		}

		// Verify that silent auth with claims fails
		if scenario.claims != "" {
			if tk, err := client.AcquireTokenByCredential(ctx, tokenScope,
				WithClaims(scenario.claims)); err == nil {
				if tk.Metadata.TokenSource == TokenSourceCache {
					t.Fatal("AcquireTokenByCredential should not return cached token when claims are provided")
				}
			}
		}
	})
}

// testCredentialFlowWithAccount tests AcquireTokenByCredential when it returns an account
// This can happen in some credential flow scenarios where user context is available
func testCredentialFlowWithAccount(t *testing.T, scenario claimsTestScenario) {
	t.Run("credential_with_account", func(t *testing.T) {
		const (
			accessToken = "at"
			lmo         = "login.microsoftonline.com"
			tenant      = "tenant"
		)
		authority := fmt.Sprintf(authorityFmt, lmo, tenant)

		cred, err := NewCredFromSecret(fakeSecret)
		if err != nil {
			t.Fatal(err)
		}

		mockClient := mock.NewClient()
		validator := newClaimsValidator(t, scenario.expected)

		// Setup mock responses with client info to simulate account creation
		clientInfo := base64.RawStdEncoding.EncodeToString([]byte(`{"uid":"uid","utid":"utid"}`))
		idToken := mock.GetIDToken(tenant, authority)

		// Note: credential flow only does instance discovery when no claims are provided
		if scenario.claims == "" {
			mockClient.AppendResponse(mock.WithBody(mock.GetInstanceDiscoveryBody(lmo, tenant)))
		}
		mockClient.AppendResponse(mock.WithBody(mock.GetTenantDiscoveryBody(lmo, tenant)))
		mockClient.AppendResponse(
			mock.WithBody(mock.GetAccessTokenBody(accessToken, idToken, "", clientInfo, 3600, 0)),
			mock.WithCallback(func(r *http.Request) {
				if err := r.ParseForm(); err != nil {
					t.Fatal(err)
				}
				validator.validate(r.Form)
			}),
		)
		mockClient.AppendResponse(mock.WithBody(mock.GetInstanceDiscoveryBody(lmo, tenant)))

		client, err := New(authority, fakeClientID, cred,
			WithClientCapabilities(scenario.capabilities),
			WithHTTPClient(mockClient))
		if err != nil {
			t.Fatal(err)
		}

		// Acquire token by credential
		ctx := context.Background()
		ar, err := client.AcquireTokenByCredential(ctx, tokenScope,
			WithClaims(scenario.claims))
		if err != nil {
			t.Fatalf("AcquireTokenByCredential failed: %v", err)
		}
		if ar.AccessToken != accessToken {
			t.Fatalf("unexpected access token: got %q, want %q", ar.AccessToken, accessToken)
		}

		// When an account is returned, we can use AcquireTokenSilent
		if ar.Account.HomeAccountID != "" {
			// Verify silent authentication succeeds using the account
			verifySilentAuthSuccess(t, client, accessToken, &ar.Account)

			// Verify that silent auth with claims fails even with account
			if scenario.claims != "" {
				if _, err = client.AcquireTokenSilent(ctx, tokenScope,
					WithSilentAccount(ar.Account),
					WithClaims(scenario.claims)); err == nil {
					t.Fatal("AcquireTokenSilent should fail when claims are provided")
				}
			}
		} else {
			t.Fatal("expected credential flow to return an account in this scenario")
		}
	})
}

// testOnBehalfOfFlow tests AcquireTokenOnBehalfOf with claims
func testOnBehalfOfFlow(t *testing.T, scenario claimsTestScenario) {
	t.Run("on_behalf_of", func(t *testing.T) {
		const (
			accessToken  = "at"
			lmo          = "login.microsoftonline.com"
			tenant       = "tenant"
			refreshToken = "rt"
		)
		authority := fmt.Sprintf(authorityFmt, lmo, tenant)

		cred, err := NewCredFromSecret(fakeSecret)
		if err != nil {
			t.Fatal(err)
		}

		mockClient := mock.NewClient()
		validator := newClaimsValidator(t, scenario.expected)

		// Setup OBO-specific data
		clientInfo := base64.RawStdEncoding.EncodeToString([]byte(`{"uid":"uid","utid":"utid"}`))
		idToken := mock.GetIDToken(tenant, authority)

		// Setup mock responses
		// TODO: OBO does instance discovery twice before first token request
		// https://github.com/AzureAD/microsoft-authentication-library-for-go/issues/351
		mockClient.AppendResponse(mock.WithBody(mock.GetInstanceDiscoveryBody(lmo, tenant)))
		mockClient.AppendResponse(mock.WithBody(mock.GetTenantDiscoveryBody(lmo, tenant)))
		mockClient.AppendResponse(
			mock.WithBody(mock.GetAccessTokenBody(accessToken, idToken, refreshToken, clientInfo, 3600, 0)),
			mock.WithCallback(func(r *http.Request) {
				if err := r.ParseForm(); err != nil {
					t.Fatal(err)
				}
				validator.validate(r.Form)
			}),
		)

		client, err := New(authority, fakeClientID, cred,
			WithClientCapabilities(scenario.capabilities),
			WithHTTPClient(mockClient))
		if err != nil {
			t.Fatal(err)
		}

		// Acquire token on behalf of
		ctx := context.Background()
		ar, err := client.AcquireTokenOnBehalfOf(ctx, "assertion", tokenScope,
			WithClaims(scenario.claims))
		if err != nil {
			t.Fatalf("AcquireTokenOnBehalfOf failed: %v", err)
		}
		if ar.AccessToken != accessToken {
			t.Fatalf("unexpected access token: got %q, want %q", ar.AccessToken, accessToken)
		}

		// Verify subsequent OBO call succeeds from cache
		ar, err = client.AcquireTokenOnBehalfOf(ctx, "assertion", tokenScope)
		if err != nil {
			t.Fatalf("cached OBO call failed: %v", err)
		}
		if ar.AccessToken != accessToken {
			t.Fatalf("unexpected cached access token: got %q, want %q", ar.AccessToken, accessToken)
		}

		// Test OBO refresh flow when claims are provided
		if scenario.claims != "" {
			// Silent auth should fail with claims even when providing the account
			if _, err = client.AcquireTokenSilent(ctx, tokenScope,
				WithSilentAccount(ar.Account),
				WithClaims(scenario.claims)); err == nil {
				t.Fatal("AcquireTokenSilent should fail when claims are provided")
			}

			// OBO should use refresh token to get new access token with claims
			newToken := "new-access-token"
			mockClient.AppendResponse(
				mock.WithBody(mock.GetAccessTokenBody(newToken, idToken, "", clientInfo, 3600, 0)),
				mock.WithCallback(func(r *http.Request) {
					if err := r.ParseForm(); err != nil {
						t.Fatal(err)
					}
					// Validate claims are included
					validator.validate(r.Form)
					// Validate refresh token is used
					if actual := r.Form.Get("refresh_token"); actual != refreshToken {
						t.Fatalf("unexpected refresh token: got %q, want %q", actual, refreshToken)
					}
				}),
			)

			ar, err = client.AcquireTokenOnBehalfOf(ctx, "assertion", tokenScope,
				WithClaims(scenario.claims))
			if err != nil {
				t.Fatalf("OBO with claims failed: %v", err)
			}
			if ar.AccessToken != newToken {
				t.Fatalf("unexpected new access token: got %q, want %q", ar.AccessToken, newToken)
			}
		}
	})
}

// verifySilentAuthSuccess is a helper that verifies silent authentication works from cache
// using the public AcquireTokenSilent API with the provided account.
func verifySilentAuthSuccess(t *testing.T, client Client, expectedToken string, account *shared.Account) {
	t.Helper()

	ctx := context.Background()
	ar, err := client.AcquireTokenSilent(ctx, tokenScope, WithSilentAccount(*account))
	if err != nil {
		t.Fatalf("silent authentication failed: %v", err)
	}
	if ar.AccessToken != expectedToken {
		t.Fatalf("unexpected cached access token: got %q, want %q", ar.AccessToken, expectedToken)
	}
}

func TestWithTenantID(t *testing.T) {
	accessToken := "*"
	uuid1 := "00000000-0000-0000-0000-000000000000"
	uuid2 := strings.ReplaceAll(uuid1, "0", "1")
	lmo := "login.microsoftonline.com"
	host := fmt.Sprintf("https://%s/", lmo)
	for _, test := range []struct {
		authority, expectedAuthority, tenant string
		expectError                          bool
	}{
		{authority: host + "common", tenant: uuid1, expectedAuthority: host + uuid1},
		{authority: host + "organizations", tenant: uuid1, expectedAuthority: host + uuid1},
		{authority: host + uuid1, tenant: uuid2, expectedAuthority: host + uuid2},
		{authority: host + uuid1, tenant: "common", expectError: true},
		{authority: host + uuid1, tenant: "organizations", expectError: true},
		{authority: host + "consumers", tenant: uuid1, expectError: true},
	} {
		for _, method := range []string{"authcode", "authcodeURL", "credential", "obo"} {
			t.Run(method, func(t *testing.T) {
				cred, err := NewCredFromSecret(fakeSecret)
				if err != nil {
					t.Fatal(err)
				}
				idToken, refreshToken, URL := "", "", ""
				mockClient := mock.NewClient()

				if method == "obo" {
					idToken = mock.GetIDToken(test.tenant, test.authority)
					refreshToken = "refresh-token"
					// TODO: OBO does instance discovery twice before first token request https://github.com/AzureAD/microsoft-authentication-library-for-go/issues/351
					mockClient.AppendResponse(mock.WithBody(mock.GetInstanceDiscoveryBody(lmo, test.tenant)))
				}
				if method == "credential" {
					mockClient.AppendResponse(mock.WithBody(mock.GetInstanceDiscoveryBody(lmo, test.tenant)))
				}
				// mockClient.AppendResponse(mock.WithBody(mock.GetInstanceDiscoveryBody(lmo, test.tenant)))
				mockClient.AppendResponse(mock.WithBody(mock.GetTenantDiscoveryBody(lmo, test.tenant)))
				mockClient.AppendResponse(
					mock.WithBody(mock.GetAccessTokenBody(accessToken, idToken, refreshToken, "", 3600, 0)),
					mock.WithCallback(func(r *http.Request) { URL = r.URL.String() }),
				)
				if method != "obo" {
					mockClient.AppendResponse(mock.WithBody(mock.GetInstanceDiscoveryBody(lmo, test.tenant)))
				}
				client, err := New(test.authority, fakeClientID, cred, WithHTTPClient(mockClient))
				if err != nil {
					t.Fatal(err)
				}
				ctx := context.Background()
				var ar AuthResult
				switch method {
				case "authcode":
					ar, err = client.AcquireTokenByAuthCode(ctx, "auth code", localhost, tokenScope, WithTenantID(test.tenant))
				case "authcodeURL":
					URL, err = client.AuthCodeURL(ctx, fakeClientID, localhost, tokenScope, WithTenantID(test.tenant))
				case "credential":
					ar, err = client.AcquireTokenByCredential(ctx, tokenScope, WithTenantID(test.tenant))
				case "obo":
					ar, err = client.AcquireTokenOnBehalfOf(ctx, "assertion", tokenScope, WithTenantID(test.tenant))
				default:
					t.Fatalf("test bug: no test for %s", method)
				}
				if err != nil {
					if test.expectError {
						return
					}
					t.Fatal(err)
				} else if test.expectError {
					t.Fatal("expected an error")
				}
				if !strings.HasPrefix(URL, test.expectedAuthority) {
					t.Fatalf(`expected "%s", got "%s"`, test.expectedAuthority, URL)
				}
				if method == "authcodeURL" {
					// didn't acquire a token, no need to test silent auth
					return
				}
				if ar.AccessToken != accessToken {
					t.Fatalf(`unexpected access token "%s"`, ar.AccessToken)
				}
				// silent authentication should now succeed for the given tenant...
				if method == "obo" {
					if ar, err = client.AcquireTokenOnBehalfOf(ctx, "assertion", tokenScope, WithTenantID(test.tenant)); err != nil {
						t.Fatal(err)
					}
				} else if method == "credential" {
					if ar, err = client.AcquireTokenByCredential(ctx, tokenScope, WithTenantID(test.tenant)); err != nil {
						t.Fatal(err)
					}
				} else if ar, err = client.acquireTokenSilentInternal(ctx,
					base.AcquireTokenSilentParameters{Scopes: tokenScope, Account: shared.Account{}, IsAppCache: true, TenantID: test.tenant, AuthnScheme: client.base.AuthParams.AuthnScheme}); err != nil {
					t.Fatal(err)
				}
				if ar.AccessToken != accessToken {
					t.Fatal("cached access token should match the one returned by AcquireToken...")
				}
				// ...but fail for another tenant unless we're authenticating OBO, in which case we have a refresh token
				otherTenant := "not-" + test.tenant
				if method == "obo" {
					mockClient.AppendResponse(mock.WithBody(mock.GetTenantDiscoveryBody(lmo, test.tenant)))
					mockClient.AppendResponse(mock.WithBody(mock.GetAccessTokenBody(accessToken, idToken, refreshToken, "", 3600, 0)))
					if _, err = client.AcquireTokenOnBehalfOf(ctx, "assertion", tokenScope, WithTenantID(otherTenant)); err != nil {
						t.Fatal(err)
					}
				} else if _, err = client.AcquireTokenSilent(ctx, tokenScope, WithTenantID(otherTenant)); err == nil {
					t.Fatal("expected an error")
				}
			})
		}
	}

	// if every auth call specifies a different tenant, Client shouldn't send requests to its configured authority
	t.Run("enables fake authority", func(t *testing.T) {
		host := "host"
		defaultTenant := "default"
		cred, err := NewCredFromSecret(fakeSecret)
		if err != nil {
			t.Fatal(err)
		}
		URL := ""
		mockClient := mock.NewClient()

		client, err := New(fmt.Sprintf(authorityFmt, host, defaultTenant), fakeClientID, cred, WithHTTPClient(mockClient))
		if err != nil {
			t.Fatal(err)
		}
		checkForWrongTenant := func(r *http.Request) {
			if u := r.URL.String(); strings.Contains(u, defaultTenant) {
				t.Fatalf("unexpected request to the default authority: %q", u)
			}
		}
		ctx := context.Background()
		for i := 0; i < 3; i++ {
			tenant := fmt.Sprint(i)
			expected := fmt.Sprintf(authorityFmt, host, tenant)
			// TODO: prevent redundant discovery requests https://github.com/AzureAD/microsoft-authentication-library-for-go/issues/351
			mockClient.AppendResponse(mock.WithBody(mock.GetInstanceDiscoveryBody(host, tenant)), mock.WithCallback(checkForWrongTenant))
			mockClient.AppendResponse(mock.WithBody(mock.GetTenantDiscoveryBody(host, tenant)), mock.WithCallback(checkForWrongTenant))
			mockClient.AppendResponse(
				mock.WithBody(mock.GetAccessTokenBody(accessToken, "", "", "", 3600, 0)),
				mock.WithCallback(func(r *http.Request) { URL = r.URL.String() }),
			)
			if i == 0 {
				// TODO: see above (first silent auth rediscovers instance metadata)
				mockClient.AppendResponse(mock.WithBody(mock.GetInstanceDiscoveryBody(host, tenant)), mock.WithCallback(checkForWrongTenant))
			}
			ar, err := client.AcquireTokenByAuthCode(ctx, "auth code", localhost, tokenScope, WithTenantID(tenant))
			if err != nil {
				t.Fatal(err)
			}
			if !strings.HasPrefix(URL, expected) {
				t.Fatalf(`expected "%s", got "%s"`, expected, URL)
			}
			if ar.AccessToken != accessToken {
				t.Fatalf("unexpected access token %q", ar.AccessToken)
			}
			// silent authentication should now succeed for the given tenant...
			if ar, err = client.acquireTokenSilentInternal(ctx,
				base.AcquireTokenSilentParameters{Scopes: tokenScope,
					Account:     shared.Account{},
					IsAppCache:  true,
					TenantID:    tenant,
					AuthnScheme: client.base.AuthParams.AuthnScheme}); err != nil {
				t.Fatal(err)
			}
			if ar.AccessToken != accessToken {
				t.Fatal("cached access token should match the one returned by AcquireToken...")
			}
			// ...but fail for another tenant
			otherTenant := "not-" + tenant
			if _, err = client.AcquireTokenSilent(ctx, tokenScope, WithTenantID(otherTenant)); err == nil {
				t.Fatal("expected an error")
			}
		}
	})
}

func TestWithInstanceDiscovery(t *testing.T) {
	accessToken := "*"
	host := "stack.local"
	stackurl := fmt.Sprintf("https://%s/", host)
	for _, tenant := range []string{
		"adfs",
		"98b8267d-e97f-426e-8b3f-7956511fd63f",
	} {
		for _, method := range []string{"authcode", "credential", "obo"} {
			t.Run(method, func(t *testing.T) {
				authority := stackurl + tenant
				cred, err := NewCredFromSecret(fakeSecret)
				if err != nil {
					t.Fatal(err)
				}
				idToken, refreshToken := "", ""
				mockClient := mock.NewClient()

				if method == "obo" {
					idToken = mock.GetIDToken(tenant, authority)
					refreshToken = "refresh-token"
				}
				mockClient.AppendResponse(mock.WithBody(mock.GetTenantDiscoveryBody(host, tenant)))
				mockClient.AppendResponse(
					mock.WithBody(mock.GetAccessTokenBody(accessToken, idToken, refreshToken, "", 3600, 0)),
				)
				client, err := New(authority, fakeClientID, cred, WithHTTPClient(mockClient), WithInstanceDiscovery(false))
				if err != nil {
					t.Fatal(err)
				}
				ctx := context.Background()
				if _, err = client.AcquireTokenSilent(ctx, tokenScope); err == nil {
					t.Fatal("silent auth should fail because the cache is empty")
				}
				var ar AuthResult
				switch method {
				case "authcode":
					ar, err = client.AcquireTokenByAuthCode(ctx, "auth code", localhost, tokenScope)
				case "credential":
					ar, err = client.AcquireTokenByCredential(ctx, tokenScope)
				case "obo":
					ar, err = client.AcquireTokenOnBehalfOf(ctx, "assertion", tokenScope)
				case "password":
					ar, err = client.AcquireTokenByUsernamePassword(ctx, tokenScope, "username", "password")
				default:
					t.Fatal("test bug: no test for " + method)
				}
				if err != nil {
					t.Fatal(err)
				}
				if ar.AccessToken != accessToken {
					t.Fatalf(`unexpected access token "%s"`, ar.AccessToken)
				}
				if method == "obo" {
					if ar, err = client.AcquireTokenOnBehalfOf(ctx, "assertion", tokenScope); err != nil {
						t.Fatal(err)
					}
				} else if method == "credential" {
					if ar, err = client.AcquireTokenByCredential(ctx, tokenScope); err != nil {
						t.Fatal(err)
					}
				} else if ar, err = client.acquireTokenSilentInternal(ctx,
					base.AcquireTokenSilentParameters{Scopes: tokenScope, Account: shared.Account{}, IsAppCache: true, TenantID: tenant, AuthnScheme: client.base.AuthParams.AuthnScheme}); err != nil {
					t.Fatal(err)
				}
				if ar.AccessToken != accessToken {
					t.Fatal("cached access token should match the one returned by AcquireToken...")
				}
			})
		}
	}
}

func TestWithPortAuthority(t *testing.T) {
	accessToken := "*"
	sl := "stack.local"
	port := ":3001"
	host := sl + port
	tenant := "00000000-0000-0000-0000-000000000000"
	authority := fmt.Sprintf("https://%s%s/%s", sl, port, tenant)
	cred, err := NewCredFromSecret(fakeSecret)
	if err != nil {
		t.Fatal(err)
	}
	refreshToken, URL := "", ""
	mockClient := mock.NewClient()
	clientInfo := base64.RawStdEncoding.EncodeToString([]byte(`{"uid":"fakeuser","utid":"fakeuserid"}`))

	mockClient.AppendResponse(mock.WithBody(mock.GetTenantDiscoveryBody(host, tenant)))
	mockClient.AppendResponse(
		mock.WithBody(mock.GetAccessTokenBody(accessToken, mock.GetIDToken(tenant, authority), refreshToken, clientInfo, 36000, 0)),
		mock.WithCallback(func(r *http.Request) { URL = r.URL.String() }),
	)
	mockClient.AppendResponse(mock.WithBody(mock.GetTenantDiscoveryBody(host, tenant)))

	client, err := New(authority, fakeClientID, cred, WithHTTPClient(mockClient), WithInstanceDiscovery(false))
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if _, err = client.AcquireTokenSilent(ctx, tokenScope); err == nil {
		t.Fatal("silent auth should fail because the cache is empty")
	}
	var ar AuthResult
	ar, err = client.AcquireTokenByAuthCode(ctx, "auth code", localhost, tokenScope)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(URL, authority) {
		t.Fatalf(`expected "%s", got "%s"`, authority, URL)
	}
	if ar.AccessToken != accessToken {
		t.Fatalf(`unexpected access token "%s"`, ar.AccessToken)
	}
	account := ar.Account
	if actual := account.Realm; actual != tenant {
		t.Fatalf(`unexpected realm "%s"`, actual)
	}
	if ar, err = client.AcquireTokenSilent(ctx, tokenScope, WithSilentAccount(account)); err != nil {
		t.Fatal(err)
	}
	if ar.AccessToken != accessToken {
		t.Fatal("cached access token should match the one returned by AcquireToken...")
	}
}

func TestWithLoginHint(t *testing.T) {
	upn := "user@localhost"
	cred, err := NewCredFromSecret(fakeSecret)
	if err != nil {
		t.Fatal(err)
	}
	client, err := New(fakeAuthority, fakeClientID, cred, WithHTTPClient(&errorClient{}))
	if err != nil {
		t.Fatal(err)
	}
	client.base.Token.Resolver = &fake.ResolveEndpoints{}
	for _, expectHint := range []bool{true, false} {
		t.Run(fmt.Sprint(expectHint), func(t *testing.T) {
			opts := []AuthCodeURLOption{}
			if expectHint {
				opts = append(opts, WithLoginHint(upn))
			}
			u, err := client.AuthCodeURL(context.Background(), "id", localhost, tokenScope, opts...)
			if err != nil {
				t.Fatal(err)
			}
			parsed, err := url.Parse(u)
			if err != nil {
				t.Fatal(err)
			}
			if !parsed.Query().Has("login_hint") {
				if !expectHint {
					return
				}
				t.Fatal("expected a login hint")
			} else if !expectHint {
				t.Fatal("expected no login hint")
			}
			if actual := parsed.Query()["login_hint"]; len(actual) != 1 || actual[0] != upn {
				t.Fatalf(`unexpected login_hint "%v"`, actual)
			}
		})
	}
}

func TestWithDomainHint(t *testing.T) {
	domain := "contoso.com"
	cred, err := NewCredFromSecret(fakeSecret)
	if err != nil {
		t.Fatal(err)
	}
	client, err := New(fakeAuthority, fakeClientID, cred, WithHTTPClient(&errorClient{}))
	if err != nil {
		t.Fatal(err)
	}
	client.base.Token.Resolver = &fake.ResolveEndpoints{}
	for _, expectHint := range []bool{true, false} {
		t.Run(fmt.Sprint(expectHint), func(t *testing.T) {
			var opts []AuthCodeURLOption
			if expectHint {
				opts = append(opts, WithDomainHint(domain))
			}
			u, err := client.AuthCodeURL(context.Background(), "id", localhost, tokenScope, opts...)
			if err != nil {
				t.Fatal(err)
			}
			parsed, err := url.Parse(u)
			if err != nil {
				t.Fatal(err)
			}
			if !parsed.Query().Has("domain_hint") {
				if !expectHint {
					return
				}
				t.Fatal("expected a domain hint")
			} else if !expectHint {
				t.Fatal("expected no domain hint")
			}
			if actual := parsed.Query()["domain_hint"]; len(actual) != 1 || actual[0] != domain {
				t.Fatalf(`unexpected domain_hint "%v"`, actual)
			}
		})
	}
}

func TestWithPrompt(t *testing.T) {
	prompt := shared.PromptLogin
	cred, err := NewCredFromSecret(fakeSecret)
	if err != nil {
		t.Fatal(err)
	}
	client, err := New(fakeAuthority, fakeClientID, cred, WithHTTPClient(&errorClient{}))
	if err != nil {
		t.Fatal(err)
	}
	if err != nil {
		t.Fatal(err)
	}
	client.base.Token.AccessTokens = &fake.AccessTokens{}
	client.base.Token.Authority = &fake.Authority{}
	client.base.Token.Resolver = &fake.ResolveEndpoints{}
	for _, expectPrompt := range []bool{true, false} {
		t.Run(fmt.Sprint(expectPrompt), func(t *testing.T) {
			validate := func(v url.Values) error {
				if !v.Has("prompt") {
					if !expectPrompt {
						return nil
					}
					return errors.New("expected a prompt")
				} else if !expectPrompt {
					return fmt.Errorf("expected no prompt, got %v", v["prompt"][0])
				}

				if actual := v["prompt"]; len(actual) != 1 || actual[0] != prompt.String() {
					err = fmt.Errorf(`unexpected prompt "%v"`, actual[0])
				}
				return err
			}
			var urlOpts []AuthCodeURLOption
			if expectPrompt {
				urlOpts = append(urlOpts, WithPrompt(prompt))
			}
			u, err := client.AuthCodeURL(context.Background(), "id", "https://localhost", tokenScope, urlOpts...)
			if err == nil {
				var parsed *url.URL
				parsed, err = url.Parse(u)
				if err == nil {
					err = validate(parsed.Query())
				}
			}
			if err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestWithAuthenticationScheme(t *testing.T) {
	ctx := context.Background()
	authScheme := mock.NewTestAuthnScheme()
	cred, err := NewCredFromSecret(fakeSecret)
	if err != nil {
		t.Fatal(err)
	}
	client, err := fakeClient(accesstokens.TokenResponse{
		AccessToken:   token,
		ExpiresOn:     time.Now().Add(1 * time.Hour),
		ExtExpiresOn:  internalTime.DurationTime{T: time.Now().Add(1 * time.Hour)},
		GrantedScopes: accesstokens.Scopes{Slice: tokenScope},
		TokenType:     "TokenType",
	}, cred, fakeAuthority)
	if err != nil {
		t.Fatal(err)
	}
	result, err := client.AcquireTokenByCredential(ctx, tokenScope, WithAuthenticationScheme(authScheme))
	if err != nil {
		t.Fatal(err)
	}
	if result.AccessToken != fmt.Sprintf(mock.Authnschemeformat, token) {
		t.Fatalf(`unexpected access token "%s"`, result.AccessToken)
	}
	result, err = client.AcquireTokenByCredential(ctx, tokenScope, WithAuthenticationScheme(authScheme))
	if err != nil {
		t.Fatal(err)
	}
	if result.AccessToken != fmt.Sprintf(mock.Authnschemeformat, token) {
		t.Fatalf(`unexpected access token "%s"`, result.AccessToken)
	}
}

func TestAcquireTokenByCredentialFromDSTS(t *testing.T) {
	tests := map[string]struct {
		cred string
	}{
		"secret":           {cred: "fake_secret"},
		"signed assertion": {cred: "fake_assertion"},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			cred, err := NewCredFromSecret(test.cred)
			if err != nil {
				t.Fatal(err)
			}
			client, err := fakeClient(accesstokens.TokenResponse{
				AccessToken:   token,
				ExpiresOn:     time.Now().Add(1 * time.Hour),
				ExtExpiresOn:  internalTime.DurationTime{T: time.Now().Add(1 * time.Hour)},
				GrantedScopes: accesstokens.Scopes{Slice: tokenScope},
				TokenType:     "Bearer",
			}, cred, "https://fake_authority/dstsv2/"+authority.DSTSTenant)
			if err != nil {
				t.Fatal(err)
			}

			// expect first attempt to fail
			_, err = client.AcquireTokenSilent(context.Background(), tokenScope)
			if err == nil {
				t.Errorf("unexpected nil error from AcquireTokenSilent: %s", err)
			}

			tk, err := client.AcquireTokenByCredential(context.Background(), tokenScope)
			if err != nil {
				t.Errorf("got err == %s, want err == nil", err)
			}
			if tk.AccessToken != token {
				t.Errorf("unexpected access token %s", tk.AccessToken)
			}

			tk, err = client.AcquireTokenByCredential(context.Background(), tokenScope)
			if err != nil {
				t.Errorf("got err == %s, want err == nil", err)
			}
			if tk.AccessToken != token {
				t.Errorf("unexpected access token %s", tk.AccessToken)
			}

			// fail for another tenant
			tk, err = client.AcquireTokenByCredential(context.Background(), tokenScope, WithTenantID("other"))
			if err == nil {
				t.Errorf("unexpected nil error from AcquireTokenSilent: %s", err)
			}
		})
	}
}

// TestFMICacheIsolation tests that tokens with and without FMI are cached separately
// 1. Client 1 acquires token without FMI - token saved in external cache
// 2. Client 2 acquires token with FMI - token saved separately in same external cache
// 3. Both clients should retrieve their respective tokens from cache
func TestFMICacheIsolation(t *testing.T) {
	// Shared external cache
	cache := make(testCache)

	// Test data
	lmo := "login.microsoftonline.com"
	tenant := "test-tenant"
	authority := fmt.Sprintf(authorityFmt, lmo, tenant)

	// Different access tokens for regular and FMI flows
	regularAccessToken := "regular-access-token"
	fmiAccessToken := "fmi-access-token"
	fmiPath := "SomeFmiPath/FmiCredentialPath"

	// Create mock HTTP client
	mockClient := mock.NewClient()

	// Setup credential
	cred, err := NewCredFromSecret(fakeSecret)
	if err != nil {
		t.Fatal(err)
	}

	// ===== CLIENT 1: Regular client WITHOUT FMI =====
	client1, err := New(authority, fakeClientID, cred, WithCache(&cache), WithHTTPClient(mockClient), WithInstanceDiscovery(false))
	if err != nil {
		t.Fatal(err)
	}

	// Mock responses for client 1 (must append AFTER creating client)
	mockClient.AppendResponse(mock.WithBody(mock.GetTenantDiscoveryBody(lmo, tenant)))
	mockClient.AppendResponse(mock.WithBody(mock.GetAccessTokenBody(regularAccessToken, mock.GetIDToken(tenant, authority), "", "", 3600, 0)))

	// Client 1: Acquire token without FMI
	ctx := context.Background()
	ar1, err := client1.AcquireTokenByCredential(ctx, tokenScope)
	if err != nil {
		t.Fatalf("Client 1 AcquireTokenByCredential failed: %v", err)
	}
	if ar1.AccessToken != regularAccessToken {
		t.Fatalf("Client 1: expected access token %q, got %q", regularAccessToken, ar1.AccessToken)
	}
	if ar1.Metadata.TokenSource != TokenSourceIdentityProvider {
		t.Fatalf("Client 1: expected token source to be identity provider on first call, got %d", ar1.Metadata.TokenSource)
	}

	// ===== CLIENT 2: Client WITH FMI =====
	client2, err := New(authority, fakeClientID, cred, WithCache(&cache), WithHTTPClient(mockClient), WithInstanceDiscovery(false))
	if err != nil {
		t.Fatal(err)
	}

	// Mock responses for client 2 (must append AFTER creating client)
	mockClient.AppendResponse(mock.WithBody(mock.GetTenantDiscoveryBody(lmo, tenant)))
	mockClient.AppendResponse(mock.WithBody(mock.GetAccessTokenBody(fmiAccessToken, mock.GetIDToken(tenant, authority), "", "", 3600, 0)))

	// Client 2: Acquire token WITH FMI
	ar2, err := client2.AcquireTokenByCredential(ctx, tokenScope, WithFMIPath(fmiPath))
	if err != nil {
		t.Fatalf("Client 2 AcquireTokenByCredential with FMI failed: %v", err)
	}
	if ar2.AccessToken != fmiAccessToken {
		t.Fatalf("Client 2: expected access token %q, got %q", fmiAccessToken, ar2.AccessToken)
	}
	if ar2.Metadata.TokenSource != TokenSourceIdentityProvider {
		t.Fatalf("Client 2: expected token source to be identity provider on first call, got %d", ar2.Metadata.TokenSource)
	}

	// ===== VERIFY CACHE ISOLATION =====

	// Client 1: Should get regular token from cache (without network call)
	ar1Cached, err := client1.AcquireTokenByCredential(ctx, tokenScope)
	if err != nil {
		t.Fatalf("Client 1 second AcquireTokenByCredential failed: %v", err)
	}
	if ar1Cached.AccessToken != regularAccessToken {
		t.Fatalf("Client 1 from cache: expected access token %q, got %q (possibly retrieved FMI token due to cache key bug)", regularAccessToken, ar1Cached.AccessToken)
	}
	if ar1Cached.Metadata.TokenSource != TokenSourceCache {
		t.Fatalf("Client 1 from cache: expected token source to be cache, got %d", ar1Cached.Metadata.TokenSource)
	}

	// Client 2: Should get FMI token from cache (without network call)
	ar2Cached, err := client2.AcquireTokenByCredential(ctx, tokenScope, WithFMIPath(fmiPath))
	if err != nil {
		t.Fatalf("Client 2 second AcquireTokenByCredential with FMI failed: %v", err)
	}
	if ar2Cached.AccessToken != fmiAccessToken {
		t.Fatalf("Client 2 from cache: expected access token %q, got %q", fmiAccessToken, ar2Cached.AccessToken)
	}
	if ar2Cached.Metadata.TokenSource != TokenSourceCache {
		t.Fatalf("Client 2 from cache: expected token source to be cache, got %d", ar2Cached.Metadata.TokenSource)
	}

	// ===== VERIFY CROSS-CLIENT ISOLATION =====

	// Client 1 should NOT get the FMI token when requesting without FMI parameters
	// This verifies the bug fix - tokens with empty extCacheKey should not match tokens with non-empty extCacheKey
	if ar1Cached.AccessToken == fmiAccessToken {
		t.Fatal("Cache isolation violated: Client 1 retrieved FMI token without FMI parameters")
	}

	// Client 2 should NOT get the regular token when requesting with FMI parameters
	if ar2Cached.AccessToken == regularAccessToken {
		t.Fatal("Cache isolation violated: Client 2 retrieved regular token with FMI parameters")
	}

	// Verify both tokens are cached with different keys
	// Regular token: fake_client_id_test-tenant_AppTokenCache
	// FMI token: fake_client_id_test-tenant_{hash}_AppTokenCache
	if len(cache) != 2 {
		t.Fatalf("Expected 2 cache entries (1 regular + 1 FMI), got %d", len(cache))
	}
}

func TestAttributeCacheIsolation(t *testing.T) {
	for _, fmiPath := range []string{"", "test/fmi/path"} {
		t.Run(fmt.Sprintf("fmi=%t", fmiPath != ""), func(t *testing.T) {
			cache := make(testCache)
			mockClient := mock.NewClient()
			cred, err := NewCredFromSecret(fakeSecret)
			if err != nil {
				t.Fatal(err)
			}
			lmo, tenant := "login.microsoftonline.com", "test-tenant"
			client, err := New(fmt.Sprintf(authorityFmt, lmo, tenant), fakeClientID, cred,
				WithCache(&cache), WithHTTPClient(mockClient), WithInstanceDiscovery(false))
			if err != nil {
				t.Fatal(err)
			}
			mockClient.AppendResponse(mock.WithBody(mock.GetTenantDiscoveryBody(lmo, tenant)))
			attributes := []string{`{"color":"blue"}`, `{"color":"red"}`}
			tokens := []string{"attribute-a-token", "attribute-b-token"}
			requests := 0
			for i := range attributes {
				expected := attributes[i]
				mockClient.AppendResponse(
					mock.WithBody(mock.GetAccessTokenBody(tokens[i], "", "", "", 3600, 0)),
					mock.WithCallback(func(r *http.Request) {
						requests++
						if err := r.ParseForm(); err != nil {
							t.Fatal(err)
						}
						if r.Method != http.MethodPost || r.Form.Get("attributes") != expected || r.Form.Get("fmi_path") != fmiPath {
							t.Fatalf("unexpected token request: method=%s attributes=%q fmi_path=%q", r.Method, r.Form.Get("attributes"), r.Form.Get("fmi_path"))
						}
					}),
				)
			}
			for i, index := range []int{0, 1, 0, 1} {
				opts := []AcquireByCredentialOption{WithAttribute(attributes[index])}
				if fmiPath != "" {
					opts = append(opts, WithFMIPath(fmiPath))
				}
				ar, err := client.AcquireTokenByCredential(context.Background(), tokenScope, opts...)
				if err != nil {
					t.Fatal(err)
				}
				source := TokenSourceIdentityProvider
				if i >= 2 {
					source = TokenSourceCache
				}
				if ar.AccessToken != tokens[index] || ar.Metadata.TokenSource != source {
					t.Fatalf("acquisition %d: got token %q source %d, want %q source %d", i, ar.AccessToken, ar.Metadata.TokenSource, tokens[index], source)
				}
			}
			if requests != 2 {
				t.Fatalf("expected two token requests, got %d", requests)
			}
		})
	}
}

// TestWithAttribute validates that the WithAttribute option correctly passes
// the attribute value to extraBodyParameters in the token request
func TestWithAttribute(t *testing.T) {
	tests := []struct {
		name          string
		attrValue     string
		expectInBody  bool
		expectedValue string
	}{
		{
			name:          "simple attribute",
			attrValue:     `{"FavoriteColor":"Blue"}`,
			expectInBody:  true,
			expectedValue: `{"FavoriteColor":"Blue"}`,
		},
		{
			name:          "nested JSON attribute",
			attrValue:     `{"FavoriteColor": "Blue", "file:/c/users/foobar/documents/info.txt": "{\"permissions\":[\"read\",\"write\"]}"}`,
			expectInBody:  true,
			expectedValue: `{"FavoriteColor": "Blue", "file:/c/users/foobar/documents/info.txt": "{\"permissions\":[\"read\",\"write\"]}"}`,
		},
		{
			name:          "empty attribute",
			attrValue:     "",
			expectInBody:  false,
			expectedValue: "",
		},
		{
			name:          "complex nested structure",
			attrValue:     `{"user":"admin","config":"{\"level\":5,\"permissions\":[\"read\",\"write\",\"execute\"]}"}`,
			expectInBody:  true,
			expectedValue: `{"user":"admin","config":"{\"level\":5,\"permissions\":[\"read\",\"write\",\"execute\"]}"}`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cred, err := NewCredFromSecret(fakeSecret)
			if err != nil {
				t.Fatal(err)
			}

			lmo := "login.microsoftonline.com"
			tenant := "test-tenant"
			accessToken := "test-access-token"
			authority := fmt.Sprintf(authorityFmt, lmo, tenant)

			mockClient := mock.NewClient()
			mockClient.AppendResponse(mock.WithBody(mock.GetTenantDiscoveryBody(lmo, tenant)))
			mockClient.AppendResponse(
				mock.WithBody(mock.GetAccessTokenBody(accessToken, mock.GetIDToken(tenant, authority), "", "", 3600, 0)),
				mock.WithCallback(func(r *http.Request) {
					// Parse the request body
					if err := r.ParseForm(); err != nil {
						t.Fatal(err)
					}

					// Check if "attributes" parameter is present in the request body
					if tt.expectInBody {
						if !r.Form.Has("attributes") {
							t.Fatal("Expected 'attributes' parameter in request body, but it was not found")
						}

						actualValue := r.Form.Get("attributes")
						if actualValue != tt.expectedValue {
							t.Fatalf("Expected attributes value %q, got %q", tt.expectedValue, actualValue)
						}
					} else {
						if r.Form.Has("attributes") {
							t.Fatalf("Did not expect 'attributes' parameter in request body, but found: %q", r.Form.Get("attributes"))
						}
					}
				}),
			)

			client, err := New(authority, fakeClientID, cred, WithHTTPClient(mockClient), WithInstanceDiscovery(false))
			if err != nil {
				t.Fatal(err)
			}

			ctx := context.Background()
			var ar AuthResult

			ar, err = client.AcquireTokenByCredential(ctx, tokenScope, WithAttribute(tt.attrValue))

			if err != nil {
				t.Fatalf("AcquireTokenByCredential failed: %v", err)
			}

			if ar.AccessToken != accessToken {
				t.Fatalf("Expected access token %q, got %q", accessToken, ar.AccessToken)
			}
		})
	}
}

// TestWithAttributeAndFMIPath validates that WithAttribute and WithFMIPath can be used together
// and both values are correctly passed to extraBodyParameters
func TestWithAttributeAndFMIPath(t *testing.T) {
	cred, err := NewCredFromSecret(fakeSecret)
	if err != nil {
		t.Fatal(err)
	}

	lmo := "login.microsoftonline.com"
	tenant := "test-tenant"
	accessToken := "test-access-token"
	authority := fmt.Sprintf(authorityFmt, lmo, tenant)
	fmiPath := "test/fmi/path"
	attrValue := `{"color":"blue","size":"large"}`

	mockClient := mock.NewClient()
	mockClient.AppendResponse(mock.WithBody(mock.GetTenantDiscoveryBody(lmo, tenant)))
	mockClient.AppendResponse(
		mock.WithBody(mock.GetAccessTokenBody(accessToken, mock.GetIDToken(tenant, authority), "", "", 3600, 0)),
		mock.WithCallback(func(r *http.Request) {
			if err := r.ParseForm(); err != nil {
				t.Fatal(err)
			}

			// Verify both parameters are present
			if !r.Form.Has("fmi_path") {
				t.Fatal("Expected 'fmi_path' parameter in request body")
			}
			if !r.Form.Has("attributes") {
				t.Fatal("Expected 'attributes' parameter in request body")
			}

			// Verify values
			if actualFMI := r.Form.Get("fmi_path"); actualFMI != fmiPath {
				t.Fatalf("Expected fmi_path %q, got %q", fmiPath, actualFMI)
			}
			if actualAttr := r.Form.Get("attributes"); actualAttr != attrValue {
				t.Fatalf("Expected attributes %q, got %q", attrValue, actualAttr)
			}
		}),
	)

	client, err := New(authority, fakeClientID, cred, WithHTTPClient(mockClient), WithInstanceDiscovery(false))
	if err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()
	ar, err := client.AcquireTokenByCredential(ctx, tokenScope, WithFMIPath(fmiPath), WithAttribute(attrValue))
	if err != nil {
		t.Fatalf("AcquireTokenByCredential failed: %v", err)
	}

	if ar.AccessToken != accessToken {
		t.Fatalf("Expected access token %q, got %q", accessToken, ar.AccessToken)
	}
}

// clientClaimsA and clientClaimsB are sample client-originated claims payloads (NSP style).
const (
	clientClaimsA = `{"access_token":{"xms_az_nwperimid":{"values":["a"]}}}`
	clientClaimsB = `{"access_token":{"xms_az_nwperimid":{"values":["b"]}}}`
)

// TestWithClaimsFromClientForwardsClaimsInBody verifies that client-originated claims are sent to
// the authority as the "claims" body parameter (the same parameter used for server claims), and are
// NOT placed anywhere else. With no client capabilities or server claims, the wire value equals the
// raw claims string verbatim.
func TestWithClaimsFromClientForwardsClaimsInBody(t *testing.T) {
	cred, err := NewCredFromSecret(fakeSecret)
	if err != nil {
		t.Fatal(err)
	}
	lmo := "login.microsoftonline.com"
	tenant := "test-tenant"
	accessToken := "at-client-claims"
	authority := fmt.Sprintf(authorityFmt, lmo, tenant)

	mockClient := mock.NewClient()
	mockClient.AppendResponse(mock.WithBody(mock.GetTenantDiscoveryBody(lmo, tenant)))
	mockClient.AppendResponse(
		mock.WithBody(mock.GetAccessTokenBody(accessToken, mock.GetIDToken(tenant, authority), "", "", 3600, 0)),
		mock.WithCallback(func(r *http.Request) {
			if err := r.ParseForm(); err != nil {
				t.Fatal(err)
			}
			if !r.Form.Has("claims") {
				t.Fatal("expected 'claims' parameter in request body")
			}
			if got := r.Form.Get("claims"); got != clientClaimsA {
				t.Fatalf("expected claims body param %q, got %q", clientClaimsA, got)
			}
		}),
	)

	client, err := New(authority, fakeClientID, cred, WithHTTPClient(mockClient), WithInstanceDiscovery(false))
	if err != nil {
		t.Fatal(err)
	}
	ar, err := client.AcquireTokenByCredential(context.Background(), tokenScope, WithClaimsFromClient(clientClaimsA))
	if err != nil {
		t.Fatalf("AcquireTokenByCredential failed: %v", err)
	}
	if ar.AccessToken != accessToken {
		t.Fatalf("expected access token %q, got %q", accessToken, ar.AccessToken)
	}
}

// TestWithClaimsFromClientNoOp verifies that an empty or whitespace-only claims value is ignored: no
// "claims" body parameter is sent and the token is cached in the same (default) partition as a call
// with no claims option at all.
func TestWithClaimsFromClientNoOp(t *testing.T) {
	cache := make(testCache)
	cred, err := NewCredFromSecret(fakeSecret)
	if err != nil {
		t.Fatal(err)
	}
	lmo := "login.microsoftonline.com"
	tenant := "test-tenant"
	accessToken := "at-no-op"
	authority := fmt.Sprintf(authorityFmt, lmo, tenant)

	mockClient := mock.NewClient()
	mockClient.AppendResponse(mock.WithBody(mock.GetTenantDiscoveryBody(lmo, tenant)))
	mockClient.AppendResponse(
		mock.WithBody(mock.GetAccessTokenBody(accessToken, mock.GetIDToken(tenant, authority), "", "", 3600, 0)),
		mock.WithCallback(func(r *http.Request) {
			if err := r.ParseForm(); err != nil {
				t.Fatal(err)
			}
			if r.Form.Has("claims") {
				t.Fatalf("expected no 'claims' parameter for whitespace claims, got %q", r.Form.Get("claims"))
			}
		}),
	)

	client, err := New(authority, fakeClientID, cred, WithCache(&cache), WithHTTPClient(mockClient), WithInstanceDiscovery(false))
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	// Whitespace-only claims must be treated as "no claims".
	ar, err := client.AcquireTokenByCredential(ctx, tokenScope, WithClaimsFromClient("   "))
	if err != nil {
		t.Fatalf("AcquireTokenByCredential failed: %v", err)
	}
	if ar.AccessToken != accessToken {
		t.Fatalf("expected access token %q, got %q", accessToken, ar.AccessToken)
	}

	// A subsequent call with no claims option must hit the same cache entry (no network call).
	ar, err = client.AcquireTokenByCredential(ctx, tokenScope)
	if err != nil {
		t.Fatalf("second AcquireTokenByCredential failed: %v", err)
	}
	if ar.Metadata.TokenSource != TokenSourceCache {
		t.Fatalf("expected token from cache, got source %d", ar.Metadata.TokenSource)
	}
	if len(cache) != 1 {
		t.Fatalf("expected 1 cache entry (whitespace claims share the default partition), got %d", len(cache))
	}
}

// TestWithClaimsFromClientCacheIsolation verifies that client claims participate in the cache and
// partition it: distinct claims values produce distinct cache entries and distinct tokens, while a
// repeated claims value is served from the cache.
func TestWithClaimsFromClientCacheIsolation(t *testing.T) {
	cache := make(testCache)
	cred, err := NewCredFromSecret(fakeSecret)
	if err != nil {
		t.Fatal(err)
	}
	lmo := "login.microsoftonline.com"
	tenant := "test-tenant"
	authority := fmt.Sprintf(authorityFmt, lmo, tenant)
	tokenNone := "token-no-claims"
	tokenA := "token-claims-a"
	tokenB := "token-claims-b"

	mockClient := mock.NewClient()
	client, err := New(authority, fakeClientID, cred, WithCache(&cache), WithHTTPClient(mockClient), WithInstanceDiscovery(false))
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	appendToken := func(at string) {
		mockClient.AppendResponse(mock.WithBody(mock.GetAccessTokenBody(at, mock.GetIDToken(tenant, authority), "", "", 3600, 0)))
	}

	// Tenant discovery is fetched once for this client/authority.
	mockClient.AppendResponse(mock.WithBody(mock.GetTenantDiscoveryBody(lmo, tenant)))

	// 1. No claims → network call, tokenNone.
	appendToken(tokenNone)
	ar, err := client.AcquireTokenByCredential(ctx, tokenScope)
	if err != nil {
		t.Fatalf("no-claims acquire failed: %v", err)
	}
	if ar.AccessToken != tokenNone || ar.Metadata.TokenSource != TokenSourceIdentityProvider {
		t.Fatalf("no-claims: got token %q source %d", ar.AccessToken, ar.Metadata.TokenSource)
	}

	// 2. claimsA → network call, tokenA.
	appendToken(tokenA)
	ar, err = client.AcquireTokenByCredential(ctx, tokenScope, WithClaimsFromClient(clientClaimsA))
	if err != nil {
		t.Fatalf("claimsA acquire failed: %v", err)
	}
	if ar.AccessToken != tokenA || ar.Metadata.TokenSource != TokenSourceIdentityProvider {
		t.Fatalf("claimsA: got token %q source %d", ar.AccessToken, ar.Metadata.TokenSource)
	}

	// 3. claimsB → network call, tokenB (different claims ⇒ different cache entry).
	appendToken(tokenB)
	ar, err = client.AcquireTokenByCredential(ctx, tokenScope, WithClaimsFromClient(clientClaimsB))
	if err != nil {
		t.Fatalf("claimsB acquire failed: %v", err)
	}
	if ar.AccessToken != tokenB || ar.Metadata.TokenSource != TokenSourceIdentityProvider {
		t.Fatalf("claimsB: got token %q source %d", ar.AccessToken, ar.Metadata.TokenSource)
	}

	// 4. claimsA again → served from cache, tokenA (no network call).
	ar, err = client.AcquireTokenByCredential(ctx, tokenScope, WithClaimsFromClient(clientClaimsA))
	if err != nil {
		t.Fatalf("claimsA cached acquire failed: %v", err)
	}
	if ar.AccessToken != tokenA {
		t.Fatalf("claimsA cached: expected %q, got %q", tokenA, ar.AccessToken)
	}
	if ar.Metadata.TokenSource != TokenSourceCache {
		t.Fatalf("claimsA cached: expected cache source, got %d", ar.Metadata.TokenSource)
	}

	// 5. No claims again → served from cache, tokenNone.
	ar, err = client.AcquireTokenByCredential(ctx, tokenScope)
	if err != nil {
		t.Fatalf("no-claims cached acquire failed: %v", err)
	}
	if ar.AccessToken != tokenNone {
		t.Fatalf("no-claims cached: expected %q, got %q", tokenNone, ar.AccessToken)
	}
	if ar.Metadata.TokenSource != TokenSourceCache {
		t.Fatalf("no-claims cached: expected cache source, got %d", ar.Metadata.TokenSource)
	}

	// Three distinct partitions: no-claims, claimsA, claimsB.
	if len(cache) != 3 {
		t.Fatalf("expected 3 cache entries, got %d", len(cache))
	}
}

// TestWithClaimsFromClientRefreshStaysInPartition verifies that when a token acquired with client
// claims is proactively refreshed (its RefreshOn has passed), the refreshed token is written back into
// the SAME client-claims cache partition. A later silent call with the same claims must return the
// refreshed token from the cache, and a silent call without claims must NOT see it. This guards against
// the cross-MSAL bug where the proactive-refresh write-back dropped the claims (ext-cache-key) and broke
// claims-based cache isolation.
func TestWithClaimsFromClientRefreshStaysInPartition(t *testing.T) {
	accessToken := "token-claims-a-initial"
	refreshedToken := "token-claims-a-refreshed"
	noClaimsToken := "token-no-claims"
	homeTenant := "home-tenant"
	clientInfo := base64.RawStdEncoding.EncodeToString([]byte(
		fmt.Sprintf(`{"uid":"uid","utid":"%s"}`, homeTenant),
	))
	lmo := "login.microsoftonline.com"
	idToken := mock.GetIDToken(homeTenant, fmt.Sprintf(authorityFmt, lmo, homeTenant))

	originalTime := base.Now
	defer func() { base.Now = originalTime }()

	cred, err := NewCredFromSecret(fakeSecret)
	if err != nil {
		t.Fatal(err)
	}

	mockClient := mock.NewClient()
	mockClient.AppendResponse(mock.WithBody(mock.GetTenantDiscoveryBody(lmo, "common")))
	// Initial auth-code token for claimsA. RefreshOn is 1000s out so we can later move time past it.
	mockClient.AppendResponse(mock.WithBody(mock.GetAccessTokenBody(accessToken, idToken, "rt", clientInfo, 36000, 1000)))
	// Proactive-refresh token for claimsA. No refresh_in so it won't itself be eligible for refresh,
	// letting step 5 observe it as a clean cache hit.
	mockClient.AppendResponse(mock.WithBody(mock.GetAccessTokenBody(refreshedToken, idToken, "rt", clientInfo, 36000, 0)))
	// No-claims silent falls back to a fresh network call (the claimsA token is ext-cache-keyed).
	mockClient.AppendResponse(mock.WithBody(mock.GetAccessTokenBody(noClaimsToken, idToken, "rt", clientInfo, 36000, 1000)))

	client, err := New(fmt.Sprintf(authorityFmt, lmo, "common"), fakeClientID, cred, WithHTTPClient(mockClient), WithInstanceDiscovery(false))
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	// 1. Acquire with claimsA via auth code.
	ar, err := client.AcquireTokenByAuthCode(ctx, "code", "https://localhost", tokenScope, WithClaimsFromClient(clientClaimsA))
	if err != nil {
		t.Fatalf("auth-code claimsA acquire failed: %v", err)
	}
	if ar.AccessToken != accessToken {
		t.Fatalf("auth-code claimsA: expected %q, got %q", accessToken, ar.AccessToken)
	}
	account := ar.Account

	// 2. Silent with claimsA → served from cache (the initial token).
	ar, err = client.AcquireTokenSilent(ctx, tokenScope, WithSilentAccount(account), WithClaimsFromClient(clientClaimsA))
	if err != nil {
		t.Fatalf("silent claimsA (cache) failed: %v", err)
	}
	if ar.AccessToken != accessToken || ar.Metadata.TokenSource != TokenSourceCache {
		t.Fatalf("silent claimsA (cache): got token %q source %d", ar.AccessToken, ar.Metadata.TokenSource)
	}

	// 3. Move time past RefreshOn so the next claimsA silent proactively refreshes.
	fixedTime := originalTime().Add(1001 * time.Second)
	base.Now = func() time.Time { return fixedTime }

	// 4. Silent with claimsA → proactive refresh → new token from the IdP.
	ar, err = client.AcquireTokenSilent(ctx, tokenScope, WithSilentAccount(account), WithClaimsFromClient(clientClaimsA))
	if err != nil {
		t.Fatalf("silent claimsA (refresh) failed: %v", err)
	}
	if ar.AccessToken != refreshedToken || ar.Metadata.TokenSource != TokenSourceIdentityProvider {
		t.Fatalf("silent claimsA (refresh): expected refreshed IdP token, got token %q source %d", ar.AccessToken, ar.Metadata.TokenSource)
	}

	// 5. PRIMARY REGRESSION: silent with claimsA again → served from the cache and returns the REFRESHED
	// token, proving the refresh write-back stayed in the claimsA partition (ext-cache-key preserved).
	ar, err = client.AcquireTokenSilent(ctx, tokenScope, WithSilentAccount(account), WithClaimsFromClient(clientClaimsA))
	if err != nil {
		t.Fatalf("silent claimsA (cached refresh) failed: %v", err)
	}
	if ar.Metadata.TokenSource != TokenSourceCache {
		t.Fatalf("silent claimsA (cached refresh): expected cache source, got %d", ar.Metadata.TokenSource)
	}
	if ar.AccessToken != refreshedToken {
		t.Fatalf("silent claimsA (cached refresh): expected refreshed token %q, got %q", refreshedToken, ar.AccessToken)
	}

	// 6. ISOLATION: a no-claims silent must NOT return the refreshed claimsA token. The claimsA access
	// token is ext-cache-keyed, so a no-claims read skips it and falls back to a fresh network call.
	ar, err = client.AcquireTokenSilent(ctx, tokenScope, WithSilentAccount(account))
	if err != nil {
		t.Fatalf("silent no-claims failed: %v", err)
	}
	if ar.AccessToken == refreshedToken {
		t.Fatal("isolation broken: the refreshed client-claims token leaked into the no-claims read")
	}
	if ar.AccessToken != noClaimsToken {
		t.Fatalf("silent no-claims: expected fresh token %q, got %q", noClaimsToken, ar.AccessToken)
	}
}

// TestWithClaimsFromClientCombinedWithServerClaims verifies that when both WithClaims (server-issued)
// and WithClaimsFromClient are supplied, the server claims still bypass the cache (forcing a network
// call) and the wire "claims" parameter carries the merged value.
func TestWithClaimsFromClientCombinedWithServerClaims(t *testing.T) {
	cache := make(testCache)
	cred, err := NewCredFromSecret(fakeSecret)
	if err != nil {
		t.Fatal(err)
	}
	lmo := "login.microsoftonline.com"
	tenant := "test-tenant"
	authority := fmt.Sprintf(authorityFmt, lmo, tenant)
	serverClaims := `{"id_token":{"auth_time":{"essential":true}}}`

	mockClient := mock.NewClient()
	client, err := New(authority, fakeClientID, cred, WithCache(&cache), WithHTTPClient(mockClient), WithInstanceDiscovery(false))
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	// Prime the cache with a plain client-claims token (no server claims).
	mockClient.AppendResponse(mock.WithBody(mock.GetTenantDiscoveryBody(lmo, tenant)))
	mockClient.AppendResponse(mock.WithBody(mock.GetAccessTokenBody("token-primed", mock.GetIDToken(tenant, authority), "", "", 3600, 0)))
	if _, err := client.AcquireTokenByCredential(ctx, tokenScope, WithClaimsFromClient(clientClaimsA)); err != nil {
		t.Fatalf("priming acquire failed: %v", err)
	}

	// Now combine WithClaims (server) + WithClaimsFromClient. Server claims must bypass the cache,
	// and the wire "claims" value must contain both the server and client claims (merged).
	mockClient.AppendResponse(
		mock.WithBody(mock.GetAccessTokenBody("token-combined", mock.GetIDToken(tenant, authority), "", "", 3600, 0)),
		mock.WithCallback(func(r *http.Request) {
			if err := r.ParseForm(); err != nil {
				t.Fatal(err)
			}
			got := r.Form.Get("claims")
			var merged map[string]any
			if err := json.Unmarshal([]byte(got), &merged); err != nil {
				t.Fatalf("claims body param is not JSON: %v (%q)", err, got)
			}
			if _, ok := merged["id_token"]; !ok {
				t.Fatalf("merged claims missing server 'id_token' key: %q", got)
			}
			if _, ok := merged["access_token"]; !ok {
				t.Fatalf("merged claims missing client 'access_token' key: %q", got)
			}
		}),
	)
	ar, err := client.AcquireTokenByCredential(ctx, tokenScope, WithClaimsFromClient(clientClaimsA), WithClaims(serverClaims))
	if err != nil {
		t.Fatalf("combined acquire failed: %v", err)
	}
	if ar.Metadata.TokenSource != TokenSourceIdentityProvider {
		t.Fatalf("server claims must bypass the cache; expected identity-provider source, got %d", ar.Metadata.TokenSource)
	}
	if ar.AccessToken != "token-combined" {
		t.Fatalf("expected token-combined, got %q", ar.AccessToken)
	}
}

// TestWithClaimsFromClientOnBehalfOf verifies that client-originated claims are forwarded as the
// "claims" body parameter for the on-behalf-of flow (which threads through base.AcquireTokenOnBehalfOf),
// and that distinct claims values are cached separately.
func TestWithClaimsFromClientOnBehalfOf(t *testing.T) {
	cache := make(testCache)
	cred, err := NewCredFromSecret(fakeSecret)
	if err != nil {
		t.Fatal(err)
	}
	lmo := "login.microsoftonline.com"
	tenant := "tenant"
	assertion := "assertion"
	authority := fmt.Sprintf(authorityFmt, lmo, tenant)

	mockClient := mock.NewClient()
	// OBO does instance discovery twice before the first token request (see TestAcquireTokenOnBehalfOf).
	mockClient.AppendResponse(mock.WithBody(mock.GetInstanceDiscoveryBody(lmo, tenant)))
	mockClient.AppendResponse(mock.WithBody(mock.GetTenantDiscoveryBody(lmo, tenant)))
	mockClient.AppendResponse(
		mock.WithBody(mock.GetAccessTokenBody("obo-token-a", "", "rt", "", 86400, 43200)),
		mock.WithCallback(func(r *http.Request) {
			if err := r.ParseForm(); err != nil {
				t.Fatal(err)
			}
			if got := r.Form.Get("claims"); got != clientClaimsA {
				t.Fatalf("expected claims body param %q, got %q", clientClaimsA, got)
			}
		}),
	)

	client, err := New(authority, fakeClientID, cred, WithCache(&cache), WithHTTPClient(mockClient))
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	ar, err := client.AcquireTokenOnBehalfOf(ctx, assertion, tokenScope, WithClaimsFromClient(clientClaimsA))
	if err != nil {
		t.Fatalf("OBO acquire with client claims failed: %v", err)
	}
	if ar.AccessToken != "obo-token-a" {
		t.Fatalf("expected obo-token-a, got %q", ar.AccessToken)
	}

	// Same assertion + same claims → cache hit.
	ar, err = client.AcquireTokenOnBehalfOf(ctx, assertion, tokenScope, WithClaimsFromClient(clientClaimsA))
	if err != nil {
		t.Fatalf("OBO cached acquire failed: %v", err)
	}
	if ar.Metadata.TokenSource != TokenSourceCache {
		t.Fatalf("expected cache source, got %d", ar.Metadata.TokenSource)
	}

	// Same assertion + different claims → network call, separate cache entry.
	mockClient.AppendResponse(mock.WithBody(mock.GetAccessTokenBody("obo-token-b", "", "rt", "", 86400, 43200)))
	ar, err = client.AcquireTokenOnBehalfOf(ctx, assertion, tokenScope, WithClaimsFromClient(clientClaimsB))
	if err != nil {
		t.Fatalf("OBO acquire with different claims failed: %v", err)
	}
	if ar.AccessToken != "obo-token-b" || ar.Metadata.TokenSource != TokenSourceIdentityProvider {
		t.Fatalf("expected fresh obo-token-b, got token %q source %d", ar.AccessToken, ar.Metadata.TokenSource)
	}
}

// TestWithClaimsFromClientByUserFederatedIdentityCredential verifies that client-originated claims are
// forwarded as the "claims" body parameter for the user federated identity credential (FIC) flow,
// which uses the "user_fic" grant and (unlike OBO) the standard, non-partitioned cache manager.
func TestWithClaimsFromClientByUserFederatedIdentityCredential(t *testing.T) {
	cred, err := NewCredFromSecret(fakeSecret)
	if err != nil {
		t.Fatal(err)
	}
	lmo := "login.microsoftonline.com"
	tenant := "test-tenant"
	authority := fmt.Sprintf(authorityFmt, lmo, tenant)
	accessToken := "fic-client-claims"

	mockClient := mock.NewClient()
	mockClient.AppendResponse(mock.WithBody(mock.GetTenantDiscoveryBody(lmo, tenant)))
	mockClient.AppendResponse(
		mock.WithBody(mock.GetAccessTokenBody(accessToken, mock.GetIDToken(tenant, authority), "rt", fakeClientInfo("user-oid", tenant), 3600, 0)),
		mock.WithCallback(func(r *http.Request) {
			if err := r.ParseForm(); err != nil {
				t.Fatal(err)
			}
			if !r.Form.Has("claims") {
				t.Fatal("expected 'claims' parameter in request body")
			}
			if got := r.Form.Get("claims"); got != clientClaimsA {
				t.Fatalf("expected claims body param %q, got %q", clientClaimsA, got)
			}
		}),
	)

	client, err := New(authority, fakeClientID, cred, WithHTTPClient(mockClient), WithInstanceDiscovery(false))
	if err != nil {
		t.Fatal(err)
	}
	ar, err := client.AcquireTokenByUserFederatedIdentityCredential(
		context.Background(), tokenScope, "federated-credential",
		WithUserObjectID("user-oid-value"), WithClaimsFromClient(clientClaimsA))
	if err != nil {
		t.Fatalf("AcquireTokenByUserFederatedIdentityCredential failed: %v", err)
	}
	if ar.AccessToken != accessToken {
		t.Fatalf("expected access token %q, got %q", accessToken, ar.AccessToken)
	}
}

// TestWithClaimsFromClientByAuthCode verifies that client-originated claims are forwarded as the
// "claims" body parameter for the authorization code flow.
func TestWithClaimsFromClientByAuthCode(t *testing.T) {
	cred, err := NewCredFromSecret(fakeSecret)
	if err != nil {
		t.Fatal(err)
	}
	lmo := "login.microsoftonline.com"
	tenant := "test-tenant"
	authority := fmt.Sprintf(authorityFmt, lmo, tenant)
	accessToken := "authcode-client-claims"

	mockClient := mock.NewClient()
	mockClient.AppendResponse(mock.WithBody(mock.GetTenantDiscoveryBody(lmo, tenant)))
	mockClient.AppendResponse(
		mock.WithBody(mock.GetAccessTokenBody(accessToken, mock.GetIDToken(tenant, authority), "", "", 3600, 0)),
		mock.WithCallback(func(r *http.Request) {
			if err := r.ParseForm(); err != nil {
				t.Fatal(err)
			}
			if !r.Form.Has("claims") {
				t.Fatal("expected 'claims' parameter in request body")
			}
			if got := r.Form.Get("claims"); got != clientClaimsA {
				t.Fatalf("expected claims body param %q, got %q", clientClaimsA, got)
			}
		}),
	)

	client, err := New(authority, fakeClientID, cred, WithHTTPClient(mockClient), WithInstanceDiscovery(false))
	if err != nil {
		t.Fatal(err)
	}
	ar, err := client.AcquireTokenByAuthCode(
		context.Background(), "code", localhost, tokenScope, WithClaimsFromClient(clientClaimsA))
	if err != nil {
		t.Fatalf("AcquireTokenByAuthCode failed: %v", err)
	}
	if ar.AccessToken != accessToken {
		t.Fatalf("expected access token %q, got %q", accessToken, ar.AccessToken)
	}
}

// TestWithClaimsFromClientByUsernamePassword verifies that client-originated claims are forwarded as
// the "claims" body parameter for the resource-owner password credential flow.
func TestWithClaimsFromClientByUsernamePassword(t *testing.T) {
	cred, err := NewCredFromSecret(fakeSecret)
	if err != nil {
		t.Fatal(err)
	}
	lmo := "login.microsoftonline.com"
	tenant := "test-tenant"
	authority := fmt.Sprintf(authorityFmt, lmo, tenant)
	accessToken := "up-client-claims"

	mockClient := mock.NewClient()
	mockClient.AppendResponse(mock.WithBody(mock.GetTenantDiscoveryBody(lmo, tenant)))
	mockClient.AppendResponse(mock.WithBody([]byte(`{"account_type":"Managed","cloud_audience_urn":"urn","cloud_instance_name":"...","domain_name":"..."}`)))
	mockClient.AppendResponse(
		mock.WithBody(mock.GetAccessTokenBody(accessToken, mock.GetIDToken(tenant, authority), "", "", 3600, 0)),
		mock.WithCallback(func(r *http.Request) {
			if err := r.ParseForm(); err != nil {
				t.Fatal(err)
			}
			if !r.Form.Has("claims") {
				t.Fatal("expected 'claims' parameter in request body")
			}
			if got := r.Form.Get("claims"); got != clientClaimsA {
				t.Fatalf("expected claims body param %q, got %q", clientClaimsA, got)
			}
		}),
	)

	client, err := New(authority, fakeClientID, cred, WithHTTPClient(mockClient), WithInstanceDiscovery(false))
	if err != nil {
		t.Fatal(err)
	}
	ar, err := client.AcquireTokenByUsernamePassword(
		context.Background(), tokenScope, "username", "password", WithClaimsFromClient(clientClaimsA))
	if err != nil {
		t.Fatalf("AcquireTokenByUsernamePassword failed: %v", err)
	}
	if ar.AccessToken != accessToken {
		t.Fatalf("expected access token %q, got %q", accessToken, ar.AccessToken)
	}
}
