// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

package confidential_test

import (
	"context"
	"fmt"
	"log"
	"os"

	"github.com/AzureAD/microsoft-authentication-library-for-go/apps/confidential"
)

// This example demonstrates the authorization code flow with PKCE and a custom state in a web application.
func ExampleClient_AuthCodeURL_pkce() {
	cred, err := confidential.NewCredFromSecret("client_secret")
	if err != nil {
		// TODO: handle error
	}
	client, err := confidential.New("https://login.microsoftonline.com/your_tenant", "client_id", cred)
	if err != nil {
		// TODO: handle error
	}
	redirectURI := "https://localhost/redirect"
	scopes := []string{"scope"}

	// Before redirecting the user to sign in, create a code verifier and a random, unguessable state.
	// Store both where the redirect handler can find them, such as in the user's session.
	verifier, challenge, err := confidential.NewCodeVerifier()
	if err != nil {
		// TODO: handle error
	}
	state := "random_state"
	authURL, err := client.AuthCodeURL(
		context.TODO(),
		"client_id",
		redirectURI,
		scopes,
		confidential.WithCodeChallenge(challenge),
		confidential.WithState(state),
	)
	if err != nil {
		// TODO: handle error
	}
	// TODO: redirect the user to authURL
	_ = authURL

	// After the user signs in, the authority redirects to redirectURI with "code" and "state" query
	// parameters. Verify the state matches the one sent above, then redeem the code with the verifier.
	code := "code_from_redirect"
	result, err := client.AcquireTokenByAuthCode(context.TODO(), code, redirectURI, scopes, confidential.WithChallenge(verifier))
	if err != nil {
		// TODO: handle error
	}

	// TODO: use access token
	_ = result.AccessToken
}

// This example demonstrates the general pattern for authenticating with MSAL Go:
//   - create a client (only necessary at application start--it's best to reuse client instances)
//   - call AcquireTokenSilent() to search for a cached access token
//   - if the cache misses, acquire a new token
func Example() {
	cred, err := confidential.NewCredFromSecret("client_secret")
	if err != nil {
		// TODO: handle error
	}
	client, err := confidential.New("https://login.microsoftonline.com/your_tenant", "client_id", cred)
	if err != nil {
		// TODO: handle error
	}

	scopes := []string{"scope"}
	result, err := client.AcquireTokenSilent(context.TODO(), scopes)
	if err != nil {
		// cache miss, authenticate with another AcquireToken* method
		result, err = client.AcquireTokenByCredential(context.TODO(), scopes)
		if err != nil {
			// TODO: handle error
		}
	}

	// TODO: use access token
	_ = result.AccessToken
}

func ExampleClient_AcquireTokenByCredential_forceRefresh() {
	cred, err := confidential.NewCredFromSecret("client_secret")
	if err != nil {
		log.Fatal(err)
	}
	client, err := confidential.New("https://login.microsoftonline.com/your_tenant", "client_id", cred)
	if err != nil {
		log.Fatal(err)
	}

	// Bypass MSAL's access token lookup for this call, without manufacturing a claims challenge.
	// Later calls without this option can reuse the newly acquired token.
	result, err := client.AcquireTokenByCredential(context.TODO(), []string{"scope"}, confidential.WithForceRefresh(true))
	if err != nil {
		log.Fatal(err)
	}
	_ = result.AccessToken
}

func ExampleNewCredFromCert_pem() {
	b, err := os.ReadFile("key.pem")
	if err != nil {
		log.Fatal(err)
	}

	// This extracts our public certificates and private key from the PEM file. If it is
	// encrypted, the second argument must be password to decode.
	certs, priv, err := confidential.CertFromPEM(b, "")
	if err != nil {
		log.Fatal(err)
	}

	cred, err := confidential.NewCredFromCert(certs, priv)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(cred) // Simply here so cred is used, otherwise won't compile.
}

// This example demonstrates the general pattern for authenticating FMI-based confidential clients.
// It shows how to create a confidential client and acquire a token using an FMI path.
// This uses a RMA token as assertion for fetching the token
func ExampleClient_AcquireTokenByCredential_withFMIPath() {
	cred := confidential.NewCredFromAssertionCallback(
		func(ctx context.Context, aro confidential.AssertionRequestOptions) (string, error) {
			//TODO: implement logic to acquire RMA token
			return "fakeToken", nil
		})

	client, err := confidential.New("https://login.microsoftonline.com/your_tenant", "urn:microsoft:identity:fmi", cred)
	if err != nil {
		// TODO: handle error
	}

	scopes := []string{"scope"}
	result, err := client.AcquireTokenByCredential(context.TODO(), scopes, confidential.WithFMIPath("some/path"))
	if err != nil {
		// TODO: handle error
	}

	// TODO: use access token
	_ = result.AccessToken
}
