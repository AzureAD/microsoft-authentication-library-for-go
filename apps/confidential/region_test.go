// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

package confidential

import (
	"context"
	"net/http"
	"slices"
	"testing"

	"github.com/AzureAD/microsoft-authentication-library-for-go/apps/internal/mock"
)

func TestRegionAuthorityHostCheck(t *testing.T) {
	const (
		tenant       = "tenant"
		custom       = "custom.example"
		regional     = "eastus.custom.example"
		global       = "login.microsoftonline.com"
		publicRegion = "eastus.login.microsoft.com"
	)
	cred, err := NewCredFromSecret(fakeSecret)
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name, host, region, regionalHost string
		discoveryStatus                  int
		discoveryBody                    []byte
		reject                           bool
	}{
		{name: "invalid_instance", host: custom, region: "eastus", discoveryStatus: http.StatusBadRequest, discoveryBody: []byte(`{"error":"invalid_instance"}`), reject: true},
		{name: "invalid_instance with detected region", host: custom, region: AutoDetectRegion(), discoveryStatus: http.StatusBadRequest, discoveryBody: []byte(`{"error":"invalid_instance"}`), reject: true},
		{name: "recognized by discovery", host: custom, region: "eastus", regionalHost: regional, discoveryStatus: http.StatusOK, discoveryBody: mock.GetInstanceDiscoveryBody(custom, tenant)},
		{name: "server error", host: custom, region: "eastus", regionalHost: regional, discoveryStatus: http.StatusNotImplemented},
		{name: "other bad request", host: custom, region: AutoDetectRegion(), regionalHost: regional, discoveryStatus: http.StatusBadRequest, discoveryBody: []byte(`{"error":"invalid_request"}`)},
		{name: "trusted host", host: global, region: "eastus", regionalHost: publicRegion},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Setenv("REGION_NAME", "eastus")
			var requests []string
			record := mock.WithCallback(func(r *http.Request) { requests = append(requests, r.URL.Host) })
			mockClient := mock.NewClient()
			var expected []string
			if test.discoveryStatus != 0 {
				mockClient.AppendResponse(mock.WithHTTPStatusCode(test.discoveryStatus), mock.WithBody(test.discoveryBody), record)
				expected = append(expected, global)
			}
			if !test.reject {
				mockClient.AppendResponse(mock.WithBody(mock.GetTenantDiscoveryBody(test.regionalHost, tenant)), record)
				mockClient.AppendResponse(mock.WithBody(mock.GetAccessTokenBody(token, "", "", "", 3600, 0)), record)
				expected = append(expected, test.regionalHost, test.regionalHost)
			}

			client, err := New("https://"+test.host+"/"+tenant, fakeClientID, cred, WithHTTPClient(mockClient), WithAzureRegion(test.region))
			if err != nil {
				t.Fatal(err)
			}
			_, err = client.AcquireTokenByCredential(context.Background(), tokenScope)
			if test.reject != (err != nil) {
				t.Fatalf("unexpected error: %v", err)
			}
			if !slices.Equal(requests, expected) {
				t.Fatalf("expected requests %v, got %v", expected, requests)
			}
		})
	}
}
