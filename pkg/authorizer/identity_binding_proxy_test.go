package authorizer

import (
	"context"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	msiacrpullv1beta2 "github.com/Azure/msi-acrpull/api/v1beta2"
)

func TestIdentityBindingProxyTransport(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.EscapedPath() != "/proxy/tenant/oauth2/v2.0/token" || r.URL.RawQuery != "x=1" {
			t.Errorf("unexpected proxy URL: %s", r.URL)
		}
		if r.Header.Get("X-Test") != "assertion" {
			t.Errorf("request header was not preserved")
		}
		body, err := io.ReadAll(r.Body)
		if err != nil || string(body) != "token-body" {
			t.Errorf("request body was not preserved: %q, %v", body, err)
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
	t.Setenv(identityBindingProxyEnv, server.URL+"/proxy")
	t.Setenv(identityBindingCADataEnv, string(ca))
	t.Setenv(identityBindingCAFileEnv, "")
	t.Setenv(identityBindingSNIEnv, "")

	transport, err := newIdentityBindingProxyTransportFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequest(http.MethodPost, "https://login.microsoftonline.com/tenant/oauth2/v2.0/token?x=1", strings.NewReader("token-body"))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("X-Test", "assertion")
	resp, err := transport.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("unexpected response status: %s", resp.Status)
	}
}

func TestIdentityBindingARMTokenUsesProxy(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/.well-known/openid-configuration") {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"authorization_endpoint":"https://login.microsoftonline.com/tenant-id/oauth2/v2.0/authorize","token_endpoint":"https://login.microsoftonline.com/tenant-id/oauth2/v2.0/token","issuer":"https://login.microsoftonline.com/tenant-id/v2.0"}`)
			return
		}
		if !strings.HasSuffix(r.URL.Path, "/oauth2/v2.0/token") {
			t.Errorf("unexpected request path: %s", r.URL.Path)
		}
		if err := r.ParseForm(); err != nil {
			t.Error(err)
		}
		if got := r.Form.Get("client_assertion"); got != "service-account-jwt" {
			t.Errorf("unexpected client assertion: %q", got)
		}
		if got := r.Form.Get("client_id"); got != "client-id" {
			t.Errorf("unexpected client ID: %q", got)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"token_type":"Bearer","access_token":"arm-token","expires_in":3600}`)
	}))
	defer server.Close()

	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
	t.Setenv(identityBindingProxyEnv, server.URL)
	t.Setenv(identityBindingCADataEnv, string(ca))
	t.Setenv(identityBindingCAFileEnv, "")
	t.Setenv(identityBindingSNIEnv, "")

	spec := msiacrpullv1beta2.AcrPullBindingSpec{
		ACR: msiacrpullv1beta2.AcrConfiguration{Environment: msiacrpullv1beta2.AzureEnvironmentPublicCloud},
		Auth: msiacrpullv1beta2.AuthenticationMethod{
			WorkloadIdentity: &msiacrpullv1beta2.WorkloadIdentityAuth{TokenExchange: msiacrpullv1beta2.TokenExchangeIdentityBinding},
		},
	}
	token, err := ARMTokenForBinding(context.Background(), spec, "tenant-id", "client-id", "service-account-jwt")
	if err != nil {
		t.Fatal(err)
	}
	if token.Token != "arm-token" {
		t.Fatalf("unexpected ARM token: %q", token.Token)
	}
}

func TestIdentityBindingProxyTransportConfiguration(t *testing.T) {
	for _, tc := range []struct {
		name, endpoint, caFile, caData, wantError string
	}{
		{name: "missing endpoint", wantError: identityBindingProxyEnv},
		{name: "plain HTTP", endpoint: "http://localhost", wantError: "HTTPS URL"},
		{name: "two CA sources", endpoint: "https://localhost", caFile: "/tmp/ca", caData: "cert", wantError: "only one"},
		{name: "invalid CA", endpoint: "https://localhost", caData: "cert", wantError: "invalid identity binding proxy CA"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(identityBindingProxyEnv, tc.endpoint)
			t.Setenv(identityBindingCAFileEnv, tc.caFile)
			t.Setenv(identityBindingCADataEnv, tc.caData)
			t.Setenv(identityBindingSNIEnv, "")
			_, err := newIdentityBindingProxyTransportFromEnv()
			if err == nil || !strings.Contains(err.Error(), tc.wantError) {
				t.Fatalf("expected error containing %q, got %v", tc.wantError, err)
			}
		})
	}
}
