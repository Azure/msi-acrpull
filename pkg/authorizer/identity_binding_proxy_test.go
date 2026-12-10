package authorizer

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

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

func TestIdentityBindingARMTokenReusesProxyTransport(t *testing.T) {
	var connections atomic.Int32
	assertions := make(chan string, 2)
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/.well-known/openid-configuration") {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"authorization_endpoint":"https://login.microsoftonline.com/tenant-id/oauth2/v2.0/authorize","token_endpoint":"https://login.microsoftonline.com/tenant-id/oauth2/v2.0/token","issuer":"https://login.microsoftonline.com/tenant-id/v2.0"}`)
			return
		}
		if err := r.ParseForm(); err != nil {
			t.Error(err)
		}
		assertions <- r.Form.Get("client_assertion")
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"token_type":"Bearer","access_token":"arm-token","expires_in":3600}`)
	}))
	server.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			connections.Add(1)
		}
	}
	server.StartTLS()
	defer server.Close()

	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
	t.Setenv(identityBindingProxyEnv, "")
	t.Setenv(identityBindingCADataEnv, string(ca))
	t.Setenv(identityBindingCAFileEnv, "")
	t.Setenv(identityBindingSNIEnv, "")

	spec := msiacrpullv1beta2.AcrPullBindingSpec{
		ACR: msiacrpullv1beta2.AcrConfiguration{Environment: msiacrpullv1beta2.AzureEnvironmentPublicCloud},
		Auth: msiacrpullv1beta2.AuthenticationMethod{
			WorkloadIdentity: &msiacrpullv1beta2.WorkloadIdentityAuth{TokenExchange: msiacrpullv1beta2.TokenExchangeIdentityBinding},
		},
	}
	fetcher := &BindingARMTokenFetcher{}
	if _, err := fetcher.GetToken(context.Background(), spec, "tenant-id", "client-id", "first-jwt"); err == nil || !strings.Contains(err.Error(), identityBindingProxyEnv) {
		t.Fatalf("expected missing proxy configuration error, got %v", err)
	}
	t.Setenv(identityBindingProxyEnv, server.URL)

	for _, jwt := range []string{"first-jwt", "second-jwt"} {
		token, err := fetcher.GetToken(context.Background(), spec, "tenant-id", "client-id", jwt)
		if err != nil {
			t.Fatal(err)
		}
		if token.Token != "arm-token" {
			t.Fatalf("unexpected ARM token: %q", token.Token)
		}
	}
	for _, want := range []string{"first-jwt", "second-jwt"} {
		if got := <-assertions; got != want {
			t.Errorf("client assertion = %q, want %q", got, want)
		}
	}
	if got := connections.Load(); got != 1 {
		t.Errorf("proxy connections = %d, want 1", got)
	}
}

func TestIdentityBindingProxyTransportConcurrentReadersAndCARotation(t *testing.T) {
	firstServer := httptest.NewTLSServer(http.NotFoundHandler())
	defer firstServer.Close()
	// httptest servers share a default certificate, so generate a distinct CA.
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		NotBefore:             time.Now().Add(-time.Minute),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	caFile := filepath.Join(dir, "ca.pem")
	firstPath := filepath.Join(dir, "first.pem")
	secondPath := filepath.Join(dir, "second.pem")
	emptyPath := filepath.Join(dir, "empty.pem")
	firstCA := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: firstServer.Certificate().Raw})
	secondCA := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	// Give both files the same size and modification time. The symlink target's
	// file identity must still reveal a projected-volume rotation.
	if len(firstCA) < len(secondCA) {
		firstCA = append(firstCA, []byte(strings.Repeat("\n", len(secondCA)-len(firstCA)))...)
	} else {
		secondCA = append(secondCA, []byte(strings.Repeat("\n", len(firstCA)-len(secondCA)))...)
	}
	for path, content := range map[string][]byte{firstPath: firstCA, secondPath: secondCA, emptyPath: nil} {
		if err := os.WriteFile(path, content, 0600); err != nil {
			t.Fatal(err)
		}
	}
	fixedTime := time.Unix(1_700_000_000, 0)
	for _, path := range []string{firstPath, secondPath} {
		if err := os.Chtimes(path, fixedTime, fixedTime); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(firstPath, caFile); err != nil {
		t.Fatal(err)
	}
	rotateCA := func(target string) {
		next := caFile + ".next"
		if err := os.Symlink(target, next); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(next, caFile); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv(identityBindingProxyEnv, firstServer.URL)
	t.Setenv(identityBindingCAFileEnv, caFile)
	t.Setenv(identityBindingCADataEnv, "")
	t.Setenv(identityBindingSNIEnv, "")

	proxy, err := newIdentityBindingProxyTransportFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	firstTransport, err := proxy.transportForRequest()
	if err != nil {
		t.Fatal(err)
	}

	var readers sync.WaitGroup
	for range 16 {
		readers.Add(1)
		go func() {
			defer readers.Done()
			for range 20 {
				transport, err := proxy.transportForRequest()
				if err != nil {
					t.Errorf("get cached transport: %v", err)
					return
				}
				if transport != firstTransport {
					t.Error("unchanged CA replaced the transport")
					return
				}
			}
		}()
	}
	readers.Wait()

	// The empty file can be observed while the mount is being rotated.
	rotateCA(emptyPath)
	if transport, err := proxy.transportForRequest(); err != nil || transport != firstTransport {
		t.Fatalf("empty CA file should retain the previous transport: %v", err)
	}
	rotateCA(secondPath)
	rotatedTransports := make(chan *http.Transport, 16)
	for range 16 {
		readers.Add(1)
		go func() {
			defer readers.Done()
			transport, err := proxy.transportForRequest()
			if err != nil {
				t.Errorf("get rotated transport: %v", err)
				return
			}
			rotatedTransports <- transport
		}()
	}
	readers.Wait()
	close(rotatedTransports)
	var secondTransport *http.Transport
	for transport := range rotatedTransports {
		if transport == firstTransport {
			t.Error("rotated CA did not replace the transport")
		}
		if secondTransport == nil {
			secondTransport = transport
		} else if transport != secondTransport {
			t.Error("concurrent requests created more than one transport for the rotated CA")
		}
	}
	if secondTransport == nil {
		t.Fatal("no transport was returned after CA rotation")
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
