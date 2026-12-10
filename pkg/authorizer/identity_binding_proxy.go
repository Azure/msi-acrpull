package authorizer

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"sync"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore/policy"
)

const (
	identityBindingProxyEnv  = "AZURE_KUBERNETES_TOKEN_PROXY"
	identityBindingCAFileEnv = "AZURE_KUBERNETES_CA_FILE"
	identityBindingCADataEnv = "AZURE_KUBERNETES_CA_DATA"
	identityBindingSNIEnv    = "AZURE_KUBERNETES_SNI_NAME"
)

// The Azure SDK's identity binding proxy transport is internal to azidentity and
// EnableAzureProxy is available only on WorkloadIdentityCredential, which reads a
// token file. This adapter gives ClientAssertionCredential the same URL routing,
// TLS configuration, and CA file rotation while keeping minted tokens in memory.
// Keep its behavior aligned with azidentity/internal/customtokenproxy when updating
// the Azure SDK dependency.
func newIdentityBindingProxyTransportFromEnv() (policy.Transporter, error) {
	rawURL := os.Getenv(identityBindingProxyEnv)
	if rawURL == "" {
		return nil, fmt.Errorf("%s is required for identity binding", identityBindingProxyEnv)
	}
	proxyURL, err := url.Parse(rawURL)
	if err != nil {
		return nil, fmt.Errorf("parse %s: %w", identityBindingProxyEnv, err)
	}
	if proxyURL.Scheme != "https" || proxyURL.Hostname() == "" || proxyURL.User != nil || proxyURL.RawQuery != "" || proxyURL.Fragment != "" {
		return nil, fmt.Errorf("%s must be an HTTPS URL without user info, query, or fragment", identityBindingProxyEnv)
	}
	if proxyURL.Path == "" {
		proxyURL.Path = "/"
	}

	caFile := os.Getenv(identityBindingCAFileEnv)
	caData := os.Getenv(identityBindingCADataEnv)
	if caFile != "" && caData != "" {
		return nil, fmt.Errorf("only one of %s and %s can be set", identityBindingCAFileEnv, identityBindingCADataEnv)
	}

	proxy := &identityBindingProxyTransport{
		proxyURL: proxyURL,
		caFile:   caFile,
		caData:   []byte(caData),
		sniName:  os.Getenv(identityBindingSNIEnv),
	}
	if _, err := proxy.transportForRequest(); err != nil {
		return nil, err
	}
	return proxy, nil
}

type identityBindingProxyTransport struct {
	proxyURL  *url.URL
	caFile    string
	caData    []byte
	sniName   string
	mu        sync.Mutex
	transport *http.Transport
	loadedCA  []byte
}

func (p *identityBindingProxyTransport) Do(req *http.Request) (*http.Response, error) {
	transport, err := p.transportForRequest()
	if err != nil {
		return nil, err
	}

	proxied := req.Clone(req.Context())
	rawQuery := proxied.URL.RawQuery
	proxied.URL = p.proxyURL.JoinPath(proxied.URL.EscapedPath())
	proxied.URL.RawQuery = rawQuery
	return transport.RoundTrip(proxied)
}

func (p *identityBindingProxyTransport) transportForRequest() (*http.Transport, error) {
	p.mu.Lock()
	defer p.mu.Unlock()

	var caData []byte
	if p.caFile != "" {
		var err error
		caData, err = os.ReadFile(p.caFile)
		if err != nil {
			return nil, fmt.Errorf("read %s: %w", identityBindingCAFileEnv, err)
		}
		if len(caData) == 0 {
			if p.transport != nil {
				return p.transport, nil
			}
			return nil, fmt.Errorf("%s is empty", identityBindingCAFileEnv)
		}
	} else {
		caData = p.caData
	}
	if p.transport != nil && bytes.Equal(caData, p.loadedCA) {
		return p.transport, nil
	}

	var roots *x509.CertPool
	if len(caData) != 0 {
		roots = x509.NewCertPool()
		if !roots.AppendCertsFromPEM(caData) {
			return nil, fmt.Errorf("invalid identity binding proxy CA certificate")
		}
	}

	base, ok := http.DefaultTransport.(*http.Transport)
	if !ok {
		return nil, fmt.Errorf("default HTTP transport is not an *http.Transport")
	}
	transport := base.Clone()
	if transport.TLSClientConfig == nil {
		transport.TLSClientConfig = &tls.Config{}
	} else {
		transport.TLSClientConfig = transport.TLSClientConfig.Clone()
	}
	transport.TLSClientConfig.RootCAs = roots
	transport.TLSClientConfig.ServerName = p.sniName
	if p.transport != nil {
		p.transport.CloseIdleConnections()
	}
	p.transport = transport
	p.loadedCA = bytes.Clone(caData)
	return p.transport, nil
}
