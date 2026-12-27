package authorizer

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"sync"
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
func newIdentityBindingProxyTransportFromEnv() (*identityBindingProxyTransport, error) {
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
	proxyURL     *url.URL
	caFile       string
	caData       []byte
	sniName      string
	mu           sync.RWMutex
	transport    *http.Transport
	loadedCA     []byte
	loadedCAFile os.FileInfo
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

// sameCAFile compares the target file, not the visible symlink. Kubernetes
// projected volumes replace that target when the CA rotates.
func sameCAFile(a, b os.FileInfo) bool {
	return a != nil && b != nil && os.SameFile(a, b) &&
		a.Size() == b.Size() && a.ModTime().Equal(b.ModTime())
}

func (p *identityBindingProxyTransport) caFileInfo() (os.FileInfo, error) {
	info, err := os.Stat(p.caFile)
	if err != nil {
		return nil, fmt.Errorf("stat %s: %w", identityBindingCAFileEnv, err)
	}
	return info, nil
}

// cachedTransport must be called while holding p.mu.
func (p *identityBindingProxyTransport) cachedTransport(info os.FileInfo) *http.Transport {
	if p.transport != nil && (p.caFile == "" || sameCAFile(info, p.loadedCAFile)) {
		return p.transport
	}
	return nil
}

// transportForRequest uses one CA source; either AZURE_KUBERNETES_CA_FILE (written to caFile)
// or AZURE_KUBERNETES_CA_DATA (written to caData) is provided.
// if caFile is provided we check it for rotation on each
// request, while caData is fixed when the proxy is created. If neither is set,
// the transport uses the system CA roots. The two sources are mutually exclusive.
func (p *identityBindingProxyTransport) transportForRequest() (*http.Transport, error) {
	var info os.FileInfo
	var err error
	if p.caFile != "" {
		info, err = p.caFileInfo()
		if err != nil {
			return nil, err
		}
	}

	p.mu.RLock()
	cached := p.cachedTransport(info)
	p.mu.RUnlock()
	if cached != nil {
		return cached, nil
	}

	// Either CA file has changed or we need to create a new transport.
	p.mu.Lock()
	defer p.mu.Unlock()
	var caData []byte
	if p.caFile != "" {
		// Another request may have loaded this version while we waited for the
		// write lock. Check again before opening and reading the file.
		info, err = p.caFileInfo()
		if err != nil {
			return nil, err
		}
		if cached := p.cachedTransport(info); cached != nil {
			return cached, nil
		}

		// The file metadata changed. Read its contents before deciding whether
		// the transport needs to be replaced.
		file, err := os.Open(p.caFile)
		if err != nil {
			return nil, fmt.Errorf("open %s: %w", identityBindingCAFileEnv, err)
		}
		defer file.Close()
		// Stat the opened file so the cached metadata describes the bytes read,
		// even if Kubernetes swaps the projected-volume symlink meanwhile.
		info, err = file.Stat()
		if err != nil {
			return nil, fmt.Errorf("stat %s: %w", identityBindingCAFileEnv, err)
		}
		caData, err = io.ReadAll(file)
		if err != nil {
			return nil, fmt.Errorf("read %s: %w", identityBindingCAFileEnv, err)
		}
		if len(caData) == 0 {
			// The file can be briefly empty during CA rotation. Keep using the
			// previous transport, but check the file again on the next request.
			if p.transport != nil {
				return p.transport, nil
			}
			return nil, fmt.Errorf("%s is empty", identityBindingCAFileEnv)
		}
		if p.transport != nil && bytes.Equal(caData, p.loadedCA) {
			p.loadedCAFile = info
			return p.transport, nil
		}
	} else {
		caData = p.caData
		if p.transport != nil {
			return p.transport, nil
		}
	}

	transport, err := p.newTransport(caData)
	if err != nil {
		return nil, err
	}
	if p.transport != nil {
		p.transport.CloseIdleConnections()
	}
	p.transport = transport
	p.loadedCA = bytes.Clone(caData)
	p.loadedCAFile = info
	return p.transport, nil
}

func (p *identityBindingProxyTransport) newTransport(caData []byte) (*http.Transport, error) {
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
	return transport, nil
}
