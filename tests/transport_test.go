package tests

import (
	"net/http"
	"testing"
	"time"

	"github.com/AuditWard/auditward-agent/internal/client"
)

// AC-host-agent-skeleton-8
func TestTheHTTPClientUsesTheEnvironmentProxyAndTheSystemRoots(t *testing.T) {
	c := client.New(client.DefaultBaseURL, "auditward-agent/"+agentVersion)

	if c.BaseURL != "https://platform-api.auditward.com" {
		t.Errorf("base URL %q", c.BaseURL)
	}
	if c.HTTP.Timeout != 60*time.Second || client.RequestTimeout != 60*time.Second {
		t.Errorf("request timeout %v", c.HTTP.Timeout)
	}
	transport, ok := c.HTTP.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("transport is %T", c.HTTP.Transport)
	}
	if transport.Proxy == nil {
		t.Errorf("the transport does not take its proxy from the environment")
	}
	if tls := transport.TLSClientConfig; tls != nil {
		if tls.RootCAs != nil || tls.InsecureSkipVerify || tls.VerifyPeerCertificate != nil || tls.VerifyConnection != nil {
			t.Errorf("the transport pins or skips certificates: %+v", tls)
		}
	}
	if transport.TLSHandshakeTimeout <= 0 || transport.ResponseHeaderTimeout <= 0 || transport.ResponseHeaderTimeout > c.HTTP.Timeout {
		t.Errorf("handshake timeout %v, response header timeout %v", transport.TLSHandshakeTimeout, transport.ResponseHeaderTimeout)
	}
}

// AC-host-agent-skeleton-8
func TestTheAPIBaseMustBeAnHTTPSURL(t *testing.T) {
	for _, base := range []string{"https://platform-api.auditward.com", "https://agent-api.example.test:8443/"} {
		if err := client.CheckBaseURL(base); err != nil {
			t.Errorf("%s refused: %v", base, err)
		}
	}
	for _, base := range []string{
		"http://platform-api.auditward.com",
		"ftp://platform-api.auditward.com",
		"platform-api.auditward.com",
		"https://",
		"https://platform-api.auditward.com/?debug=1",
		"https://platform-api.auditward.com/#top",
		"https://user:pass@platform-api.auditward.com",
	} {
		if err := client.CheckBaseURL(base); err == nil {
			t.Errorf("%s accepted", base)
		}
	}
}
