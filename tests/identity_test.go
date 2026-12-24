package tests

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/AuditWard/auditward-agent/internal/client"
	"github.com/AuditWard/auditward-agent/internal/inventory"
)

const (
	imdsTokenPath     = "/latest/api/token"
	imdsDocumentPath  = "/latest/dynamic/instance-identity/document"
	imdsSignaturePath = "/latest/dynamic/instance-identity/signature"
	imdsToken         = "imds-session-token"
	identityDocument  = "{\n  \"accountId\" : \"111122223333\",\n  \"architecture\" : \"x86_64\",\n" +
		"  \"instanceId\" : \"i-0123456789abcdef0\",\n  \"region\" : \"eu-west-1\"\n}"
	identitySignature = "dGVzdC1zaWduYXR1cmUtbGluZS1vbmU=\ndGVzdC1zaWduYXR1cmUtbGluZS10d28=\n"
)

type imdsRequest struct {
	Method string
	Path   string
	Token  string
	TTL    string
}

type fakeIMDS struct {
	mu        sync.Mutex
	requests  []imdsRequest
	refusePut bool
	document  string
	signature string
	hang      chan struct{}
	srv       *httptest.Server
}

func newFakeIMDS(t *testing.T) *fakeIMDS {
	t.Helper()
	f := &fakeIMDS{document: identityDocument, signature: identitySignature}
	f.srv = httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(func() {
		if f.hang != nil {
			close(f.hang)
		}
		f.srv.Close()
	})
	return f
}

func (f *fakeIMDS) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	f.requests = append(f.requests, imdsRequest{
		Method: r.Method,
		Path:   r.URL.Path,
		Token:  r.Header.Get("X-aws-ec2-metadata-token"),
		TTL:    r.Header.Get("X-aws-ec2-metadata-token-ttl-seconds"),
	})
	f.mu.Unlock()
	if f.hang != nil {
		select {
		case <-f.hang:
		case <-r.Context().Done():
		}
		return
	}
	switch {
	case r.Method == http.MethodPut && r.URL.Path == imdsTokenPath:
		if f.refusePut || r.Header.Get("X-aws-ec2-metadata-token-ttl-seconds") == "" {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		_, _ = w.Write([]byte(imdsToken))
	case r.Method == http.MethodGet && (r.URL.Path == imdsDocumentPath || r.URL.Path == imdsSignaturePath):
		if !f.refusePut && r.Header.Get("X-aws-ec2-metadata-token") != imdsToken {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if r.URL.Path == imdsDocumentPath {
			_, _ = w.Write([]byte(f.document))
		} else {
			_, _ = w.Write([]byte(f.signature))
		}
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func (f *fakeIMDS) seen() []imdsRequest {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]imdsRequest(nil), f.requests...)
}

func identityOf(t *testing.T, body []byte) (map[string]string, bool) {
	t.Helper()
	var decoded map[string]json.RawMessage
	if err := json.Unmarshal(body, &decoded); err != nil {
		t.Fatalf("not a JSON object: %v", err)
	}
	raw, ok := decoded["identity"]
	if !ok {
		return nil, false
	}
	var identity map[string]string
	if err := json.Unmarshal(raw, &identity); err != nil {
		t.Fatalf("identity is not an object of strings: %s", raw)
	}
	return identity, true
}

func assertNoWarnings(t *testing.T, logs string) {
	t.Helper()
	if strings.Contains(logs, "level=WARN") || strings.Contains(logs, "level=ERROR") {
		t.Errorf("logged above debug level: %s", logs)
	}
}

// AC-agent-install-unit-1
func TestEnrollmentAndCheckinCarryTheIMDSv2Identity(t *testing.T) {
	imds := newFakeIMDS(t)
	h := newHarness(t, ubuntuRoot(t), 1)
	h.agent.EC2 = inventory.IMDS{Endpoint: imds.srv.URL, Timeout: 2 * time.Second}
	h.api.on(client.EnrollPath, reply{Status: http.StatusCreated, Body: enrollOK})
	h.api.on(client.CheckinPath, reply{Status: http.StatusOK, Body: checkinOK})
	h.api.on(client.InventoryPath, reply{Status: http.StatusCreated, Body: inventoryOK})

	if err := h.run(); !errors.Is(err, context.Canceled) {
		t.Fatalf("Run returned %v", err)
	}

	want := map[string]string{"document": identityDocument, "signature": identitySignature}
	for _, path := range []string{client.EnrollPath, client.CheckinPath} {
		calls := h.api.callsTo(path)
		if len(calls) != 1 {
			t.Fatalf("%d calls to %s, want 1", len(calls), path)
		}
		identity, ok := identityOf(t, calls[0].Body)
		if !ok {
			t.Fatalf("%s carries no identity: %s", path, calls[0].Body)
		}
		if !reflect.DeepEqual(identity, want) {
			t.Errorf("%s identity %q, want the document and signature as served", path, identity)
		}
	}
	requests := imds.seen()
	if len(requests) != 6 {
		t.Fatalf("%d metadata requests, want 3 for enrollment and 3 for the check-in: %v", len(requests), requests)
	}
	for start := 0; start < len(requests); start += 3 {
		put, document, signature := requests[start], requests[start+1], requests[start+2]
		if put.Method != http.MethodPut || put.Path != imdsTokenPath || put.TTL == "" {
			t.Errorf("first request %+v, want a token PUT with a TTL", put)
		}
		for _, get := range []imdsRequest{document, signature} {
			if get.Method != http.MethodGet || get.Token != imdsToken {
				t.Errorf("request %+v, want a GET with the session token", get)
			}
		}
		if document.Path != imdsDocumentPath || signature.Path != imdsSignaturePath {
			t.Errorf("read %s and %s, want the identity document and its signature", document.Path, signature.Path)
		}
	}
	assertNoWarnings(t, h.logs.String())
}

// AC-agent-install-unit-1
func TestTheMetadataServiceIsNeverReachedThroughAProxy(t *testing.T) {
	var proxied sync.Mutex
	hits := 0
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proxied.Lock()
		hits++
		proxied.Unlock()
		if r.Method == http.MethodPut {
			_, _ = w.Write([]byte(imdsToken))
			return
		}
		_, _ = w.Write([]byte(identityDocument))
	}))
	t.Cleanup(proxy.Close)
	t.Setenv("HTTP_PROXY", proxy.URL)
	t.Setenv("http_proxy", proxy.URL)
	t.Setenv("NO_PROXY", "")
	t.Setenv("no_proxy", "")

	_, _ = inventory.IMDS{Endpoint: inventory.DefaultIMDSEndpoint, Timeout: 300 * time.Millisecond}.Identity(context.Background())

	proxied.Lock()
	defer proxied.Unlock()
	if hits != 0 {
		t.Errorf("the proxy saw %d metadata requests, want none", hits)
	}
}

// AC-agent-install-unit-2
func TestTheMetadataDefaultsAreTheLinkLocalAddressAndAShortTimeout(t *testing.T) {
	if inventory.DefaultIMDSEndpoint != "http://169.254.169.254" {
		t.Errorf("endpoint %q", inventory.DefaultIMDSEndpoint)
	}
	if inventory.DefaultIMDSTimeout != 2*time.Second {
		t.Errorf("timeout %v, want 2 seconds", inventory.DefaultIMDSTimeout)
	}
	if inventory.MaxIdentityDocument != 4096 || inventory.MaxIdentitySignature != 1024 {
		t.Errorf("caps %d and %d, want the server's 4096 and 1024", inventory.MaxIdentityDocument, inventory.MaxIdentitySignature)
	}
}

// AC-agent-install-unit-2
func TestNoIMDSv2AnswerMeansNoIdentityAndTheCallGoesAhead(t *testing.T) {
	cases := map[string]func(t *testing.T) string{
		"unreachable": func(t *testing.T) string {
			gone := httptest.NewServer(http.NotFoundHandler())
			gone.Close()
			return gone.URL
		},
		"imdsv1 only": func(t *testing.T) string {
			imds := newFakeIMDS(t)
			imds.refusePut = true
			t.Cleanup(func() {
				for _, r := range imds.seen() {
					if r.Method == http.MethodGet {
						t.Errorf("read %s without a token after the PUT was refused", r.Path)
					}
				}
			})
			return imds.srv.URL
		},
		"document too large": func(t *testing.T) string {
			imds := newFakeIMDS(t)
			imds.document = strings.Repeat("d", inventory.MaxIdentityDocument+1)
			return imds.srv.URL
		},
		"signature too large": func(t *testing.T) string {
			imds := newFakeIMDS(t)
			imds.signature = strings.Repeat("s", inventory.MaxIdentitySignature+1)
			return imds.srv.URL
		},
		"hangs": func(t *testing.T) string {
			imds := newFakeIMDS(t)
			imds.hang = make(chan struct{})
			return imds.srv.URL
		},
	}
	for name, endpoint := range cases {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t, ubuntuRoot(t), 1)
			h.agent.EC2 = inventory.IMDS{Endpoint: endpoint(t), Timeout: 300 * time.Millisecond}
			h.api.on(client.EnrollPath, reply{Status: http.StatusCreated, Body: enrollOK})
			h.api.on(client.CheckinPath, reply{Status: http.StatusOK, Body: checkinOK})
			h.api.on(client.InventoryPath, reply{Status: http.StatusCreated, Body: inventoryOK})

			began := time.Now()
			if err := h.run(); !errors.Is(err, context.Canceled) {
				t.Fatalf("Run returned %v", err)
			}

			if elapsed := time.Since(began); elapsed > 3*time.Second {
				t.Errorf("enrollment and check-in took %v with a 300 ms metadata timeout", elapsed)
			}
			for _, path := range []string{client.EnrollPath, client.CheckinPath} {
				calls := h.api.callsTo(path)
				if len(calls) != 1 {
					t.Fatalf("%d calls to %s, want 1", len(calls), path)
				}
				if identity, ok := identityOf(t, calls[0].Body); ok {
					t.Errorf("%s carries identity %v", path, identity)
				}
			}
			assertNoWarnings(t, h.logs.String())
		})
	}
}

// AC-agent-install-unit-2
func TestIdentityReturnsAnErrorWithinTheTimeout(t *testing.T) {
	imds := newFakeIMDS(t)
	imds.hang = make(chan struct{})

	began := time.Now()
	_, err := inventory.IMDS{Endpoint: imds.srv.URL, Timeout: 200 * time.Millisecond}.Identity(context.Background())

	if err == nil {
		t.Fatal("a metadata service that never answers gave an identity")
	}
	if elapsed := time.Since(began); elapsed > time.Second {
		t.Errorf("gave up after %v, want about the 200 ms timeout", elapsed)
	}
}
