package tests

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/AuditWard/auditward-agent/internal/client"
	"github.com/AuditWard/auditward-agent/internal/inventory"
)

const (
	agentVersion = "0.1.0-test"
	hostname     = "web-1.example.test"
	kernel       = "6.8.0-45-generic"
	ubuntu       = "NAME=\"Ubuntu\"\nVERSION_ID=\"24.04\"\nID=ubuntu\nID_LIKE=debian\n"
	configBody   = `{"checkin_interval_seconds":3600,"inventory_interval_seconds":21600,"disabled_rules":[]}`
	checkinOK    = `{"config":` + configBody + `}`
	inventoryOK  = `{"snapshot_id":"00000000-0000-0000-0000-000000000001","package_count":2}`
	lockedDetail = "This workspace is locked."
	lockedStop   = `{"stop":true,"reason":"locked","detail":"` + lockedDetail + `"}`
	unknownCred  = `{"detail":"Unknown or revoked credential."}`
)

var (
	testToken      = "awe_" + strings.Repeat("t", 43)
	testCredential = "awh_" + strings.Repeat("c", 43)
	enrollOK       = `{"host_id":"00000000-0000-0000-0000-00000000000a","credential":"` + testCredential + `","config":` + configBody + `}`
	start          = time.Date(2026, 1, 5, 9, 0, 0, 0, time.UTC)
)

const dpkgStatus = `Package: openssl
Status: install ok installed
Priority: optional
Architecture: amd64
Version: 3.0.13-0ubuntu3.4
Description: Secure Sockets Layer toolkit
 This package contains the openssl binary.

Package: libc6
Status: install ok installed
Architecture: amd64
Source: glibc (2.39-0ubuntu8.3)
Version: 2.39-0ubuntu8.3
Description: GNU C Library
`

type call struct {
	Method           string
	Path             string
	Header           http.Header
	Body             []byte
	ContentLength    int64
	TransferEncoding []string
}

type reply struct {
	Status int
	Body   string
	Header map[string]string
}

type fakeAPI struct {
	t       *testing.T
	mu      sync.Mutex
	calls   []call
	replies map[string][]reply
	srv     *httptest.Server
}

func newFakeAPI(t *testing.T) *fakeAPI {
	t.Helper()
	api := &fakeAPI{t: t, replies: map[string][]reply{}}
	api.srv = httptest.NewServer(http.HandlerFunc(api.serve))
	t.Cleanup(api.srv.Close)
	return api
}

func (f *fakeAPI) serve(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(r.Body)
	if err != nil {
		f.t.Errorf("reading the request body: %v", err)
	}
	f.mu.Lock()
	f.calls = append(f.calls, call{r.Method, r.URL.Path, r.Header.Clone(), body, r.ContentLength, r.TransferEncoding})
	queue := f.replies[r.URL.Path]
	var answer reply
	switch {
	case len(queue) == 0:
		answer = reply{Status: http.StatusNotFound, Body: `{"detail":"Not found."}`}
	case len(queue) == 1:
		answer = queue[0]
	default:
		answer = queue[0]
		f.replies[r.URL.Path] = queue[1:]
	}
	f.mu.Unlock()
	for key, value := range answer.Header {
		w.Header().Set(key, value)
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(answer.Status)
	_, _ = io.WriteString(w, answer.Body)
}

func (f *fakeAPI) on(path string, replies ...reply) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.replies[path] = replies
}

func (f *fakeAPI) callsTo(path string) []call {
	f.mu.Lock()
	defer f.mu.Unlock()
	var found []call
	for _, c := range f.calls {
		if c.Path == path {
			found = append(found, c)
		}
	}
	return found
}

func (f *fakeAPI) all() []call {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]call(nil), f.calls...)
}

type clock struct {
	now       time.Time
	sleeps    []time.Duration
	stopAfter int
	hooks     map[int]func()
	cancel    context.CancelFunc
}

func newClock(stopAfter int) (*clock, context.Context) {
	ctx, cancel := context.WithCancel(context.Background())
	return &clock{now: start, stopAfter: stopAfter, hooks: map[int]func(){}, cancel: cancel}, ctx
}

func (c *clock) Sleep(ctx context.Context, d time.Duration) error {
	c.sleeps = append(c.sleeps, d)
	c.now = c.now.Add(d)
	if hook, ok := c.hooks[len(c.sleeps)]; ok {
		hook()
	}
	if len(c.sleeps) >= c.stopAfter {
		c.cancel()
	}
	return ctx.Err()
}

func (c *clock) Now() time.Time {
	return c.now
}

func writeFile(t *testing.T, path string, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

type hostFiles struct {
	hostname   string
	osRelease  string
	kernel     string
	dpkgStatus string
}

func hostRoot(t *testing.T, files hostFiles) string {
	t.Helper()
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "proc/sys/kernel/hostname"), files.hostname+"\n")
	writeFile(t, filepath.Join(root, "proc/sys/kernel/osrelease"), files.kernel+"\n")
	if files.osRelease != "" {
		writeFile(t, filepath.Join(root, "etc/os-release"), files.osRelease)
	}
	if files.dpkgStatus != "" {
		writeFile(t, filepath.Join(root, "var/lib/dpkg/status"), files.dpkgStatus)
	}
	return root
}

func ubuntuRoot(t *testing.T) string {
	t.Helper()
	return hostRoot(t, hostFiles{hostname: hostname, osRelease: ubuntu, kernel: kernel, dpkgStatus: dpkgStatus})
}

func noRpm(context.Context) ([]byte, error) {
	return nil, inventory.ErrNoRpm
}

type harness struct {
	agent *client.Agent
	api   *fakeAPI
	clock *clock
	ctx   context.Context
	logs  *bytes.Buffer
}

func newHarness(t *testing.T, root string, stopAfter int) *harness {
	t.Helper()
	api := newFakeAPI(t)
	clk, ctx := newClock(stopAfter)
	logs := &bytes.Buffer{}
	dir := t.TempDir()
	tokenFile := filepath.Join(dir, "enrollment-token")
	writeFile(t, tokenFile, testToken+"\n")
	agent := &client.Agent{
		Client:    &client.Client{BaseURL: api.srv.URL, HTTP: api.srv.Client(), UserAgent: "auditward-agent/" + agentVersion},
		StateDir:  filepath.Join(dir, "state"),
		TokenFile: tokenFile,
		Version:   agentVersion,
		Inventory: inventory.Collector{Root: root, Rpm: noRpm, RpmFiles: noRpm},
		Log:       slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug})),
		Sleep:     clk.Sleep,
		Jitter:    func(d time.Duration) time.Duration { return d },
		Now:       clk.Now,
		Backoff:   client.Backoff{Base: time.Second, Cap: 4 * time.Second, Attempts: 6},
	}
	return &harness{agent: agent, api: api, clock: clk, ctx: ctx, logs: logs}
}

func enrolledHarness(t *testing.T, root string, stopAfter int) *harness {
	t.Helper()
	h := newHarness(t, root, stopAfter)
	if err := client.PrepareStateDir(h.agent.StateDir); err != nil {
		t.Fatal(err)
	}
	if err := client.SaveCredential(h.agent.StateDir, testCredential); err != nil {
		t.Fatal(err)
	}
	return h
}

func (h *harness) run() error {
	return h.agent.Run(h.ctx)
}

func jsonKeys(t *testing.T, raw []byte) []string {
	t.Helper()
	var object map[string]json.RawMessage
	if err := json.Unmarshal(raw, &object); err != nil {
		t.Fatalf("not a JSON object: %v: %s", err, raw)
	}
	keys := make([]string, 0, len(object))
	for key := range object {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

func assertSentWithLength(t *testing.T, c call) {
	t.Helper()
	if c.Method != http.MethodPost {
		t.Errorf("%s: method %s, want POST", c.Path, c.Method)
	}
	if c.ContentLength != int64(len(c.Body)) || c.ContentLength == 0 {
		t.Errorf("%s: Content-Length %d for a %d-byte body", c.Path, c.ContentLength, len(c.Body))
	}
	if len(c.TransferEncoding) != 0 {
		t.Errorf("%s: sent with Transfer-Encoding %v", c.Path, c.TransferEncoding)
	}
}

func assertNoSecrets(t *testing.T, logs string) {
	t.Helper()
	for _, secret := range []string{testToken, testCredential} {
		if strings.Contains(logs, secret) {
			t.Errorf("the log holds a secret: %s", logs)
		}
	}
}

func durations(values ...time.Duration) []time.Duration {
	return values
}
