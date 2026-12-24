package tests

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/AuditWard/auditward-agent/internal/client"
)

const (
	proxyHelperMode = "AUDITWARD_AGENT_PROXY_HELPER"
	badProxy        = "http://svc:p%zz@proxy.example.test:3128"
	goodProxy       = "http://svc:hunter2pw@proxy.example.test:3128"
	unroutableAPI   = "https://agent-api.example.test"
)

// Go reads the proxy settings once per process, so each proxy case runs in a fresh copy of this test binary.
func runProxyHelper(t *testing.T, mode string, env ...string) string {
	t.Helper()
	command := exec.Command(os.Args[0], "-test.run=^TestProxyHelper$", "-test.v")
	command.Env = append(os.Environ(), append([]string{proxyHelperMode + "=" + mode, "https_proxy=", "NO_PROXY=", "no_proxy="}, env...)...)
	output, err := command.CombinedOutput()
	if err != nil {
		t.Fatalf("the proxy helper failed: %v\n%s", err, output)
	}
	return string(output)
}

func TestProxyHelper(t *testing.T) {
	switch os.Getenv(proxyHelperMode) {
	case "bad":
		h := enrolledHarness(t, ubuntuRoot(t), 1)
		h.agent.Client = client.New(unroutableAPI, "auditward-agent/"+agentVersion)
		h.agent.Backoff = client.Backoff{Base: 1, Cap: 1, Attempts: 1}
		runErr := h.run()
		_, checkinErr := h.agent.Client.Checkin(context.Background(), testCredential, client.Checkin{})
		fmt.Printf("run: %v\ncheckin: %v\nlogs:\n%s\nend\n", runErr, checkinErr, h.logs.String())
	case "good":
		transport := client.New(unroutableAPI, "auditward-agent/"+agentVersion).HTTP.Transport.(*http.Transport)
		for _, target := range []string{unroutableAPI + "/", "https://direct.example.test/"} {
			request, err := http.NewRequest(http.MethodPost, target, nil)
			if err != nil {
				t.Fatal(err)
			}
			proxy, err := transport.Proxy(request)
			if proxy != nil {
				fmt.Printf("%s via %s (%v)\n", target, proxy.Redacted(), err)
			} else {
				fmt.Printf("%s direct (%v)\n", target, err)
			}
		}
	}
}

// AC-host-agent-skeleton-8
func TestAMalformedProxySettingFailsWithoutRepeatingItsPassword(t *testing.T) {
	output := runProxyHelper(t, "bad", "HTTPS_PROXY="+badProxy)

	if !strings.Contains(output, "HTTPS_PROXY is not a valid URL") {
		t.Errorf("the helper output does not name the bad proxy setting:\n%s", output)
	}
	if !strings.Contains(output, "checkin: ") || strings.Contains(output, "checkin: <nil>") {
		t.Errorf("a check-in through a malformed proxy did not fail:\n%s", output)
	}
	if !strings.Contains(output, "level=WARN") {
		t.Errorf("the failed check-in was not logged:\n%s", output)
	}
	for _, secret := range []string{"p%zz", "svc:p", badProxy} {
		if strings.Contains(output, secret) {
			t.Errorf("the output repeats the proxy password (%q):\n%s", secret, output)
		}
	}
}

// AC-host-agent-skeleton-8
func TestAValidProxySettingIsUsedAndNoProxyIsHonoured(t *testing.T) {
	output := runProxyHelper(t, "good", "HTTPS_PROXY="+goodProxy, "NO_PROXY=direct.example.test")

	if !strings.Contains(output, unroutableAPI+"/ via http://svc:xxxxx@proxy.example.test:3128 (<nil>)") {
		t.Errorf("the API call does not go through HTTPS_PROXY:\n%s", output)
	}
	if !strings.Contains(output, "https://direct.example.test/ direct (<nil>)") {
		t.Errorf("NO_PROXY is not honoured:\n%s", output)
	}
	if strings.Contains(output, "hunter2pw") {
		t.Errorf("the output repeats the proxy password:\n%s", output)
	}
}

// AC-host-agent-skeleton-1
func TestASymlinkedStateDirectoryIsRefused(t *testing.T) {
	h := newHarness(t, ubuntuRoot(t), 1)
	real := filepath.Join(t.TempDir(), "real")
	if err := os.Mkdir(real, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(real, h.agent.StateDir); err != nil {
		t.Fatal(err)
	}

	if err := client.PrepareStateDir(h.agent.StateDir); err == nil {
		t.Fatal("PrepareStateDir took a symbolic link")
	}
	err := h.run()

	if err == nil || errors.Is(err, context.Canceled) || client.ExitStatus(err) != 1 {
		t.Fatalf("Run returned %v, want a refusal of the state directory", err)
	}
	if calls := h.api.all(); len(calls) != 0 {
		t.Errorf("sent %d calls with a symlinked state directory", len(calls))
	}
	if entries, _ := os.ReadDir(real); len(entries) != 0 {
		t.Errorf("wrote %d files through the symbolic link", len(entries))
	}
}

// AC-host-agent-skeleton-1
func TestAStateDirectoryOthersCanWriteIsRefused(t *testing.T) {
	for _, mode := range []os.FileMode{0o770, 0o730, 0o707, 0o777} {
		t.Run(mode.String(), func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "state")
			if err := os.Mkdir(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(dir, mode); err != nil {
				t.Fatal(err)
			}

			if err := client.PrepareStateDir(dir); err == nil {
				t.Fatalf("PrepareStateDir took a directory with mode %o", mode)
			}

			info, err := os.Stat(dir)
			if err != nil {
				t.Fatal(err)
			}
			if info.Mode().Perm() != mode {
				t.Errorf("mode changed to %o, want the refused directory left as it was", info.Mode().Perm())
			}
		})
	}
}

// AC-host-agent-skeleton-1
func TestAStateDirectoryOwnedBySomeoneElseIsRefused(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	info, err := os.Lstat(dir)
	if err != nil {
		t.Fatal(err)
	}

	if err := client.CheckStateDir(info, os.Geteuid()); err != nil {
		t.Errorf("our own 0700 directory refused: %v", err)
	}
	if err := client.CheckStateDir(info, os.Geteuid()+1); err == nil || !strings.Contains(err.Error(), "owned") {
		t.Errorf("a directory owned by another user was taken: %v", err)
	}
	if os.Geteuid() == 0 {
		if err := os.Chown(dir, 65534, 65534); err != nil {
			t.Fatal(err)
		}
		if err := client.PrepareStateDir(dir); err == nil {
			t.Error("PrepareStateDir took a directory owned by another user")
		}
	}
}

// AC-host-agent-skeleton-1
func TestASymlinkedCredentialFileIsRefusedAndNeverWrittenThrough(t *testing.T) {
	h := newHarness(t, ubuntuRoot(t), 1)
	if err := client.PrepareStateDir(h.agent.StateDir); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(t.TempDir(), "elsewhere")
	writeFile(t, target, testCredential+"\n")
	credential := filepath.Join(h.agent.StateDir, client.CredentialFile)
	if err := os.Symlink(target, credential); err != nil {
		t.Fatal(err)
	}

	if got, err := client.LoadCredential(h.agent.StateDir); err == nil {
		t.Errorf("LoadCredential read %q through a symbolic link", got)
	}
	err := h.run()

	if err == nil || errors.Is(err, context.Canceled) || client.ExitStatus(err) != 1 {
		t.Fatalf("Run returned %v, want a refusal of the credential file", err)
	}
	if calls := h.api.all(); len(calls) != 0 {
		t.Errorf("sent %d calls with a symlinked credential file", len(calls))
	}

	if err := client.SaveCredential(h.agent.StateDir, "awh_"+strings.Repeat("n", 43)); err != nil {
		t.Fatal(err)
	}
	if data, _ := os.ReadFile(target); string(data) != testCredential+"\n" {
		t.Errorf("SaveCredential wrote through the symbolic link: %q", data)
	}
	info, err := os.Lstat(credential)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 {
		t.Errorf("the saved credential is %v, %v; want a regular 0600 file", info, err)
	}
}
