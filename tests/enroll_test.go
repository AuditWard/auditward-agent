package tests

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/AuditWard/auditward-agent/internal/client"
	"github.com/AuditWard/auditward-agent/internal/inventory"
	"github.com/AuditWard/auditward-agent/internal/sensor"
)

type enrollBody struct {
	Hostname     string          `json:"hostname"`
	Distribution string          `json:"distribution"`
	Release      string          `json:"release"`
	Kernel       string          `json:"kernel"`
	Architecture string          `json:"architecture"`
	AgentVersion string          `json:"agent_version"`
	Features     json.RawMessage `json:"features"`
}

func decodeEnroll(t *testing.T, c call) enrollBody {
	t.Helper()
	var body enrollBody
	if err := json.Unmarshal(c.Body, &body); err != nil {
		t.Fatalf("enroll body: %v", err)
	}
	return body
}

// AC-host-agent-skeleton-1
func TestEnrollPostsTheHostFactsAndStoresAnOwnerOnlyCredential(t *testing.T) {
	h := newHarness(t, ubuntuRoot(t), 1)
	h.api.on(client.EnrollPath, reply{Status: http.StatusCreated, Body: enrollOK})
	h.api.on(client.CheckinPath, reply{Status: http.StatusOK, Body: checkinOK})
	h.api.on(client.InventoryPath, reply{Status: http.StatusCreated, Body: inventoryOK})

	err := h.run()

	if !errors.Is(err, context.Canceled) {
		t.Fatalf("Run returned %v, want the context's cancellation", err)
	}
	enrolls := h.api.callsTo(client.EnrollPath)
	if len(enrolls) != 1 {
		t.Fatalf("%d enroll calls, want 1", len(enrolls))
	}
	enroll := enrolls[0]
	assertSentWithLength(t, enroll)
	if got := enroll.Header.Get("Authorization"); got != "Bearer "+testToken {
		t.Errorf("enroll Authorization %q", got)
	}
	if got := enroll.Header.Get("Content-Type"); got != "application/json" {
		t.Errorf("enroll Content-Type %q", got)
	}
	wantKeys := []string{"agent_version", "architecture", "distribution", "features", "hostname", "kernel", "release"}
	if got := jsonKeys(t, enroll.Body); !reflect.DeepEqual(got, wantKeys) {
		t.Errorf("enroll keys %v, want %v", got, wantKeys)
	}
	body := decodeEnroll(t, enroll)
	want := enrollBody{
		Hostname:     hostname,
		Distribution: "ubuntu",
		Release:      "24.04",
		Kernel:       kernel,
		Architecture: inventory.Architecture(runtime.GOARCH),
		AgentVersion: agentVersion,
	}
	features := body.Features
	body.Features = nil
	if !reflect.DeepEqual(body, want) {
		t.Errorf("enroll facts %+v, want %+v", body, want)
	}
	var feature map[string]any
	if err := json.Unmarshal(features, &feature); err != nil {
		t.Fatalf("features: %v", err)
	}
	wantFeatures := map[string]any{"btf": false, "ringbuf": false, "reason": sensor.NoProgramsReason}
	if !reflect.DeepEqual(feature, wantFeatures) {
		t.Errorf("features %v, want %v", feature, wantFeatures)
	}

	info, err := os.Stat(filepath.Join(h.agent.StateDir, client.CredentialFile))
	if err != nil {
		t.Fatalf("no credential file: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Errorf("credential mode %o, want 600", info.Mode().Perm())
	}
	dir, err := os.Stat(h.agent.StateDir)
	if err != nil {
		t.Fatal(err)
	}
	if dir.Mode().Perm() != 0o700 {
		t.Errorf("state directory mode %o, want 700", dir.Mode().Perm())
	}
	stored, err := client.LoadCredential(h.agent.StateDir)
	if err != nil || stored != testCredential {
		t.Errorf("stored credential %q, %v", stored, err)
	}
	checkins := h.api.callsTo(client.CheckinPath)
	if len(checkins) != 1 || checkins[0].Header.Get("Authorization") != "Bearer "+testCredential {
		t.Errorf("the first check-in does not carry the new credential: %+v", checkins)
	}
	assertNoSecrets(t, h.logs.String())
}

// AC-host-agent-skeleton-1
func TestEnrollCutsEachFactToItsServerCap(t *testing.T) {
	long := hostFiles{
		hostname:   strings.Repeat("é", 300),
		osRelease:  "ID=" + strings.Repeat("d", 100) + "\nVERSION_ID=" + strings.Repeat("r", 100) + "\n",
		kernel:     strings.Repeat("k", 200),
		dpkgStatus: dpkgStatus,
	}
	h := newHarness(t, hostRoot(t, long), 1)
	h.agent.Version = strings.Repeat("v", 80)
	h.api.on(client.EnrollPath, reply{Status: http.StatusCreated, Body: enrollOK})
	h.api.on(client.CheckinPath, reply{Status: http.StatusOK, Body: checkinOK})
	h.api.on(client.InventoryPath, reply{Status: http.StatusCreated, Body: inventoryOK})

	_ = h.run()

	enrolls := h.api.callsTo(client.EnrollPath)
	if len(enrolls) != 1 {
		t.Fatalf("%d enroll calls, want 1", len(enrolls))
	}
	body := decodeEnroll(t, enrolls[0])
	caps := map[string]struct {
		value string
		limit int
	}{
		"hostname":      {body.Hostname, 255},
		"distribution":  {body.Distribution, 64},
		"release":       {body.Release, 64},
		"kernel":        {body.Kernel, 128},
		"agent_version": {body.AgentVersion, 64},
	}
	for name, fact := range caps {
		if got := utf8.RuneCountInString(fact.value); got != fact.limit {
			t.Errorf("%s has %d characters, want it cut to %d", name, got, fact.limit)
		}
	}
	if body.Hostname != strings.Repeat("é", 255) {
		t.Errorf("hostname not cut on a character boundary: %q", body.Hostname)
	}
}

// AC-host-agent-skeleton-1
func TestPrepareStateDirTightensAnExistingDirectory(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}

	if err := client.PrepareStateDir(dir); err != nil {
		t.Fatal(err)
	}

	info, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o700 {
		t.Errorf("state directory mode %o, want 700", info.Mode().Perm())
	}
}

// AC-host-agent-skeleton-2
func TestAMissingOrEmptyTokenFileSendsNothing(t *testing.T) {
	for name, content := range map[string]*string{"missing": nil, "empty": new(string)} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t, ubuntuRoot(t), 1)
			h.agent.TokenFile = filepath.Join(t.TempDir(), "enrollment-token")
			if content != nil {
				writeFile(t, h.agent.TokenFile, " \n")
			}

			err := h.run()

			if err == nil || errors.Is(err, context.Canceled) {
				t.Fatalf("Run returned %v, want an error about the token file", err)
			}
			if !strings.Contains(err.Error(), h.agent.TokenFile) {
				t.Errorf("the error %q does not name the token file", err)
			}
			if calls := h.api.all(); len(calls) != 0 {
				t.Errorf("sent %d calls without a token", len(calls))
			}
			if client.ExitStatus(err) != 1 {
				t.Errorf("exit status %d, want 1", client.ExitStatus(err))
			}
		})
	}
}

// AC-host-agent-skeleton-2
func TestARefusedTokenStopsTheAgentWithStatusThree(t *testing.T) {
	h := newHarness(t, ubuntuRoot(t), 5)
	h.api.on(client.EnrollPath, reply{Status: http.StatusUnauthorized, Body: unknownCred})

	err := h.run()

	if !errors.Is(err, client.ErrTokenRefused) {
		t.Fatalf("Run returned %v, want ErrTokenRefused", err)
	}
	if client.ExitStatus(err) != client.ExitRefused || client.ExitRefused != 3 {
		t.Errorf("exit status %d, want 3", client.ExitStatus(err))
	}
	if calls := h.api.all(); len(calls) != 1 {
		t.Errorf("%d calls, want the one refused enrollment", len(calls))
	}
	if len(h.clock.sleeps) != 0 {
		t.Errorf("waited %v after a refused token", h.clock.sleeps)
	}
	if _, err := os.Stat(filepath.Join(h.agent.StateDir, client.CredentialFile)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a credential file exists after a refused enrollment: %v", err)
	}
	logs := h.logs.String()
	if !strings.Contains(logs, "did not accept the enrollment token") || !strings.Contains(logs, "level=ERROR") {
		t.Errorf("the log does not say the token was refused: %s", logs)
	}
	assertNoSecrets(t, logs)
}

// AC-host-agent-skeleton-2
func TestExitStatusOfAStopIsZero(t *testing.T) {
	if got := client.ExitStatus(nil); got != 0 {
		t.Errorf("exit status of nil %d, want 0", got)
	}
	if got := client.ExitStatus(context.Canceled); got != 0 {
		t.Errorf("exit status of a cancellation %d, want 0", got)
	}
	if got := client.ExitStatus(client.ErrCredentialRefused); got != client.ExitRefused {
		t.Errorf("exit status of a refused credential %d, want %d", got, client.ExitRefused)
	}
}
