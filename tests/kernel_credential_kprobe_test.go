//go:build kerneltest

package tests

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/AuditWard/auditward-agent/internal/sensor"
)

// kprobeSensor starts the sensor on the kprobe fallback even where fentry works, with files as the only credential
// files its table holds.
func kprobeSensor(t *testing.T, observe func(sensor.Event), files ...string) *sensor.Exec {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	runner := &sensor.Exec{
		Log: quietLog(), Now: time.Now, Seen: sensor.NewExecutables(), Observe: observe,
		Credentials: &sensor.CredentialInodes{Files: fixedFiles(files...)}, FileWriteKprobes: true,
	}
	if err := runner.Start(ctx); err != nil {
		t.Fatalf("loading the exec program: %v", err)
	}
	if !runner.FileWrites() || runner.FileWritesAttach() != sensor.KprobeAttach {
		t.Fatalf("the file write programs run by %q (refusal %q), want the kprobe fallback", runner.FileWritesAttach(),
			runner.FileWritesRefused())
	}
	return runner
}

// AC-arm64-credential-kprobe-1 AC-arm64-credential-kprobe-4
func TestKernelTheKprobeFallbackReportsTheWritesFentryReports(t *testing.T) {
	dir := credentialTree(t, ".ssh/authorized_keys", ".ssh/known_hosts", "etc/shadow", "etc/group+", "planted",
		"other/.keep")
	keys := filepath.Join(dir, ".ssh/authorized_keys")
	shadow := filepath.Join(dir, "etc/shadow")
	alias := filepath.Join(dir, "other/alias")
	hardLink(t, shadow, alias)
	planted := filepath.Join(dir, "planted")
	events := &recorder{}
	kprobeSensor(t, events.observe, shadow)

	openAndClose(t, keys, os.O_RDONLY)
	openAndClose(t, filepath.Join(dir, ".ssh/known_hosts"), os.O_WRONLY|os.O_APPEND)
	openAndClose(t, keys, os.O_WRONLY|os.O_APPEND)
	openAndClose(t, alias, os.O_WRONLY|os.O_APPEND)
	if err := os.Rename(filepath.Join(dir, "etc/group+"), filepath.Join(dir, "etc/group")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(planted, filepath.Join(dir, ".ssh/authorized_keys2")); err != nil {
		t.Fatal(err)
	}
	hardLink(t, planted, filepath.Join(dir, ".ssh/id_rsa"))
	execMarker(t, events)

	got := ownFileWrites(events, 5)
	if len(got) != 5 {
		t.Fatalf("file write events for %v, want five", eventFiles(got))
	}
	if got[0].File != keys || got[0].Renamed || got[0].Linked || got[0].UID != 0 || len(got[0].Parents) == 0 {
		t.Errorf("first event %+v, want an open of %s by root with its parents", got[0], keys)
	}
	if got[1].File != shadow || got[1].Alias != alias || !got[1].ByInode {
		t.Errorf("second event %+v, want a write to %s through %s", got[1], shadow, alias)
	}
	if !got[2].Renamed || !strings.HasSuffix(got[2].File, fsRelative(dir, "etc/group")) {
		t.Errorf("third event %+v, want a rename onto etc/group", got[2])
	}
	for i, name := range map[int]string{3: ".ssh/authorized_keys2", 4: ".ssh/id_rsa"} {
		if !got[i].Linked || got[i].Renamed || !strings.HasSuffix(got[i].File, fsRelative(dir, name)) {
			t.Errorf("event %+v, want a link onto %s", got[i], name)
		}
	}
}
