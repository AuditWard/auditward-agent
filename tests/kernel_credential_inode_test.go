//go:build kerneltest

package tests

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/AuditWard/auditward-agent/internal/rules"
	"github.com/AuditWard/auditward-agent/internal/sensor"
)

// credentialSensor starts the sensor with files as the only credential files its table holds.
func credentialSensor(t *testing.T, observe func(sensor.Event), files ...string) *sensor.Exec {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	runner := &sensor.Exec{
		Log: quietLog(), Now: time.Now, Seen: sensor.NewExecutables(), Observe: observe,
		Credentials: &sensor.CredentialInodes{Files: fixedFiles(files...)},
	}
	if err := runner.Start(ctx); err != nil {
		t.Fatalf("loading the exec program: %v", err)
	}
	return runner
}

func hardLink(t *testing.T, from string, to string) {
	t.Helper()
	if err := os.Link(from, to); err != nil {
		t.Fatal(err)
	}
}

// AC-host-credential-inode-1 AC-host-credential-inode-2
func TestKernelAWriteThroughAHardLinkUnderTmpNamesTheCredentialFile(t *testing.T) {
	dir := credentialTree(t, "etc/shadow", "other/notes")
	shadow := filepath.Join(dir, "etc/shadow")
	alias := filepath.Join(dir, "other/alias")
	hardLink(t, shadow, alias)
	events := &recorder{}
	requireFileWrites(t, credentialSensor(t, events.observe, shadow))

	openAndClose(t, alias, os.O_RDONLY)
	openAndClose(t, filepath.Join(dir, "other/notes"), os.O_WRONLY|os.O_APPEND)
	openAndClose(t, alias, os.O_WRONLY|os.O_APPEND)
	execMarker(t, events)

	got := ownFileWrites(events, 1)
	if len(got) != 1 {
		t.Fatalf("file write events %+v, want one for the write through %s", got, alias)
	}
	if got[0].File != shadow || got[0].Alias != alias || got[0].Renamed || got[0].Linked {
		t.Errorf("event %+v, want a write to %s through %s", got[0], shadow, alias)
	}
}

// AC-host-credential-inode-3
func TestKernelALinkOrRenameOfACredentialFileUnderAnotherNameReachesTheSensor(t *testing.T) {
	dir := credentialTree(t, "etc/shadow", "other/.keep")
	shadow := filepath.Join(dir, "etc/shadow")
	kept := filepath.Join(dir, "other/kept")
	hardLink(t, shadow, kept)
	events := &recorder{}
	requireFileWrites(t, credentialSensor(t, events.observe, shadow))

	hardLink(t, kept, filepath.Join(dir, "other/copy"))
	if err := os.Rename(kept, filepath.Join(dir, "other/moved")); err != nil {
		t.Fatal(err)
	}
	execMarker(t, events)

	got := ownFileWrites(events, 2)
	if len(got) != 2 {
		t.Fatalf("file write events %+v, want a link and a rename", got)
	}
	if got[0].File != shadow || !got[0].Linked || got[1].File != shadow || !got[1].Renamed {
		t.Errorf("events %+v, want a link then a rename of %s", got, shadow)
	}
}

// AC-host-credential-inode-4
func TestKernelAWriteThroughAHardLinkToAReplacedCredentialFileFires(t *testing.T) {
	dir := credentialTree(t, "etc/shadow", "etc/shadow+")
	shadow := filepath.Join(dir, "etc/shadow")
	alias := filepath.Join(dir, "alias")
	hardLink(t, filepath.Join(dir, "etc/shadow+"), alias)
	events := &recorder{}
	requireFileWrites(t, credentialSensor(t, events.observe, shadow))

	if err := os.Rename(filepath.Join(dir, "etc/shadow+"), shadow); err != nil {
		t.Fatal(err)
	}
	if _, ok := events.find(func(e sensor.Event) bool { return e.Kind == sensor.KindFileWrite && e.Renamed }); !ok {
		t.Fatalf("no file write event for the rename onto %s", shadow)
	}
	throughAlias := func(e sensor.Event) bool { return e.Kind == sensor.KindFileWrite && e.Alias == alias }
	for range 30 {
		openAndClose(t, alias, os.O_WRONLY|os.O_APPEND)
		time.Sleep(2 * sensor.DrainInterval)
		events.mu.Lock()
		seen := slices.ContainsFunc(events.events, throughAlias)
		events.mu.Unlock()
		if seen {
			break
		}
	}

	through, found := events.find(throughAlias)
	if !found || through.File != shadow {
		t.Errorf("event %+v, want a write to the replaced %s through %s", through, shadow, alias)
	}
}

// AC-host-credential-inode-1
func TestKernelAWriteThroughAHardLinkFiresWithTheCredentialFile(t *testing.T) {
	dir := credentialTree(t, "etc/shadow")
	shadow := filepath.Join(dir, "etc/shadow")
	alias := filepath.Join(dir, "alias")
	hardLink(t, shadow, alias)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	hits := &hitLog{}
	detector := rules.NewDetector("/proc", 0, time.Now, rules.SystemUsers(), hits.report)
	go detector.Run(ctx, quietLog())
	requireFileWrites(t, credentialSensor(t, detector.Observe, shadow))

	pid := appendLine(t, alias)

	hit, ok := hits.waitFor(func(h rules.Hit) bool { return h.Rule == rules.CredentialFileWrite && h.Chain[0].PID == pid })
	if !ok {
		t.Fatalf("no credential_file_write hit for pid %d: %+v", pid, hits.all())
	}
	if hit.File != shadow {
		t.Errorf("hit for %s, want %s", hit.File, shadow)
	}
}
