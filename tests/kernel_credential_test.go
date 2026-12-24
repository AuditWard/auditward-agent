//go:build kerneltest

package tests

import (
	"bytes"
	"context"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/AuditWard/auditward-agent/internal/rules"
	"github.com/AuditWard/auditward-agent/internal/sensor"
)

// credentialTree makes a folder with .ssh, etc and sudoers.d inside and the files named, each holding one line, before
// any sensor starts, so making them is not seen.
func credentialTree(t *testing.T, files ...string) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "auditward-credential-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	for _, file := range files {
		path := filepath.Join(dir, file)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("line\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func openAndClose(t *testing.T, path string, flags int) {
	t.Helper()
	file, err := os.OpenFile(path, flags, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	file.Close()
}

func ownFileWrites(events *recorder, want int) []sensor.Event {
	self := uint32(os.Getpid())
	return events.matching(func(e sensor.Event) bool { return e.Kind == sensor.KindFileWrite && e.PID == self }, want)
}

// olderArm64 answers whether this is an arm64 kernel older than Linux 6.4. Before 6.4 arm64 has no ftrace direct calls,
// so fentry on a kernel function fails to attach (Debian 12's 6.1 answers "create raw tracepoint: not supported") and
// the sensor falls back to kprobes.
func olderArm64(t *testing.T) bool {
	t.Helper()
	if runtime.GOARCH != "arm64" {
		return false
	}
	release, err := os.ReadFile("/proc/sys/kernel/osrelease")
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.SplitN(strings.TrimSpace(string(release)), ".", 3)
	if len(parts) < 2 {
		t.Fatalf("kernel release %q has no minor version", release)
	}
	major, err := strconv.Atoi(parts[0])
	if err != nil {
		t.Fatalf("kernel release %q: %v", release, err)
	}
	minor, err := strconv.Atoi(parts[1])
	if err != nil {
		t.Fatalf("kernel release %q: %v", release, err)
	}
	return major < 6 || major == 6 && minor < 4
}

// requireFileWrites fails the test unless the sensor runs the file write programs: by fentry on every x86_64 kernel of
// the matrix and on arm64 from Linux 6.4, and on an older arm64 kernel by the kprobe fallback where fentry is refused.
// AC-arm64-credential-kprobe-1 AC-arm64-credential-kprobe-2
func requireFileWrites(t *testing.T, runner *sensor.Exec) {
	t.Helper()
	if !runner.FileWrites() {
		t.Fatalf("the file write programs did not load on this kernel (refusal %q)", runner.FileWritesRefused())
	}
	attached := runner.FileWritesAttach()
	if olderArm64(t) {
		t.Logf("the file write programs run by %s on this older arm64 kernel", attached)
		return
	}
	if attached != sensor.FentryAttach {
		t.Errorf("the file write programs run by %q, want fentry where the kernel supports it", attached)
	}
}

// AC-host-credential-write-1 AC-host-credential-write-2
func TestKernelOnlyAWriteOpenOfACredentialFileReachesTheSensor(t *testing.T) {
	dir := credentialTree(t, ".ssh/authorized_keys", ".ssh/known_hosts", ".ssh/id_ed25519.pub", "etc/passwd", "etc/shadow")
	runner, events := startSensor(t)
	requireFileWrites(t, runner)
	keys := filepath.Join(dir, ".ssh/authorized_keys")

	openAndClose(t, keys, os.O_RDONLY)
	openAndClose(t, filepath.Join(dir, "etc/shadow"), os.O_RDONLY)
	openAndClose(t, filepath.Join(dir, ".ssh/known_hosts"), os.O_WRONLY|os.O_APPEND)
	openAndClose(t, filepath.Join(dir, "etc/passwd"), os.O_RDWR)
	openAndClose(t, keys, os.O_WRONLY|os.O_APPEND)
	openAndClose(t, filepath.Join(dir, ".ssh/id_rsa"), os.O_WRONLY|os.O_CREATE|os.O_EXCL)
	execMarker(t, events)

	got := ownFileWrites(events, 3)
	var files []string
	for _, event := range got {
		files = append(files, event.File)
		if event.Renamed || event.Truncated || event.UID != 0 || len(event.Parents) == 0 {
			t.Errorf("event %+v, want an open by root with its parents", event)
		}
	}
	want := []string{filepath.Join(dir, "etc/passwd"), keys, filepath.Join(dir, ".ssh/id_rsa")}
	if !slices.Equal(files, want) {
		t.Errorf("file write events for %v, want only %v (the .pub key, known_hosts and reads stay in the kernel)",
			files, want)
	}
}

// fsRelative answers the ending a path the sensor walked from its file system's root has for a file in dir.
func fsRelative(dir string, file string) string {
	return "/" + filepath.Join(filepath.Base(dir), file)
}

func eventFiles(got []sensor.Event) []string {
	var files []string
	for _, event := range got {
		files = append(files, event.File)
	}
	return files
}

// AC-host-credential-write-1
func TestKernelALinkPlantedAsACredentialFileReachesTheSensor(t *testing.T) {
	dir := credentialTree(t, "planted", ".ssh/known_hosts")
	runner, events := startSensor(t)
	requireFileWrites(t, runner)
	planted := filepath.Join(dir, "planted")

	if err := os.Symlink(planted, filepath.Join(dir, ".ssh/config")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(planted, filepath.Join(dir, ".ssh/authorized_keys")); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(planted, filepath.Join(dir, ".ssh/id_ecdsa")); err != nil {
		t.Fatal(err)
	}
	execMarker(t, events)

	got := ownFileWrites(events, 2)
	want := []string{fsRelative(dir, ".ssh/authorized_keys"), fsRelative(dir, ".ssh/id_ecdsa")}
	if files := eventFiles(got); len(files) != len(want) {
		t.Fatalf("file write events for %v, want links onto %v only", files, want)
	}
	for i, event := range got {
		if !event.Linked || event.Renamed || !strings.HasSuffix(event.File, want[i]) {
			t.Errorf("event %+v, want a link onto a path ending in %s", event, want[i])
		}
	}
}

// AC-host-credential-write-1
func TestKernelACredentialFolderLinkedRenamedOntoOrAwayReachesTheSensor(t *testing.T) {
	dir := credentialTree(t, "a/keys/authorized_keys", "b/keys/authorized_keys", "c/.ssh/authorized_keys", "etc/sudoers")
	runner, events := startSensor(t)
	requireFileWrites(t, runner)

	if err := os.Symlink(filepath.Join(dir, "a/keys"), filepath.Join(dir, "a/.ssh")); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(filepath.Join(dir, "b/keys"), filepath.Join(dir, "b/.ssh")); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(filepath.Join(dir, "c/.ssh"), filepath.Join(dir, "c/old")); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(filepath.Join(dir, "etc/sudoers"), filepath.Join(dir, "etc/sudoers.old")); err != nil {
		t.Fatal(err)
	}
	execMarker(t, events)

	got := ownFileWrites(events, 4)
	want := []string{
		fsRelative(dir, "a/.ssh"), fsRelative(dir, "b/.ssh"), fsRelative(dir, "c/.ssh"), fsRelative(dir, "etc/sudoers"),
	}
	if files := eventFiles(got); len(files) != len(want) {
		t.Fatalf("file write events for %v, want %v", files, want)
	}
	for i, event := range got {
		if !strings.HasSuffix(event.File, want[i]) || event.Linked != (i == 0) || event.Renamed != (i > 0) {
			t.Errorf("event %+v, want a path ending in %s", event, want[i])
		}
	}
}

// credentialDetector runs the sensor into a detector and answers its hits.
func credentialDetector(t *testing.T) *hitLog {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	hits := &hitLog{}
	detector := rules.NewDetector("/proc", 0, time.Now, rules.SystemUsers(), hits.report)
	go detector.Run(ctx, quietLog())
	runner := &sensor.Exec{Log: quietLog(), Now: time.Now, Seen: sensor.NewExecutables(), Observe: detector.Observe}
	if err := runner.Start(ctx); err != nil {
		t.Fatalf("loading the exec program: %v", err)
	}
	requireFileWrites(t, runner)
	return hits
}

func appendLine(t *testing.T, file string) uint32 {
	t.Helper()
	writer := exec.Command("/bin/sh", "-c", `echo "line" >> "$1"`, "sh", file)
	if err := writer.Run(); err != nil {
		t.Fatal(err)
	}
	return uint32(writer.Process.Pid)
}

// AC-host-credential-write-1
func TestKernelAWriteThroughABindMountFiresWithTheMountedPath(t *testing.T) {
	dir := credentialTree(t, "etc/shadow", "host/etc/.keep")
	mounted := filepath.Join(dir, "host/etc")
	if err := syscall.Mount(filepath.Join(dir, "etc"), mounted, "", syscall.MS_BIND, ""); err != nil {
		t.Fatalf("bind mounting: %v", err)
	}
	t.Cleanup(func() { syscall.Unmount(mounted, 0) })
	hits := credentialDetector(t)

	pid := appendLine(t, filepath.Join(mounted, "shadow"))

	hit, ok := hits.waitFor(func(h rules.Hit) bool { return h.Rule == rules.CredentialFileWrite && h.Chain[0].PID == pid })
	if !ok {
		t.Fatalf("no credential_file_write hit for pid %d: %+v", pid, hits.all())
	}
	if want := filepath.Join(mounted, "shadow"); hit.File != want {
		t.Errorf("hit for %s, want %s", hit.File, want)
	}
}

// AC-host-credential-write-1
func TestKernelRepeatedWritesAreLimitedAndExecEventsStillArrive(t *testing.T) {
	dir := credentialTree(t, "etc/shadow")
	runner, events := startSensor(t)
	requireFileWrites(t, runner)
	shadow := filepath.Join(dir, "etc/shadow")

	for range 20000 {
		openAndClose(t, shadow, os.O_WRONLY)
	}
	execMarker(t, events)

	if got := ownFileWrites(events, 1); len(got) != 1 {
		t.Errorf("%d file write events for 20000 writes by one process, want 1", len(got))
	}
	if dropped := runner.Counters().Dropped; dropped != 0 {
		t.Errorf("%d events dropped, want none", dropped)
	}
}

// AC-host-credential-write-1
func TestKernelARenameOntoACredentialFileReachesTheSensor(t *testing.T) {
	dir := credentialTree(t, "etc/shadow", "etc/shadow+", "etc/hosts+")
	runner, events := startSensor(t)
	requireFileWrites(t, runner)

	if err := os.Rename(filepath.Join(dir, "etc/hosts+"), filepath.Join(dir, "etc/hosts")); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(filepath.Join(dir, "etc/shadow+"), filepath.Join(dir, "etc/shadow")); err != nil {
		t.Fatal(err)
	}
	execMarker(t, events)

	got := ownFileWrites(events, 1)
	if len(got) != 1 {
		t.Fatalf("file write events %+v, want one for the rename onto etc/shadow", got)
	}
	if want := filepath.Join(filepath.Base(dir), "etc/shadow"); !got[0].Renamed || !strings.HasSuffix(got[0].File, "/"+want) {
		t.Errorf("event %+v, want a rename onto a path ending in %s", got[0], want)
	}
}

// AC-host-credential-write-1
func TestKernelCredentialFileWriteFiresWithTheChain(t *testing.T) {
	dir := credentialTree(t, ".ssh/authorized_keys")
	keys := filepath.Join(dir, ".ssh/authorized_keys")
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	hits := &hitLog{}
	detector := rules.NewDetector("/proc", 0, time.Now, rules.SystemUsers(), hits.report)
	go detector.Run(ctx, quietLog())
	runner := &sensor.Exec{Log: quietLog(), Now: time.Now, Seen: sensor.NewExecutables(), Observe: detector.Observe}
	if err := runner.Start(ctx); err != nil {
		t.Fatalf("loading the exec program: %v", err)
	}
	requireFileWrites(t, runner)
	self, err := os.Readlink("/proc/self/exe")
	if err != nil {
		t.Fatal(err)
	}

	writer := exec.Command("/bin/sh", "-c", `echo "ssh-ed25519 AAAA test" >> "$1"`, "sh", keys)
	if err := writer.Run(); err != nil {
		t.Fatal(err)
	}
	pid := uint32(writer.Process.Pid)

	hit, ok := hits.waitFor(func(h rules.Hit) bool { return h.Rule == rules.CredentialFileWrite && h.Chain[0].PID == pid })
	if !ok {
		t.Fatalf("no credential_file_write hit for pid %d: %+v", pid, hits.all())
	}
	if hit.File != keys || hit.Count != 1 || len(hit.Chain) < 2 {
		t.Errorf("hit %+v, want %s with a count of 1 and a parent", hit, keys)
	}
	if want := (rules.Step{PID: uint32(os.Getpid()), Executable: self, User: rules.SystemUsers()(0)}); hit.Chain[1] != want {
		t.Errorf("second step %+v, want the test process %+v", hit.Chain[1], want)
	}
}

// AC-host-credential-write-4
func TestKernelTheExecSensorRunsWhenTheFileWriteProgramsCannotLoad(t *testing.T) {
	dir := credentialTree(t, ".ssh/authorized_keys")
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	var logs bytes.Buffer
	events := &recorder{}
	runner := &sensor.Exec{
		Log: slog.New(slog.NewTextHandler(&logs, nil)), Now: time.Now, Seen: sensor.NewExecutables(),
		Observe: events.observe, FileOpenHook: missingHook,
	}
	if err := runner.Start(ctx); err != nil {
		t.Fatalf("the exec sensor did not start without its file write programs: %v", err)
	}
	if runner.FileWrites() {
		t.Error("the sensor reports the file write programs running with their hook missing")
	}

	openAndClose(t, filepath.Join(dir, ".ssh/authorized_keys"), os.O_WRONLY|os.O_APPEND)
	execMarker(t, events)

	if got := ownFileWrites(events, 0); len(got) != 0 {
		t.Errorf("file write events %+v without the file write programs", got)
	}
	if !strings.Contains(logs.String(), "level=WARN") || !strings.Contains(logs.String(), rules.CredentialFileWrite) {
		t.Errorf("log %q, want a warning that names credential_file_write", logs.String())
	}
}
