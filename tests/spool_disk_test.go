package tests

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/AuditWard/auditward-agent/internal/client"
	"github.com/AuditWard/auditward-agent/internal/rules"
)

var unavailable = reply{Status: http.StatusServiceUnavailable, Body: `{"detail":"down"}`}

// diskHarness is a detections harness whose spool lives in a state directory, so a second one opened on the same
// directory stands for the agent after a restart.
func diskHarness(t *testing.T, stateDir string) *detectionsHarness {
	t.Helper()
	if err := client.PrepareStateDir(stateDir); err != nil {
		t.Fatal(err)
	}
	h := newDetectionsHarness(t)
	if err := h.detections.Spool.Open(filepath.Join(stateDir, client.SpoolFile)); err != nil {
		t.Fatalf("Open: %v", err)
	}
	return h
}

func pidsOfCalls(t *testing.T, calls []call) []uint32 {
	t.Helper()
	var pids []uint32
	for _, c := range calls {
		pids = append(pids, sentPIDs(t, decodeBatch(t, c))...)
	}
	return pids
}

func pidRange(from, to int) []uint32 {
	var pids []uint32
	for pid := from; pid <= to; pid++ {
		pids = append(pids, uint32(pid))
	}
	return pids
}

// spoolLine is one record of the spool file: the hit's sequence number and its JSON.
func spoolLine(t *testing.T, seq int, hit rules.Hit) string {
	t.Helper()
	encoded, err := json.Marshal(hit)
	if err != nil {
		t.Fatal(err)
	}
	return fmt.Sprintf(`{"seq":%d,"hit":%s}`, seq, encoded) + "\n"
}

func reopened(t *testing.T, stateDir string) *client.Spool {
	t.Helper()
	spool := client.NewSpool()
	if err := spool.Open(filepath.Join(stateDir, client.SpoolFile)); err != nil {
		t.Fatalf("Open: %v", err)
	}
	return spool
}

func spoolPIDs(t *testing.T, spool *client.Spool) []uint32 {
	t.Helper()
	var pids []uint32
	for spool.Len() > 0 {
		body, _, mark := spool.Batch()
		pids = append(pids, sentPIDs(t, batchOf(t, body))...)
		spool.Remove(mark)
	}
	spool.Wait()
	return pids
}

// AC-host-hit-spool-1
func TestHitsTheAPICannotTakeWaitOnDiskAndDrainOldestFirst(t *testing.T) {
	stateDir := filepath.Join(t.TempDir(), "state")
	h := diskHarness(t, stateDir)
	h.api.on(client.DetectionsPath, unavailable, reply{Status: http.StatusCreated, Body: detectionsOK})
	for n := range 120 {
		h.detections.Report(numberedHit(n))
	}

	if wait := h.send(t); wait == 0 {
		t.Fatal("the send to a down API did not back off")
	}
	path := filepath.Join(stateDir, client.SpoolFile)
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatalf("no spool file after a failed send: %v", err)
	}
	if !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 {
		t.Errorf("spool file mode %v, want a regular file with 0600", info.Mode())
	}
	if dir, err := os.Stat(stateDir); err != nil || dir.Mode().Perm() != 0o700 {
		t.Errorf("state directory mode %v (%v), want 0700", dir.Mode(), err)
	}
	if data, _ := os.ReadFile(path); bytes.Count(data, []byte("\n")) != 120 {
		t.Errorf("spool file holds %d records, want the 120 hits", bytes.Count(data, []byte("\n")))
	}

	if wait := h.send(t); wait != 0 {
		t.Errorf("wait %s once the API is back, want 0", wait)
	}

	calls := h.api.callsTo(client.DetectionsPath)[1:]
	var sizes []int
	for _, c := range calls {
		if document := batchJSON(t, c); len(document) > client.MaxBatchBytes {
			t.Errorf("a batch of %d bytes of JSON", len(document))
		}
		sizes = append(sizes, len(decodeBatch(t, c).Hits))
	}
	if !reflect.DeepEqual(sizes, []int{50, 50, 20}) {
		t.Errorf("batch sizes %v, want 50, 50 and 20", sizes)
	}
	if got := pidsOfCalls(t, calls); !reflect.DeepEqual(got, pidRange(1, 120)) {
		t.Errorf("sent pids %v, want 1 to 120 oldest first", got)
	}
	if again := reopened(t, stateDir); again.Len() != 0 {
		t.Errorf("a restart after the drain finds %d hits, want none", again.Len())
	}
}

// AC-host-hit-spool-2
func TestSpooledHitsSurviveARestartAndAreNotSentTwice(t *testing.T) {
	stateDir := filepath.Join(t.TempDir(), "state")
	before := diskHarness(t, stateDir)
	before.api.on(client.DetectionsPath, reply{Status: http.StatusCreated, Body: detectionsOK}, unavailable)
	for n := range 60 {
		before.detections.Report(numberedHit(n))
	}
	before.send(t)
	if got := pidsOfCalls(t, before.api.callsTo(client.DetectionsPath)[:1]); !reflect.DeepEqual(got, pidRange(1, 50)) {
		t.Fatalf("before the restart the server took pids %v, want 1 to 50", got)
	}

	after := diskHarness(t, stateDir)
	after.api.on(client.DetectionsPath, reply{Status: http.StatusCreated, Body: detectionsOK})
	if after.detections.Spool.Len() != 10 {
		t.Errorf("after the restart the spool holds %d hits, want the 10 the server did not take", after.detections.Spool.Len())
	}
	after.detections.Report(numberedHit(500))
	after.send(t)

	if got, want := pidsOfCalls(t, after.api.callsTo(client.DetectionsPath)), append(pidRange(51, 60), 501); !reflect.DeepEqual(got, want) {
		t.Errorf("after the restart the agent sent pids %v, want %v", got, want)
	}
	if again := diskHarness(t, stateDir); again.detections.Spool.Len() != 0 {
		t.Errorf("a third start finds %d hits, want none once the server took them", again.detections.Spool.Len())
	}
}

// AC-host-hit-spool-3
func TestACorruptSpoolFileIsSkippedRecordByRecord(t *testing.T) {
	stateDir := filepath.Join(t.TempDir(), "state")
	if err := client.PrepareStateDir(stateDir); err != nil {
		t.Fatal(err)
	}
	oversized := numberedHit(9)
	oversized.CommandLine = strings.Repeat("x", client.MaxBatchBytes)
	torn := spoolLine(t, 4, numberedHit(3))
	content := spoolLine(t, 1, numberedHit(0)) +
		"not json at all\n" +
		`{"rule":` + "\n" +
		"\x00\xff\xfe\n" +
		"\n" +
		`["a list"]` + "\n" +
		`{"seq":2,"hit":["a list"]}` + "\n" +
		`{"seq":2,"hit":{}}` + "\n" +
		spoolLine(t, 2, oversized) +
		spoolLine(t, 3, numberedHit(1)) +
		torn[:len(torn)/2]
	if err := os.WriteFile(filepath.Join(stateDir, client.SpoolFile), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	h := diskHarness(t, stateDir)
	h.api.on(client.DetectionsPath, reply{Status: http.StatusCreated, Body: detectionsOK})

	if h.detections.Spool.Len() != 2 {
		t.Errorf("spool holds %d hits, want the 2 good records", h.detections.Spool.Len())
	}
	h.send(t)
	if got := pidsOfCalls(t, h.api.callsTo(client.DetectionsPath)); !reflect.DeepEqual(got, []uint32{1, 2}) {
		t.Errorf("sent pids %v, want the good records 1 and 2 in order", got)
	}
}

// AC-host-hit-spool-4
func TestTheDiskSpoolKeepsItsBoundsAcrossARestart(t *testing.T) {
	stateDir := filepath.Join(t.TempDir(), "state")
	h := diskHarness(t, stateDir)
	h.api.on(client.DetectionsPath, unavailable)
	for n := range 2105 {
		h.detections.Spool.Add(numberedHit(n))
	}
	h.send(t)

	if h.detections.Spool.Len() != 1000 || h.detections.Spool.Dropped() != 1105 {
		t.Errorf("spool holds %d hits with %d dropped, want 1000 and 1105", h.detections.Spool.Len(), h.detections.Spool.Dropped())
	}
	if !strings.Contains(h.logs.String(), "level=WARN") || !strings.Contains(h.logs.String(), "dropped=1105") {
		t.Errorf("no warning with the dropped count: %s", h.logs.String())
	}

	after := diskHarness(t, stateDir)
	after.api.on(client.DetectionsPath, reply{Status: http.StatusCreated, Body: detectionsOK})
	if after.detections.Spool.Len() != 1000 {
		t.Errorf("after the restart the spool holds %d hits, want 1000", after.detections.Spool.Len())
	}
	after.send(t)
	calls := after.api.callsTo(client.DetectionsPath)
	for _, c := range calls {
		batchOf(t, batchJSON(t, c))
	}
	if got := pidsOfCalls(t, calls); !reflect.DeepEqual(got, pidRange(1106, 2105)) {
		t.Errorf("after the restart the agent sent %d hits, want the newest 1000 (pids 1106 to 2105) in order", len(got))
	}
}

// AC-host-hit-spool-4
func TestTheWideDiskSpoolStaysUnder5MBAfterARestart(t *testing.T) {
	stateDir := filepath.Join(t.TempDir(), "state")
	h := diskHarness(t, stateDir)
	h.api.on(client.DetectionsPath, unavailable)
	for n := range 400 {
		h.detections.Spool.Add(wideHit(n))
	}
	h.send(t)
	kept := h.detections.Spool.Len()

	after := diskHarness(t, stateDir)

	if kept == 0 || kept >= 400 || after.detections.Spool.Len() != kept || after.detections.Spool.Bytes() > 5<<20 {
		t.Errorf("before the restart %d hits, after it %d hits in %d bytes; want the same hits under 5 MB",
			kept, after.detections.Spool.Len(), after.detections.Spool.Bytes())
	}
}

// AC-host-hit-spool-5
func TestTheAgentKeepsItsSpoolInTheStateDirectory(t *testing.T) {
	h := enrolledHarness(t, ubuntuRoot(t), 1)
	path := filepath.Join(h.agent.StateDir, client.SpoolFile)
	if err := os.WriteFile(path, []byte(spoolLine(t, 1, numberedHit(0))), 0o600); err != nil {
		t.Fatal(err)
	}
	h.agent.Detections = client.NewDetections(h.agent.Client, quietLog(), time.Now, detectionsBackoff)
	h.agent.Detections.Spool.Add(numberedHit(1))
	h.api.on(client.CheckinPath, reply{Status: http.StatusOK, Body: checkinOK})
	h.api.on(client.InventoryPath, reply{Status: http.StatusCreated, Body: inventoryOK})

	if err := h.run(); !errors.Is(err, context.Canceled) {
		t.Fatalf("Run returned %v", err)
	}

	if h.agent.Detections.Spool.Len() != 2 {
		t.Errorf("spool holds %d hits, want 2", h.agent.Detections.Spool.Len())
	}
	if got := spoolPIDs(t, reopened(t, h.agent.StateDir)); !reflect.DeepEqual(got, []uint32{1, 2}) {
		t.Errorf("the spool file holds pids %v, want the hit on disk then the one reported before the start", got)
	}
}

// AC-host-hit-spool-3
func TestASpoolPathThatIsNotAFileLeavesTheHitsInMemory(t *testing.T) {
	stateDir := filepath.Join(t.TempDir(), "state")
	if err := client.PrepareStateDir(stateDir); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(stateDir, client.SpoolFile)
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	h := newDetectionsHarness(t)
	h.api.on(client.DetectionsPath, unavailable, reply{Status: http.StatusCreated, Body: detectionsOK})

	if err := h.detections.Spool.Open(path); err == nil {
		t.Error("Open took a directory as the spool file")
	}
	h.detections.Report(numberedHit(0))
	h.send(t)
	h.send(t)

	if got := pidsOfCalls(t, h.api.callsTo(client.DetectionsPath)[1:]); !reflect.DeepEqual(got, []uint32{1}) {
		t.Errorf("sent pids %v, want the hit kept in memory and sent", got)
	}
}

// AC-host-hit-spool-3
func TestASpoolFileThatCannotBeWrittenIsLoggedAndTheHitsStayInMemory(t *testing.T) {
	stateDir := filepath.Join(t.TempDir(), "state")
	h := diskHarness(t, stateDir)
	h.api.on(client.DetectionsPath, unavailable, reply{Status: http.StatusCreated, Body: detectionsOK})
	path := filepath.Join(stateDir, client.SpoolFile)
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}

	h.detections.Report(numberedHit(0))
	h.send(t)

	if h.detections.Spool.Len() != 1 || !strings.Contains(h.logs.String(), "Could not keep the detection spool on disk") {
		t.Errorf("spool holds %d hits; logs %s; want the hit kept and a warning", h.detections.Spool.Len(), h.logs.String())
	}
	h.send(t)
	if h.detections.Spool.Len() != 0 {
		t.Errorf("%d hits left once the API is back", h.detections.Spool.Len())
	}
}

// AC-host-hit-spool-3
func TestEachDiskFailureIsLoggedOnceAndItsEndOnce(t *testing.T) {
	stateDir := filepath.Join(t.TempDir(), "state")
	h := diskHarness(t, stateDir)
	h.api.on(client.DetectionsPath, unavailable)
	path := filepath.Join(stateDir, client.SpoolFile)
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}

	for n := range 3 {
		h.detections.Report(numberedHit(n))
		h.send(t)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	for n := range 2 {
		h.detections.Report(numberedHit(10 + n))
		h.send(t)
	}

	logs := h.logs.String()
	warnings := strings.Count(logs, "Could not keep the detection spool on disk")
	causes := strings.Count(logs, "is a directory") + strings.Count(logs, "file exists")
	if warnings != 2 || causes != 2 {
		t.Errorf("%d warnings for %d causes, want one each for the failed append and the failed rewrite: %s",
			warnings, causes, logs)
	}
	if got := strings.Count(logs, "The detection spool is on disk again"); got != 1 {
		t.Errorf("%d notes that the spool is on disk again, want 1: %s", got, logs)
	}
}

// AC-host-hit-spool-3
func TestAFailedWriteIsFollowedByAFullRewrite(t *testing.T) {
	stateDir := filepath.Join(t.TempDir(), "state")
	h := diskHarness(t, stateDir)
	h.api.on(client.DetectionsPath, unavailable)
	path := filepath.Join(stateDir, client.SpoolFile)

	h.detections.Report(numberedHit(0))
	h.send(t)
	if err := os.Rename(path, path+".moved"); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	h.detections.Report(numberedHit(1))
	h.send(t)
	h.detections.Report(numberedHit(2))
	h.send(t)
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	h.detections.Report(numberedHit(3))
	h.send(t)

	if got := spoolPIDs(t, reopened(t, stateDir)); !reflect.DeepEqual(got, pidRange(1, 4)) {
		t.Errorf("after the failed writes the spool file holds pids %v, want all four hits in order", got)
	}
}

// AC-host-hit-spool-3
func TestASymlinkedSpoolFileIsRefusedAndItsTargetNeverWritten(t *testing.T) {
	stateDir := filepath.Join(t.TempDir(), "state")
	if err := client.PrepareStateDir(stateDir); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(t.TempDir(), "elsewhere")
	if err := os.WriteFile(target, []byte("keep me\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(stateDir, client.SpoolFile)
	if err := os.Symlink(target, path); err != nil {
		t.Fatal(err)
	}
	h := newDetectionsHarness(t)
	h.api.on(client.DetectionsPath, unavailable, reply{Status: http.StatusCreated, Body: detectionsOK})

	if err := h.detections.Spool.Open(path); err == nil {
		t.Error("Open took a symbolic link as the spool file")
	}
	h.detections.Report(numberedHit(0))
	h.send(t)
	h.send(t)

	if data, err := os.ReadFile(target); err != nil || string(data) != "keep me\n" {
		t.Errorf("the link's target holds %q (%v), want it untouched", data, err)
	}
	if info, err := os.Lstat(path); err != nil || info.Mode()&os.ModeSymlink == 0 {
		t.Errorf("the link was replaced: %v (%v)", info, err)
	}
	if got := pidsOfCalls(t, h.api.callsTo(client.DetectionsPath)[1:]); !reflect.DeepEqual(got, []uint32{1}) {
		t.Errorf("sent pids %v, want the hit kept in memory and sent", got)
	}
}

// AC-host-hit-spool-4
func TestHitsReportedBeforeTheOpenThatPushOutLoadedOnesCountAsDrops(t *testing.T) {
	stateDir := filepath.Join(t.TempDir(), "state")
	before := diskHarness(t, stateDir)
	before.api.on(client.DetectionsPath, unavailable)
	for n := range 1000 {
		before.detections.Spool.Add(numberedHit(n))
	}
	before.send(t)

	after := newDetectionsHarness(t)
	after.api.on(client.DetectionsPath, unavailable)
	for n := range 5 {
		after.detections.Spool.Add(numberedHit(5000 + n))
	}
	if err := after.detections.Spool.Open(filepath.Join(stateDir, client.SpoolFile)); err != nil {
		t.Fatal(err)
	}
	after.send(t)

	if after.detections.Spool.Len() != 1000 || after.detections.Spool.Dropped() != 5 {
		t.Errorf("spool holds %d hits with %d dropped, want 1000 and 5", after.detections.Spool.Len(), after.detections.Spool.Dropped())
	}
	if !strings.Contains(after.logs.String(), "level=WARN") || !strings.Contains(after.logs.String(), "dropped=5") {
		t.Errorf("no warning with the 5 drops: %s", after.logs.String())
	}
}

// AC-host-hit-spool-1
func TestSentBatchesDoNotRewriteTheSpoolFile(t *testing.T) {
	stateDir := filepath.Join(t.TempDir(), "state")
	h := diskHarness(t, stateDir)
	h.api.on(client.DetectionsPath, unavailable, reply{Status: http.StatusCreated, Body: detectionsOK})
	for n := range 120 {
		h.detections.Report(numberedHit(n))
	}
	h.send(t)
	path := filepath.Join(stateDir, client.SpoolFile)
	first, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}

	h.send(t)

	if len(h.api.callsTo(client.DetectionsPath)) != 4 {
		t.Fatalf("%d calls, want the failed one and 3 batches", len(h.api.callsTo(client.DetectionsPath)))
	}
	if later, err := os.Stat(path); err != nil || !os.SameFile(first, later) {
		t.Errorf("the spool file was replaced while the batches went up (%v)", err)
	}
	if again := reopened(t, stateDir); again.Len() != 0 {
		t.Errorf("a restart finds %d hits the server already took", again.Len())
	}
}

// AC-host-hit-spool-1
func TestReportDoesNotWaitOnTheDisk(t *testing.T) {
	stateDir := filepath.Join(t.TempDir(), "state")
	h := diskHarness(t, stateDir)
	path := filepath.Join(stateDir, client.SpoolFile)
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(path, 0o600); err != nil {
		t.Fatal(err)
	}

	done := make(chan struct{})
	go func() {
		for n := range 20 {
			h.detections.Report(numberedHit(n))
		}
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Error("Report blocked while the spool file could not be written")
	}
	reader, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	go func() { _, _ = io.Copy(io.Discard, reader) }()
	<-done
	h.detections.Spool.Wait()
	if h.detections.Spool.Len() != 20 {
		t.Errorf("spool holds %d hits, want 20", h.detections.Spool.Len())
	}
}
