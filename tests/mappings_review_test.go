package tests

import (
	"bytes"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/AuditWard/auditward-agent/internal/client"
	"github.com/AuditWard/auditward-agent/internal/sensor"
)

const longLibrary = "/home/u/"

func longPath() string {
	var parts []string
	for i := range 4 {
		parts = append(parts, fmt.Sprintf("%c%s", 'a'+i, strings.Repeat("x", 240)))
	}
	return longLibrary + strings.Join(parts, "/")
}

func streamOf(records ...[]byte) *bytes.Reader {
	return bytes.NewReader(slices.Concat(records...))
}

func hostMapping(pid uint32, uid uint32, inode uint64) sensor.MappingHeader {
	header := mappingHeader(pid, uid, hostMountNS)
	header.Inode = inode
	return header
}

// AC-host-loaded-packages-13
func TestOneProcessMappingAFileThousandsOfTimesCannotBlankTheScan(t *testing.T) {
	clk := &steppedClock{now: sensorStart}
	mappings := newMappings(clk)
	flood := mappingRecord(t, hostMapping(500, execUID, 77), longPath())
	copies := sensor.MaxMappingBytes/len(flood) + 100
	data := slices.Concat(bytes.Repeat(flood, copies), mappingRecord(t, hostMapping(900, 0, 10), libcPath))

	err := mappings.Ingest(bytes.NewReader(data))

	if err != nil {
		t.Fatalf("a %d-byte scan answered %v, want it read whole", len(data), err)
	}
	got := mappings.Loaded.Recent(clk.now)
	if !slices.Contains(got, onHost(libcPath)[0]) || !slices.Contains(got, onHost(longPath())[0]) || len(got) != 2 {
		t.Errorf("loaded files %+v, want the flooded file once and libc", got)
	}
	if skipped := mappings.Counters().SkippedMappings; skipped != 0 {
		t.Errorf("skipped %d, want repeats of one file to cost nothing", skipped)
	}
}

// AC-host-loaded-packages-13
func TestAScanPastItsBudgetKeepsWhatItReadAndCountsTheRest(t *testing.T) {
	clk := &steppedClock{now: sensorStart}
	mappings := newMappings(clk)
	var records [][]byte
	for i := range sensor.MaxMappingsPerScan + 9 {
		records = append(records, mappingRecord(t, hostMapping(uint32(i+2), 0, uint64(i)), fmt.Sprintf("/usr/lib/l%06d.so", i)))
	}

	err := mappings.Ingest(streamOf(records...))

	if err != nil {
		t.Fatal(err)
	}
	if got := mappings.Counters().SkippedMappings; got != 9 {
		t.Errorf("skipped %d, want the 9 files past the scan's budget", got)
	}
	if got := mappings.Loaded.Recent(clk.now); len(got) != sensor.MaxLoadedFiles {
		t.Errorf("%d loaded files, want the set full", len(got))
	}
}

// AC-host-loaded-packages-13
func TestOneUserCannotSpendTheWholeScanBudget(t *testing.T) {
	clk := &steppedClock{now: sensorStart}
	mappings := newMappings(clk)
	var records [][]byte
	for i := range sensor.MaxLoadedFilesPerUID + 10 {
		records = append(records, mappingRecord(t, hostMapping(600, execUID, uint64(i)), fmt.Sprintf("/home/u/l%05d.so", i)))
	}
	records = append(records, mappingRecord(t, hostMapping(901, otherUID, 5), "/usr/bin/git"))

	if err := mappings.Ingest(streamOf(records...)); err != nil {
		t.Fatal(err)
	}

	if got := mappings.Counters().SkippedMappings; got != 10 {
		t.Errorf("skipped %d, want the user's 10 files past their share", got)
	}
	if !slices.Contains(mappings.Loaded.Recent(clk.now), onHost("/usr/bin/git")[0]) {
		t.Error("another user's file was not kept")
	}
}

// AC-host-loaded-packages-13
func TestABrokenRecordKeepsTheFilesReadBeforeIt(t *testing.T) {
	clk := &steppedClock{now: sensorStart}
	mappings := newMappings(clk)
	whole := mappingRecord(t, hostMapping(10, 0, 1), libcPath)
	broken := mappingRecord(t, hostMapping(11, 0, 2), libsslPath)

	err := mappings.Ingest(streamOf(whole, broken[:len(broken)-3]))

	if !errors.Is(err, sensor.ErrShortRecord) {
		t.Errorf("error %v, want a short record", err)
	}
	if got := mappings.Loaded.Recent(clk.now); !slices.Equal(got, onHost(libcPath)) {
		t.Errorf("loaded files %+v, want libc read before the broken record", got)
	}
}

// AC-host-loaded-packages-14
func TestMappingsInOtherMountNamespacesAreNeitherKeptNorCounted(t *testing.T) {
	clk := &steppedClock{now: sensorStart}
	mappings := newMappings(clk)
	var records [][]byte
	for i := range sensor.MaxMappingsPerScan + 50 {
		records = append(records, mappingRecord(t, mappingHeader(uint32(i+2), 0, containerNS), fmt.Sprintf("/usr/lib/c%06d.so", i)))
	}
	records = append(records, mappingRecord(t, hostMapping(1, 0, 10), libcPath))

	if err := mappings.Ingest(streamOf(records...)); err != nil {
		t.Fatal(err)
	}

	if got := mappings.Loaded.Recent(clk.now); !slices.Equal(got, onHost(libcPath)) {
		t.Errorf("%d loaded files, want only the host's libc", len(got))
	}
	if counters := mappings.Counters(); counters.SkippedMappings != 0 || mappings.Loaded.Evicted() != 0 {
		t.Errorf("counters %+v and %d evicted, want a container's mappings to cost nothing", counters, mappings.Loaded.Evicted())
	}
}

// AC-host-loaded-packages-14
func TestAScanWithoutTheHostNamespaceKeepsNothing(t *testing.T) {
	clk := &steppedClock{now: sensorStart}
	mappings := &sensor.Mappings{Log: quietLog(), Now: clk.Now, Loaded: sensor.NewLoadedFiles()}

	mappings.Record(mapped(0, libcPath))

	if got := mappings.Loaded.Recent(clk.now); len(got) != 0 {
		t.Errorf("loaded files %+v before the host namespace was known", got)
	}
}

// AC-host-loaded-packages-14
func TestContainerRootIsHeldByThePerUserCapInTheExecutableSet(t *testing.T) {
	seen := sensor.NewExecutables()
	seen.SetHostNS(hostMountNS)
	seen.RecordBy(onHost(cronPath)[0], 0, sensorStart)
	for i := range sensor.MaxExecutablesPerUID + 50 {
		seen.RecordBy(sensor.Executable{MountNS: containerNS, Path: toolPath(i)}, 0, sensorStart.Add(time.Duration(i+1)*time.Second))
	}

	got := seen.Recent(sensorStart.Add(2 * time.Hour))

	if !slices.Contains(got, onHost(cronPath)[0]) || len(got) != sensor.MaxExecutablesPerUID+1 || seen.Capped() != 50 {
		t.Errorf("%d executables and %d capped, want host root's kept and container root capped at %d", len(got),
			seen.Capped(), sensor.MaxExecutablesPerUID)
	}
}

// AC-host-loaded-packages-14
func TestTheSameUIDInAnotherNamespaceHasItsOwnShare(t *testing.T) {
	seen := sensor.NewExecutables()
	seen.SetHostNS(hostMountNS)
	fillUser(seen, userUID, sensor.MaxExecutablesPerUID, sensorStart)

	seen.RecordBy(sensor.Executable{MountNS: containerNS, Path: "/usr/bin/git"}, userUID, sensorStart.Add(time.Hour))

	if got := seen.Recent(sensorStart.Add(2 * time.Hour)); len(got) != sensor.MaxExecutablesPerUID+1 || seen.Capped() != 0 {
		t.Errorf("%d executables and %d capped, want uid %d in a container to leave the host user's entries", len(got),
			seen.Capped(), userUID)
	}
}

// AC-host-loaded-packages-14
func TestRootIsCappedPerNamespaceUntilTheHostNamespaceIsKnown(t *testing.T) {
	seen := sensor.NewExecutables()
	for i := range sensor.MaxExecutablesPerUID + 10 {
		seen.RecordBy(onHost(toolPath(i))[0], 0, sensorStart.Add(time.Duration(i)*time.Second))
	}

	if got := seen.Recent(sensorStart.Add(time.Hour)); len(got) != sensor.MaxExecutablesPerUID || seen.Capped() != 10 {
		t.Errorf("%d executables and %d capped, want root capped while the host namespace is unknown", len(got), seen.Capped())
	}
}

// AC-host-loaded-packages-15
func TestADeletedMappedFileIsCountedAndNeverJoinedByItsPath(t *testing.T) {
	clk := &steppedClock{now: sensorStart}
	mappings := newMappings(clk)
	oldSSL := sensor.Mapping{Executable: onHost(libsslPath)[0], PID: 30, Inode: 70, Device: 0x803, Deleted: true}
	again := oldSSL
	again.PID = 31
	oldCurl := sensor.Mapping{Executable: onHost("/usr/lib/x86_64-linux-gnu/libcurl.so.4")[0], PID: 32, UID: execUID,
		Inode: 71, Device: 0x803, Deleted: true}
	found := slices.Concat(mapped(0, libcPath), []sensor.Mapping{oldSSL, again, oldCurl})

	mappings.Record(found)

	if got := mappings.Loaded.Recent(clk.now); !slices.Equal(got, onHost(libcPath)) {
		t.Errorf("loaded files %+v, want the deleted files left out", got)
	}
	if got := mappings.Counters().DeletedFiles; got != 2 {
		t.Errorf("deleted files %d, want 2 distinct files", got)
	}

	mappings.Record(mapped(0, libcPath))

	if got := mappings.Counters().DeletedFiles; got != 0 {
		t.Errorf("deleted files %d after a scan that found none, want 0", got)
	}
}

// AC-host-loaded-packages-15
func TestTheRuntimeReportsTheMappingScanCounters(t *testing.T) {
	clk := &steppedClock{now: sensorStart}
	mappings := newMappings(clk)
	mappings.Record([]sensor.Mapping{{Executable: onHost(libsslPath)[0], Inode: 70, Deleted: true}})
	runtime := &sensor.Runtime{Log: quietLog(), Exec: newExec(clk), Sockets: &sensor.Sockets{}, Mappings: mappings}

	if got := runtime.Counters(); got != (sensor.Counters{DeletedFiles: 1}) {
		t.Errorf("counters %+v, want 1 deleted file", got)
	}
}

// AC-host-loaded-packages-15
func TestTheCheckInCarriesTheSkippedAndDeletedFileCounts(t *testing.T) {
	runner := &fakeSensor{hostNS: hostMountNS, counters: &sensor.Counters{SkippedMappings: 5, DeletedFiles: 2}}

	h := sensorHarness(t, dpkgFilesRoot(t), runner)

	got, _ := checkinRuntime(t, h.api.callsTo(client.CheckinPath)[0])
	if got.Sensor.SkippedMappings != 5 || got.Sensor.DeletedFiles != 2 {
		t.Errorf("sensor counters %+v, want 5 skipped mappings and 2 deleted files", got.Sensor)
	}
	_, _, runtime := fitted(t, client.FitCheckin(client.Checkin{}, client.RuntimeFacts{Sensor: &client.SensorCounters{}}))
	if !bytes.Contains(runtime, []byte(`"skipped_mappings":0`)) || !bytes.Contains(runtime, []byte(`"deleted_files":0`)) {
		t.Errorf("runtime %s, want both counters even at zero", runtime)
	}
}
