package tests

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/AuditWard/auditward-agent/internal/sensor"
	"github.com/cilium/ebpf"
)

const (
	libcPath      = "/usr/lib/x86_64-linux-gnu/libc.so.6"
	libsslPath    = "/usr/lib/x86_64-linux-gnu/libssl.so.3"
	mappingDevice = 0x00800003
)

func mappingRecord(t *testing.T, header sensor.MappingHeader, path string) []byte {
	t.Helper()
	components, used := walked(path)
	header.PathLen = used
	var buf bytes.Buffer
	if err := binary.Write(&buf, binary.NativeEndian, header); err != nil {
		t.Fatal(err)
	}
	for _, c := range components[:used] {
		buf.WriteByte(byte(c))
	}
	return buf.Bytes()
}

func mappingHeader(pid uint32, uid uint32, mountNS uint32) sensor.MappingHeader {
	return sensor.MappingHeader{Inode: 9000 + uint64(pid), Pid: pid, Uid: uid, MntNs: mountNS, Dev: mappingDevice}
}

func newMappings(clk *steppedClock) *sensor.Mappings {
	mappings := &sensor.Mappings{Log: quietLog(), Now: clk.Now, Loaded: sensor.NewLoadedFiles()}
	mappings.SetHostNS(hostMountNS)
	return mappings
}

func mapped(uid uint32, paths ...string) []sensor.Mapping {
	var out []sensor.Mapping
	for _, path := range paths {
		out = append(out, sensor.Mapping{Executable: onHost(path)[0], UID: uid})
	}
	return out
}

// AC-host-loaded-packages-1
func TestTheCommittedObjectHoldsTheMappingIterator(t *testing.T) {
	spec, err := sensor.MappingsSpec()
	if err != nil {
		t.Fatal(err)
	}

	program, ok := spec.Programs[sensor.MappingsProgram]
	if !ok {
		t.Fatalf("no program %s in the object", sensor.MappingsProgram)
	}
	if program.Type != ebpf.Tracing || program.AttachType != ebpf.AttachTraceIter || program.SectionName != "iter/task_vma" {
		t.Errorf("%s is %v/%v in %q, want a task_vma iterator", sensor.MappingsProgram, program.Type, program.AttachType,
			program.SectionName)
	}
	if program.License != "GPL" {
		t.Errorf("license %q, want GPL", program.License)
	}
	scratch, ok := spec.Maps[sensor.ScratchMap]
	if !ok || scratch.Type != ebpf.PerCPUArray || scratch.MaxEntries != 1 {
		t.Errorf("scratch map %+v, want a one-slot per-CPU array", scratch)
	}
}

// AC-host-loaded-packages-1
func TestTheMappingHeaderMatchesTheProgramsLayout(t *testing.T) {
	if got := binary.Size(sensor.MappingHeader{}); got != 32 {
		t.Fatalf("header is %d bytes, want 32", got)
	}
	if sensor.MappingHeaderBytes != binary.Size(sensor.MappingHeader{}) {
		t.Fatalf("MappingHeaderBytes is %d, want the header's size", sensor.MappingHeaderBytes)
	}
	kernel := reflect.TypeFor[sensor.RawMapping]()
	path, ok := kernel.FieldByName("Path")
	if !ok || path.Offset != uintptr(sensor.MappingHeaderBytes) {
		t.Fatalf("the program's path starts at %d, want right after the header", path.Offset)
	}
	ours := reflect.TypeFor[sensor.MappingHeader]()
	for i := range ours.NumField() {
		field := ours.Field(i)
		theirs, ok := kernel.FieldByName(field.Name)
		if !ok || theirs.Offset != field.Offset || theirs.Type.Size() != field.Type.Size() {
			t.Errorf("header field %s at %d (%d bytes) does not match the program's", field.Name, field.Offset,
				field.Type.Size())
		}
	}
}

// AC-host-loaded-packages-2
func TestMappingRecordsDecodeToTheMappedFiles(t *testing.T) {
	deleted := mappingHeader(30, 0, hostMountNS)
	deleted.Flags = sensor.FlagDeleted
	cut := mappingHeader(40, execUID, containerNS)
	cut.Flags = sensor.FlagTruncated
	data := slices.Concat(
		mappingRecord(t, mappingHeader(10, execUID, hostMountNS), libcPath),
		mappingRecord(t, deleted, libsslPath),
		mappingRecord(t, cut, ""),
	)

	got, err := sensor.DecodeMappings(data)

	if err != nil {
		t.Fatal(err)
	}
	want := []sensor.Mapping{
		{Executable: onHost(libcPath)[0], PID: 10, UID: execUID, Inode: 9010, Device: 0x803},
		{Executable: onHost(libsslPath)[0], PID: 30, UID: 0, Inode: 9030, Device: 0x803, Deleted: true},
		{Executable: sensor.Executable{MountNS: containerNS}, PID: 40, UID: execUID, Inode: 9040, Device: 0x803},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("decoded %+v\nwant %+v", got, want)
	}
}

// AC-host-loaded-packages-2
func TestBrokenMappingRecordsAreErrors(t *testing.T) {
	whole := mappingRecord(t, mappingHeader(10, execUID, hostMountNS), libcPath)
	tooLong := mappingHeader(11, execUID, hostMountNS)
	tooLong.PathLen = 1024
	var claim bytes.Buffer
	if err := binary.Write(&claim, binary.NativeEndian, tooLong); err != nil {
		t.Fatal(err)
	}

	for name, data := range map[string][]byte{
		"inside the header": whole[:sensor.MappingHeaderBytes-4],
		"inside the path":   whole[:len(whole)-3],
		"past the buffer":   claim.Bytes(),
	} {
		if _, err := sensor.DecodeMappings(data); !errors.Is(err, sensor.ErrShortRecord) && !errors.Is(err, sensor.ErrBadRecord) {
			t.Errorf("%s: error %v, want a short or bad record", name, err)
		}
	}
}

// AC-host-loaded-packages-3
func TestAScanKeepsEveryMappedFileWithAPathForSevenDays(t *testing.T) {
	clk := &steppedClock{now: sensorStart}
	mappings := newMappings(clk)
	found := slices.Concat(mapped(0, libcPath), mapped(execUID, "/usr/bin/sleep"))
	found = append(found, sensor.Mapping{Executable: sensor.Executable{MountNS: hostMountNS}})

	mappings.Record(found)

	got := mappings.Loaded.Recent(sensorStart.Add(time.Hour))
	if want := onHost("/usr/bin/sleep", libcPath); !reflect.DeepEqual(got, want) {
		t.Errorf("loaded files %+v, want %+v (no path left out)", got, want)
	}
	if later := mappings.Loaded.Recent(sensorStart.Add(sensor.ExecWindow + time.Minute)); len(later) != 0 {
		t.Errorf("files seen more than 7 days ago are still kept: %+v", later)
	}
}

// AC-host-loaded-packages-3
func TestTheLoadedFileSetIsCappedOverallAndPerUser(t *testing.T) {
	clk := &steppedClock{now: sensorStart}
	mappings := newMappings(clk)
	for i := range sensor.MaxLoadedFiles + 5 {
		mappings.Record(mapped(0, fmt.Sprintf("/usr/lib/lib%05d.so", i)))
		clk.now = clk.now.Add(time.Second)
	}
	for i := range sensor.MaxLoadedFilesPerUID + 7 {
		mappings.Record(mapped(execUID, fmt.Sprintf("/home/u/lib%05d.so", i)))
		clk.now = clk.now.Add(time.Second)
	}

	got := mappings.Loaded.Recent(clk.now)

	if sensor.MaxLoadedFiles != 8192 || sensor.MaxLoadedFilesPerUID != 2048 {
		t.Fatalf("caps %d and %d, want 8192 and 2048", sensor.MaxLoadedFiles, sensor.MaxLoadedFilesPerUID)
	}
	if len(got) != sensor.MaxLoadedFiles {
		t.Errorf("%d loaded files, want the cap", len(got))
	}
	if evicted, capped := mappings.Loaded.Evicted(), mappings.Loaded.Capped(); evicted != 5+sensor.MaxLoadedFilesPerUID || capped != 7 {
		t.Errorf("evicted %d and capped %d, want %d and 7", evicted, capped, 5+sensor.MaxLoadedFilesPerUID)
	}
	if !slices.Contains(got, onHost(fmt.Sprintf("/home/u/lib%05d.so", sensor.MaxLoadedFilesPerUID+6))[0]) {
		t.Error("the user's newest file was not kept")
	}
}

// AC-host-loaded-packages-3
func TestTheRuntimeAddsTheMappingCountersAndNoFilesWithoutTheIterator(t *testing.T) {
	clk := &steppedClock{now: sensorStart}
	mappings := newMappings(clk)
	for i := range sensor.MaxLoadedFilesPerUID + 2 {
		mappings.Record(mapped(execUID, fmt.Sprintf("/home/u/lib%05d.so", i)))
	}
	runtime := &sensor.Runtime{Log: quietLog(), Exec: newExec(clk), Sockets: &sensor.Sockets{}, Mappings: mappings}

	if got := runtime.Counters(); got != (sensor.Counters{CappedFiles: 2}) {
		t.Errorf("counters %+v, want 2 capped files", got)
	}
	if files := runtime.LoadedFiles(clk.now); files != nil {
		t.Errorf("%d loaded files from a mapping iterator that never loaded", len(files))
	}
	if err := mappings.Scan(); !errors.Is(err, sensor.ErrMappingsNotStarted) {
		t.Errorf("a scan before Start answered %v", err)
	}
}
