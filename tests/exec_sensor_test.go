package tests

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/AuditWard/auditward-agent/internal/client"
	"github.com/AuditWard/auditward-agent/internal/sensor"
	"github.com/cilium/ebpf"
)

const (
	execPID     = 4242
	execUID     = 1000
	hostMountNS = 4026531840
	shellPath   = "/usr/bin/bash"
	cronPath    = "/usr/sbin/cron"
	// BPF_F_MMAPABLE from the kernel's include/uapi/linux/bpf.h.
	mmapableMap = 1 << 10
)

var sensorStart = time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)

func comm(text string) [16]int8 {
	var out [16]int8
	for i := range min(len(text), len(out)-1) {
		out[i] = int8(text[i])
	}
	return out
}

// walked lays a path out the way the program does: each component NUL-terminated, from the file up to the root.
func walked(path string) ([1024]int8, uint32) {
	var out [1024]int8
	components := strings.Split(strings.Trim(path, "/"), "/")
	slices.Reverse(components)
	used := 0
	for _, component := range components {
		for i := range len(component) {
			out[used+i] = int8(component[i])
		}
		used += len(component) + 1
	}
	return out, uint32(used)
}

func encodeEvent(t *testing.T, raw sensor.RawEvent) []byte {
	t.Helper()
	var buf bytes.Buffer
	if err := binary.Write(&buf, binary.NativeEndian, raw); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func execEvent(pid uint32, mountNS uint32, path string) sensor.RawEvent {
	components, used := walked(path)
	return sensor.RawEvent{
		Kind:    uint32(sensor.KindExec),
		Pid:     pid,
		Uid:     execUID,
		MntNs:   mountNS,
		Comm:    comm(path[strings.LastIndex(path, "/")+1:]),
		Path:    components,
		PathLen: used,
	}
}

func execRecord(t *testing.T, pid uint32, path string) []byte {
	t.Helper()
	return encodeEvent(t, execEvent(pid, hostMountNS, path))
}

func quietLog() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

type steppedClock struct {
	now time.Time
}

func (c *steppedClock) Now() time.Time {
	return c.now
}

func newExec(clk *steppedClock) *sensor.Exec {
	seen := sensor.NewExecutables()
	seen.SetHostNS(hostMountNS)
	return &sensor.Exec{Log: quietLog(), Now: clk.Now, Seen: seen}
}

func onHost(paths ...string) []sensor.Executable {
	var out []sensor.Executable
	for _, path := range paths {
		out = append(out, sensor.Executable{MountNS: hostMountNS, Path: path})
	}
	return out
}

// AC-ebpf-exec-sensor-1
func TestTheCommittedObjectHoldsTheExecAndExitTracingPrograms(t *testing.T) {
	spec, err := sensor.ExecSpec()
	if err != nil {
		t.Fatal(err)
	}

	for name, section := range map[string]string{
		sensor.ExecProgram: "tp_btf/sched_process_exec",
		sensor.ExitProgram: "tp_btf/sched_process_exit",
	} {
		program, ok := spec.Programs[name]
		if !ok {
			t.Fatalf("no program %s in the object", name)
		}
		if program.Type != ebpf.Tracing || program.SectionName != section {
			t.Errorf("%s is %v in %q, want a tracing program in %q", name, program.Type, program.SectionName, section)
		}
		if program.License != "GPL" {
			t.Errorf("%s license %q, want GPL", name, program.License)
		}
	}
	events, ok := spec.Maps[sensor.EventsMap]
	if !ok || events.Type != ebpf.RingBuf {
		t.Errorf("events map %+v, want a ring buffer", events)
	}
}

// AC-ebpf-exec-sensor-7 AC-agent-old-kernel-drops-1
func TestTheCommittedObjectKeepsTheDropCounterInMappableMemory(t *testing.T) {
	spec, err := sensor.ExecSpec()
	if err != nil {
		t.Fatal(err)
	}

	drops, ok := spec.Maps[sensor.DropsMap]
	if !ok || drops.Type != ebpf.Array || drops.Flags&mmapableMap == 0 || drops.MaxEntries != 1 || drops.ValueSize != 8 {
		t.Errorf("drops map %+v, want a one-slot memory-mappable array of one 64-bit counter", drops)
	}
}

// AC-ebpf-exec-sensor-2
func TestAnExecRecordDecodesWithItsParentChain(t *testing.T) {
	raw := execEvent(execPID, hostMountNS, shellPath)
	raw.Parents = [8]uint32{4000, 812, 1}
	raw.Inode = 209016
	raw.Dev = 254<<20 | 1

	got, err := sensor.DecodeEvent(encodeEvent(t, raw))

	if err != nil {
		t.Fatal(err)
	}
	want := sensor.Event{
		Kind: sensor.KindExec, PID: execPID, UID: execUID, Parents: []uint32{4000, 812, 1}, Comm: "bash", Path: shellPath,
		Inode: 209016, Device: 0xfe01, MountNS: hostMountNS,
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("decoded %+v, want %+v", got, want)
	}
}

// AC-ebpf-exec-sensor-2
func TestAnExitRecordCarriesTheExitStatus(t *testing.T) {
	record := encodeEvent(t, sensor.RawEvent{Kind: uint32(sensor.KindExit), Pid: execPID, ExitCode: 256, Comm: comm("bash")})

	got, err := sensor.DecodeEvent(record)

	if err != nil || got.Kind != sensor.KindExit || got.ExitCode != 256 || got.Path != "" || got.Parents != nil {
		t.Errorf("decoded %+v (error %v), want an exit with status 256 and no path or parents", got, err)
	}
}

// AC-ebpf-exec-sensor-2
func TestAShortOrOverlongRecordIsAnError(t *testing.T) {
	record := execRecord(t, execPID, shellPath)
	overlong := execEvent(execPID, hostMountNS, shellPath)
	overlong.PathLen = uint32(len(overlong.Path) + 1)

	if _, err := sensor.DecodeEvent(record[:len(record)-1]); !errors.Is(err, sensor.ErrShortRecord) {
		t.Errorf("short record: %v, want ErrShortRecord", err)
	}
	if _, err := sensor.DecodeEvent(encodeEvent(t, overlong)); !errors.Is(err, sensor.ErrBadRecord) {
		t.Errorf("path length past the buffer: %v, want ErrBadRecord", err)
	}
}

// AC-ebpf-exec-sensor-2
func TestATruncatedPathIsFlaggedAndNeverRecorded(t *testing.T) {
	clk := &steppedClock{now: sensorStart}
	exec := newExec(clk)
	raw := execEvent(execPID, hostMountNS, "/srv/"+strings.Repeat("a", 250)+"/"+strings.Repeat("b", 250))
	raw.Flags = sensor.FlagTruncated

	got, err := sensor.DecodeEvent(encodeEvent(t, raw))
	exec.Handle(encodeEvent(t, raw))

	if err != nil || !got.Truncated || got.Path != "" {
		t.Errorf("truncated exec decoded as %+v (error %v), want flagged with no path", got, err)
	}
	if recent := exec.Executables(clk.now); len(recent) != 0 {
		t.Errorf("executables %v, want the truncated exec left out", recent)
	}
}

// AC-ebpf-exec-sensor-8
func TestADeletedOrMemfdExecComesThroughFlaggedAndStaysOutOfTheSet(t *testing.T) {
	clk := &steppedClock{now: sensorStart}
	var observed []sensor.Event
	exec := newExec(clk)
	exec.Observe = func(event sensor.Event) { observed = append(observed, event) }
	memfd := execEvent(execPID, hostMountNS, "/memfd:payload")
	memfd.Flags = sensor.FlagDeleted
	deleted := execEvent(execPID+1, hostMountNS, "/tmp/dropper")
	deleted.Flags = sensor.FlagDeleted

	exec.Handle(encodeEvent(t, memfd))
	exec.Handle(encodeEvent(t, deleted))

	if len(observed) != 2 || !observed[0].Deleted || observed[0].Path != "/memfd:payload" ||
		!observed[1].Deleted || observed[1].Path != "/tmp/dropper" {
		t.Errorf("observed %+v, want the memfd and the deleted file, both flagged deleted with their names", observed)
	}
	if recent := exec.Executables(clk.now); len(recent) != 0 {
		t.Errorf("executables %v, want files no longer on disk left out", recent)
	}
}

// AC-ebpf-exec-sensor-3
func TestTheSensorKeepsEachExecutableOnceSortedWithinSevenDays(t *testing.T) {
	clk := &steppedClock{now: sensorStart}
	exec := newExec(clk)

	exec.Handle(execRecord(t, 1, cronPath))
	clk.now = clk.now.Add(time.Hour)
	exec.Handle(execRecord(t, 2, shellPath))
	exec.Handle(execRecord(t, 3, shellPath))
	exec.Handle(encodeEvent(t, sensor.RawEvent{Kind: uint32(sensor.KindExit), Pid: 2}))

	if got := exec.Executables(clk.now); !slices.Equal(got, onHost(shellPath, cronPath)) {
		t.Errorf("executables %v, want bash and cron once each, sorted", got)
	}
	later := sensorStart.Add(sensor.ExecWindow + 30*time.Minute)
	if got := exec.Executables(later); !slices.Equal(got, onHost(shellPath)) {
		t.Errorf("executables after 7 days %v, want only bash, run an hour later", got)
	}
	if got := exec.Executables(sensorStart.Add(2 * sensor.ExecWindow)); len(got) != 0 {
		t.Errorf("executables after 14 days %v, want none", got)
	}
}

// AC-ebpf-exec-sensor-3
func TestTheSamePathInAnotherMountNamespaceIsAnotherExecutable(t *testing.T) {
	clk := &steppedClock{now: sensorStart}
	exec := newExec(clk)
	const containerNS = 4026532500

	exec.Handle(execRecord(t, 1, shellPath))
	exec.Handle(encodeEvent(t, execEvent(2, containerNS, shellPath)))

	want := []sensor.Executable{{MountNS: hostMountNS, Path: shellPath}, {MountNS: containerNS, Path: shellPath}}
	if got := exec.Executables(clk.now); !slices.Equal(got, want) {
		t.Errorf("executables %v, want bash once per mount namespace", got)
	}
}

// AC-ebpf-exec-sensor-3
func TestTheSetDropsTheExecutableRunLongestAgoWhenFull(t *testing.T) {
	seen := sensor.NewExecutables()
	seen.SetHostNS(hostMountNS)
	for i := range sensor.MaxExecutables {
		seen.Record(onHost(fmt.Sprintf("/bin/tool-%05d", i))[0], sensorStart.Add(time.Duration(i)*time.Second))
	}
	seen.Record(onHost("/bin/tool-00000")[0], sensorStart.Add(time.Hour))

	seen.Record(onHost("/bin/newest")[0], sensorStart.Add(2*time.Hour))

	got := seen.Recent(sensorStart.Add(3 * time.Hour))
	if len(got) != sensor.MaxExecutables {
		t.Fatalf("%d executables, want the cap %d", len(got), sensor.MaxExecutables)
	}
	if slices.Contains(got, onHost("/bin/tool-00001")[0]) {
		t.Error("the executable run longest ago is still kept")
	}
	if !slices.Contains(got, onHost("/bin/tool-00000")[0]) || !slices.Contains(got, onHost("/bin/newest")[0]) {
		t.Error("a recently run executable was dropped")
	}
}

// AC-ebpf-exec-sensor-7
func TestTheSetCountsEvictionsButNotAgedOutExecutables(t *testing.T) {
	clk := &steppedClock{now: sensorStart}
	exec := newExec(clk)
	for i := range sensor.MaxExecutables + 3 {
		root := execEvent(uint32(i+2), hostMountNS, fmt.Sprintf("/bin/tool-%05d", i))
		root.Uid = 0
		exec.Handle(encodeEvent(t, root))
		clk.now = clk.now.Add(time.Second)
	}

	exec.Executables(clk.now.Add(2 * sensor.ExecWindow))

	if got := exec.Counters(); got != (sensor.Counters{Evicted: 3}) {
		t.Errorf("counters %+v, want 3 evicted, none dropped without a loaded program", got)
	}
}

// AC-ebpf-exec-sensor-7
func TestEvictionKeepsTheNewestWhenRunTimesArriveOutOfOrder(t *testing.T) {
	seen := sensor.NewExecutables()
	seen.SetHostNS(hostMountNS)
	for i := range sensor.MaxExecutables {
		at := sensorStart.Add(time.Duration(sensor.MaxExecutables-i) * time.Second)
		seen.Record(onHost(fmt.Sprintf("/bin/tool-%05d", i))[0], at)
	}

	seen.Record(onHost("/bin/newest")[0], sensorStart.Add(time.Hour))

	got := seen.Recent(sensorStart.Add(2 * time.Hour))
	oldest := onHost(fmt.Sprintf("/bin/tool-%05d", sensor.MaxExecutables-1))[0]
	if slices.Contains(got, oldest) || !slices.Contains(got, onHost("/bin/tool-00000")[0]) {
		t.Error("eviction dropped by insertion order instead of by run time")
	}
	if seen.Evicted() != 1 {
		t.Errorf("evicted %d, want 1", seen.Evicted())
	}
}

type fakeSensor struct {
	starts     int
	err        error
	dropErr    error
	steps      []string
	runs       []sensor.Run
	sockets    []sensor.Socket
	socketsErr error
	hostNS     uint32
	loaded     []sensor.Run
	counters   *sensor.Counters
	mapping    bool
	window     time.Time
	refused    map[sensor.Optional]string
}

func (s *fakeSensor) Start(context.Context) error {
	s.starts++
	s.steps = append(s.steps, "start")
	return s.err
}

func (s *fakeSensor) Runs(time.Time) []sensor.Run {
	if s.runs == nil {
		return []sensor.Run{{Executable: onHost(shellPath)[0], LastSeen: sensorStart}}
	}
	return s.runs
}

func (s *fakeSensor) LoadedFiles(time.Time) []sensor.Run {
	return s.loaded
}

func (s *fakeSensor) Listening() ([]sensor.Socket, error) {
	if s.sockets == nil && s.socketsErr == nil {
		return nil, sensor.ErrSocketsNotStarted
	}
	return s.sockets, s.socketsErr
}

func (s *fakeSensor) HostMountNS() (uint32, error) {
	if s.hostNS == 0 {
		return 0, sensor.ErrSocketsNotStarted
	}
	return s.hostNS, nil
}

func (s *fakeSensor) Counters() sensor.Counters {
	if s.counters != nil {
		return *s.counters
	}
	return sensor.Counters{Dropped: 2, Evicted: 1, Capped: 4}
}

func (s *fakeSensor) MappingIterator() bool {
	return s.mapping
}

func (s *fakeSensor) WindowStartedAt() time.Time {
	return s.window
}

func (s *fakeSensor) drop() error {
	s.steps = append(s.steps, "drop")
	return s.dropErr
}

func capableHarness(t *testing.T, kernel *fakeKernel, runner *fakeSensor) *harness {
	t.Helper()
	h := enrolledHarness(t, ubuntuRoot(t), 1)
	h.agent.Kernel = kernel
	h.agent.Sensor = runner
	h.agent.DropCapabilities = runner.drop
	h.api.on(client.CheckinPath, reply{Status: http.StatusOK, Body: checkinOK})
	h.api.on(client.InventoryPath, reply{Status: http.StatusCreated, Body: inventoryOK})
	if err := h.run(); !errors.Is(err, context.Canceled) {
		t.Fatalf("Run returned %v", err)
	}
	return h
}

func runtimeKeys(t *testing.T, c call) []string {
	t.Helper()
	var body struct {
		Runtime json.RawMessage `json:"runtime"`
	}
	if err := json.Unmarshal(c.Body, &body); err != nil {
		t.Fatal(err)
	}
	return jsonKeys(t, body.Runtime)
}

// AC-ebpf-exec-sensor-4
func TestTheAgentStartsTheSensorWhenTheKernelHasTheFeatures(t *testing.T) {
	exec := &fakeSensor{}

	h := capableHarness(t, &fakeKernel{}, exec)

	if exec.starts != 1 {
		t.Errorf("started the sensor %d times, want once", exec.starts)
	}
	checkins := h.api.callsTo(client.CheckinPath)
	if len(checkins) != 1 {
		t.Fatalf("%d check-ins, want 1", len(checkins))
	}
	if got := featuresSent(t, checkins[0]); got != (sensor.Features{BTF: true, Ringbuf: true, Reason: sensor.NoProgramsReason}) {
		t.Errorf("check-in features %+v, want both and detection still off", got)
	}
	if uploads := h.api.callsTo(client.InventoryPath); len(uploads) != 1 {
		t.Errorf("%d inventory uploads, want 1", len(uploads))
	}
}

// AC-ebpf-exec-sensor-4
func TestTheAgentNeverStartsTheSensorWithoutTheFeatures(t *testing.T) {
	for name, kernel := range map[string]*fakeKernel{
		"no-btf":        {btf: sensor.ErrMissing},
		"no-ringbuf":    {ringbuf: sensor.ErrMissing},
		"no-permission": {ringbuf: syscall.EPERM},
	} {
		t.Run(name, func(t *testing.T) {
			exec := &fakeSensor{}
			want, _ := sensor.Probe(kernel)

			h := capableHarness(t, kernel, exec)

			if exec.starts != 0 {
				t.Errorf("started the sensor %d times, want never", exec.starts)
			}
			if got := featuresSent(t, h.api.callsTo(client.CheckinPath)[0]); got.Reason != want.Reason {
				t.Errorf("check-in reason %q, want the probe's %q", got.Reason, want.Reason)
			}
			if uploads := h.api.callsTo(client.InventoryPath); len(uploads) != 1 {
				t.Errorf("%d inventory uploads, want 1", len(uploads))
			}
		})
	}
}

// AC-ebpf-exec-sensor-4
func TestASensorThatFailsToStartGivesAPlainReasonAndLogsTheRawError(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want string
	}{
		{"denied", fmt.Errorf("load program handle_exec: %w", syscall.EPERM), sensor.NoPermissionReason},
		{"other", errors.New("load program handle_exec: verifier said no 77"), sensor.SensorFailedReason},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := capableHarness(t, &fakeKernel{}, &fakeSensor{err: tc.err})

			got := featuresSent(t, h.api.callsTo(client.CheckinPath)[0])
			if got.Reason != tc.want {
				t.Errorf("check-in reason %q, want %q", got.Reason, tc.want)
			}
			if !strings.Contains(h.logs.String(), tc.err.Error()) {
				t.Errorf("the log does not hold the raw error: %s", h.logs.String())
			}
			if strings.Contains(string(h.api.callsTo(client.CheckinPath)[0].Body), "handle_exec") {
				t.Error("the raw error reached the server")
			}
			if uploads := h.api.callsTo(client.InventoryPath); len(uploads) != 1 {
				t.Errorf("%d inventory uploads, want 1", len(uploads))
			}
		})
	}
}

// AC-ebpf-exec-sensor-9
func TestTheAgentGivesUpTheCapabilitiesAfterTryingTheSensor(t *testing.T) {
	cases := []struct {
		name   string
		kernel *fakeKernel
		runner *fakeSensor
		want   []string
	}{
		{"started", &fakeKernel{}, &fakeSensor{}, []string{"start", "drop"}},
		{"failed", &fakeKernel{}, &fakeSensor{err: errors.New("verifier said no")}, []string{"start", "drop"}},
		{"not-capable", &fakeKernel{btf: sensor.ErrMissing}, &fakeSensor{}, []string{"drop"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			capableHarness(t, tc.kernel, tc.runner)

			if !slices.Equal(tc.runner.steps, tc.want) {
				t.Errorf("steps %q, want %q", tc.runner.steps, tc.want)
			}
		})
	}
}

// AC-ebpf-exec-sensor-9
func TestAFailedCapabilityDropIsLoggedAndTheAgentKeepsSending(t *testing.T) {
	runner := &fakeSensor{dropErr: fmt.Errorf("drop CAP_BPF and CAP_PERFMON: %w", syscall.ENOTSUP)}

	h := capableHarness(t, &fakeKernel{}, runner)

	if !strings.Contains(h.logs.String(), runner.dropErr.Error()) {
		t.Errorf("the log does not hold the drop error: %s", h.logs.String())
	}
	if uploads := h.api.callsTo(client.InventoryPath); len(uploads) != 1 {
		t.Errorf("%d inventory uploads, want 1", len(uploads))
	}
}

// AC-ebpf-exec-sensor-7
func TestTheCheckInLogsTheSensorCounters(t *testing.T) {
	h := capableHarness(t, &fakeKernel{}, &fakeSensor{})

	if !strings.Contains(h.logs.String(), "dropped_events=2") || !strings.Contains(h.logs.String(), "evicted=1") {
		t.Errorf("the log does not hold the sensor counters: %s", h.logs.String())
	}
}
