package tests

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/AuditWard/auditward-agent/internal/client"
	"github.com/AuditWard/auditward-agent/internal/inventory"
	"github.com/AuditWard/auditward-agent/internal/sensor"
)

const (
	userUID  = 1000
	otherUID = 2000
)

func toolPath(i int) string {
	return fmt.Sprintf("/home/u/bin/tool-%05d", i)
}

// AC-host-runtime-facts-4
func TestAUserAtTheCapReplacesTheirOwnOldestExecutable(t *testing.T) {
	seen := sensor.NewExecutables()
	for i := range sensor.MaxExecutablesPerUID {
		seen.RecordBy(onHost(toolPath(i))[0], userUID, sensorStart.Add(time.Duration(i)*time.Second))
	}

	seen.RecordBy(onHost("/home/u/bin/newest")[0], userUID, sensorStart.Add(time.Hour))

	got := seen.Recent(sensorStart.Add(2 * time.Hour))
	if sensor.MaxExecutablesPerUID != 1024 || len(got) != sensor.MaxExecutablesPerUID {
		t.Fatalf("%d executables with a per-user cap of %d, want 1024", len(got), sensor.MaxExecutablesPerUID)
	}
	if slices.Contains(got, onHost(toolPath(0))[0]) || !slices.Contains(got, onHost("/home/u/bin/newest")[0]) {
		t.Error("the user's newest executable did not replace their oldest")
	}
	if seen.Capped() != 1 || seen.Evicted() != 0 {
		t.Errorf("capped %d and evicted %d, want 1 and 0", seen.Capped(), seen.Evicted())
	}
}

// AC-host-runtime-facts-4
func TestAUserAtTheCapLeavesOtherUsersExecutables(t *testing.T) {
	seen := sensor.NewExecutables()
	seen.RecordBy(onHost(cronPath)[0], 0, sensorStart)
	seen.RecordBy(onHost("/usr/bin/git")[0], otherUID, sensorStart)
	for i := range sensor.MaxExecutablesPerUID + 50 {
		seen.RecordBy(onHost(toolPath(i))[0], userUID, sensorStart.Add(time.Duration(i+1)*time.Second))
	}

	got := seen.Recent(sensorStart.Add(2 * time.Hour))

	if !slices.Contains(got, onHost(cronPath)[0]) || !slices.Contains(got, onHost("/usr/bin/git")[0]) {
		t.Error("a user at the cap flushed another user's executable")
	}
	if len(got) != sensor.MaxExecutablesPerUID+2 || seen.Capped() != 50 {
		t.Errorf("%d executables and %d capped, want %d and 50", len(got), seen.Capped(), sensor.MaxExecutablesPerUID+2)
	}
}

// AC-host-runtime-facts-4
func TestRootIsHeldOnlyByTheOverallCap(t *testing.T) {
	seen := sensor.NewExecutables()
	seen.SetHostNS(hostMountNS)
	for i := range sensor.MaxExecutablesPerUID + 10 {
		seen.RecordBy(onHost(toolPath(i))[0], 0, sensorStart.Add(time.Duration(i)*time.Second))
	}

	if got := seen.Recent(sensorStart.Add(time.Hour)); len(got) != sensor.MaxExecutablesPerUID+10 || seen.Capped() != 0 {
		t.Errorf("%d executables and %d capped, want all kept", len(got), seen.Capped())
	}
}

// AC-host-runtime-facts-4
func TestRerunningAKnownExecutableAtTheCapReplacesNothing(t *testing.T) {
	seen := sensor.NewExecutables()
	for i := range sensor.MaxExecutablesPerUID {
		seen.RecordBy(onHost(toolPath(i))[0], userUID, sensorStart.Add(time.Duration(i)*time.Second))
	}

	seen.RecordBy(onHost(toolPath(0))[0], userUID, sensorStart.Add(time.Hour))

	runs := seen.Runs(sensorStart.Add(2 * time.Hour))
	if len(runs) != sensor.MaxExecutablesPerUID || seen.Capped() != 0 {
		t.Errorf("%d executables and %d capped, want the set unchanged", len(runs), seen.Capped())
	}
	index := slices.IndexFunc(runs, func(run sensor.Run) bool { return run.Path == toolPath(0) })
	if index < 0 || !runs[index].LastSeen.Equal(sensorStart.Add(time.Hour)) {
		t.Errorf("the rerun did not move the last run time: %+v", runs)
	}
}

// AC-host-runtime-facts-4
func TestTheExecSensorCapsByTheEventsUser(t *testing.T) {
	clk := &steppedClock{now: sensorStart}
	exec := newExec(clk)
	for i := range sensor.MaxExecutablesPerUID + 3 {
		exec.Handle(execRecord(t, uint32(i+2), toolPath(i)))
		clk.now = clk.now.Add(time.Second)
	}

	if got := exec.Counters(); got != (sensor.Counters{Capped: 3}) {
		t.Errorf("counters %+v, want 3 capped", got)
	}
}

func sensorHarness(t *testing.T, root string, runner *fakeSensor) *harness {
	t.Helper()
	h := enrolledHarness(t, root, 1)
	h.agent.Kernel = &fakeKernel{}
	h.agent.Sensor = runner
	h.agent.DropCapabilities = runner.drop
	h.api.on(client.CheckinPath, reply{Status: http.StatusOK, Body: checkinOK})
	h.api.on(client.InventoryPath, reply{Status: http.StatusCreated, Body: inventoryOK})
	if err := h.run(); !errors.Is(err, context.Canceled) {
		t.Fatalf("Run returned %v", err)
	}
	return h
}

type sentRuntime struct {
	Listening       []client.ListeningPort    `json:"listening"`
	Executables     []client.RecentExecutable `json:"executables"`
	ExecutableCount int                       `json:"executable_count"`
	Sensor          client.SensorCounters     `json:"sensor"`
	Truncated       bool                      `json:"truncated"`
}

func runtimeSent(t *testing.T, c call) (sentRuntime, json.RawMessage) {
	t.Helper()
	var body struct {
		Runtime json.RawMessage `json:"runtime"`
	}
	if err := json.Unmarshal(c.Body, &body); err != nil {
		t.Fatal(err)
	}
	var got sentRuntime
	if err := json.Unmarshal(body.Runtime, &got); err != nil {
		t.Fatal(err)
	}
	return got, body.Runtime
}

// AC-host-runtime-facts-5
func TestTheCheckInCarriesTheRuntimeFactsFromTheSensor(t *testing.T) {
	paris := time.FixedZone("CET", 3600)
	runner := &fakeSensor{
		sockets: []sensor.Socket{
			socket(inventory.TCP, "0.0.0.0", 22, 812, sshdPath),
			socket(inventory.TCP, "127.0.0.1", 5432, 1200, "/usr/lib/postgresql/16/bin/postgres"),
			socket(inventory.TCP, "::", 443, 900, nginx),
		},
		runs: []sensor.Run{
			{Executable: onHost(cronPath)[0], LastSeen: sensorStart.Add(-time.Hour)},
			{Executable: onHost(shellPath)[0], LastSeen: sensorStart.Add(500 * time.Millisecond).In(paris)},
		},
	}

	h := sensorHarness(t, ubuntuRoot(t), runner)

	checkin := h.api.callsTo(client.CheckinPath)[0]
	if keys := runtimeKeys(t, checkin); !reflect.DeepEqual(keys, []string{"executable_count", "executables", "listening", "mapping_iterator", "sensor"}) {
		t.Fatalf("runtime keys %q", keys)
	}
	got, raw := runtimeSent(t, checkin)
	wantPorts := []client.ListeningPort{
		{Protocol: "tcp", Family: "ipv6", Address: "::", Port: 443, Executable: nginx, MountNS: hostMountNS},
		{Protocol: "tcp", Family: "ipv4", Address: "0.0.0.0", Port: 22, Executable: sshdPath, MountNS: hostMountNS},
	}
	if !reflect.DeepEqual(got.Listening, wantPorts) {
		t.Errorf("listening %+v\nwant %+v", got.Listening, wantPorts)
	}
	if got.ExecutableCount != 2 || len(got.Executables) != 2 || got.Executables[0].Path != shellPath || got.Executables[1].Path != cronPath {
		t.Errorf("executables %+v (count %d), want bash then cron, newest first", got.Executables, got.ExecutableCount)
	}
	if !strings.Contains(string(raw), `"last_seen":"2026-12-06T12:00:00Z"`) || got.Executables[0].MountNS != hostMountNS {
		t.Errorf("the last run time is not UTC whole seconds: %s", raw)
	}
	if got.Sensor != (client.SensorCounters{DroppedEvents: 2, EvictedExecutables: 1, CappedExecutables: 4}) {
		t.Errorf("sensor counters %+v", got.Sensor)
	}
}

// AC-host-runtime-facts-5
func TestWithoutTheSocketProgramListeningComesFromProcfs(t *testing.T) {
	runner := &fakeSensor{socketsErr: sensor.ErrSocketsNotStarted}

	h := sensorHarness(t, procNetRoot(t, allProcNet()), runner)

	got, _ := runtimeSent(t, h.api.callsTo(client.CheckinPath)[0])
	want := []client.ListeningPort{
		{Protocol: "tcp", Family: "ipv4", Address: "0.0.0.0", Port: 22},
		{Protocol: "tcp", Family: "ipv6", Address: "::", Port: 443},
		{Protocol: "udp", Family: "ipv4", Address: "0.0.0.0", Port: 68},
		{Protocol: "udp", Family: "ipv6", Address: "::", Port: 5353},
	}
	if !reflect.DeepEqual(got.Listening, want) {
		t.Errorf("listening %+v\nwant %+v", got.Listening, want)
	}
	if got.ExecutableCount != 1 {
		t.Errorf("executable count %d, want the sensor's 1", got.ExecutableCount)
	}
}

func bigFacts(listening int, executables int) client.RuntimeFacts {
	facts := client.RuntimeFacts{Sensor: &client.SensorCounters{DroppedEvents: 9}}
	for i := range listening {
		facts.Listening = append(facts.Listening, client.ListeningPort{
			Protocol: "tcp", Family: "ipv4", Address: "0.0.0.0", Port: 1000 + i,
			Executable: "/opt/" + strings.Repeat("a", 150) + fmt.Sprintf("/server-%04d", i), MountNS: hostMountNS,
		})
	}
	for i := range executables {
		facts.Executables = append(facts.Executables, client.RecentExecutable{
			Path:     "/opt/" + strings.Repeat("b", 180) + fmt.Sprintf("/tool-%05d", i),
			MountNS:  hostMountNS,
			LastSeen: sensorStart.Add(time.Duration(i) * time.Second),
		})
	}
	return facts
}

func hugeIdentity() *inventory.Identity {
	return &inventory.Identity{
		Document:  strings.Repeat("<", inventory.MaxIdentityDocument),
		Signature: strings.Repeat("&", inventory.MaxIdentitySignature),
	}
}

func fitted(t *testing.T, checkin client.Checkin) ([]byte, sentRuntime, []byte) {
	t.Helper()
	body, err := json.Marshal(checkin)
	if err != nil {
		t.Fatal(err)
	}
	runtime, err := json.Marshal(checkin.Runtime)
	if err != nil {
		t.Fatal(err)
	}
	var got sentRuntime
	if err := json.Unmarshal(runtime, &got); err != nil {
		t.Fatal(err)
	}
	return body, got, runtime
}

// AC-host-runtime-facts-6
func TestTheRuntimeFactsAreCutToTheBudgetListeningFirst(t *testing.T) {
	facts := bigFacts(30, sensor.MaxExecutables)
	base := client.Checkin{AgentVersion: strings.Repeat("9", 64), Features: sensor.Features{Reason: strings.Repeat("<", 255)},
		Identity: hugeIdentity()}

	body, got, runtime := fitted(t, client.FitCheckin(base, facts))

	if client.CheckinBytes != 64<<10 || len(body) > client.CheckinBytes {
		t.Fatalf("the check-in is %d bytes, over the %d byte cap", len(body), client.CheckinBytes)
	}
	if client.RuntimeBytes != 48<<10 || len(runtime) > client.RuntimeBytes {
		t.Fatalf("runtime is %d bytes, over %d", len(runtime), client.RuntimeBytes)
	}
	if !got.Truncated || len(got.Listening) != 30 || got.ExecutableCount != sensor.MaxExecutables {
		t.Fatalf("truncated %v, %d ports, count %d", got.Truncated, len(got.Listening), got.ExecutableCount)
	}
	if len(got.Executables) == 0 || len(got.Executables) >= sensor.MaxExecutables {
		t.Fatalf("%d executables kept, want a cut list", len(got.Executables))
	}
	for i, executable := range got.Executables {
		if want := facts.Executables[sensor.MaxExecutables-1-i].Path; executable.Path != want {
			t.Fatalf("executable %d is %s, want the newest first (%s)", i, executable.Path, want)
		}
	}
}

// AC-host-runtime-facts-6
func TestListeningPortsCanFillTheBudget(t *testing.T) {
	facts := bigFacts(inventory.MaxListeners+40, 10)

	body, got, runtime := fitted(t, client.FitCheckin(client.Checkin{Identity: hugeIdentity()}, facts))

	if len(body) > client.CheckinBytes || len(runtime) > client.RuntimeBytes {
		t.Fatalf("check-in %d bytes, runtime %d bytes", len(body), len(runtime))
	}
	if !got.Truncated || len(got.Executables) != 0 || got.ExecutableCount != 10 || len(got.Listening) == 0 {
		t.Errorf("truncated %v, %d ports, %d executables of %d", got.Truncated, len(got.Listening), len(got.Executables),
			got.ExecutableCount)
	}
	for i, port := range got.Listening {
		if port.Port != 1000+i {
			t.Fatalf("port %d is %d, want the sorted prefix", i, port.Port)
		}
	}
}

// AC-host-runtime-facts-6
func TestNoMoreThanTheCapOfListeningPortsIsSent(t *testing.T) {
	facts := client.RuntimeFacts{}
	for i := range inventory.MaxListeners + 5 {
		facts.Listening = append(facts.Listening, client.ListeningPort{Protocol: "udp", Family: "ipv4", Address: "0.0.0.0", Port: 1 + i})
	}

	_, got, _ := fitted(t, client.FitCheckin(client.Checkin{}, facts))

	if len(got.Listening) != inventory.MaxListeners || !got.Truncated {
		t.Errorf("%d ports, truncated %v, want the cap and truncated", len(got.Listening), got.Truncated)
	}
}

// AC-host-runtime-facts-6
func TestFactsThatFitAreSentWholeAndSorted(t *testing.T) {
	facts := bigFacts(3, 5)
	slices.Reverse(facts.Listening)

	_, got, runtime := fitted(t, client.FitCheckin(client.Checkin{}, facts))

	if got.Truncated || bytes.Contains(runtime, []byte("truncated")) {
		t.Errorf("a runtime that fits says truncated: %s", runtime)
	}
	if len(got.Listening) != 3 || got.Listening[0].Port != 1000 || len(got.Executables) != 5 || got.ExecutableCount != 5 {
		t.Errorf("got %+v", got)
	}
}

// AC-host-runtime-facts-6
func TestTheSameFactsAlwaysGiveTheSameBody(t *testing.T) {
	facts := bigFacts(40, 2000)
	shuffled := bigFacts(40, 2000)
	random := rand.New(rand.NewPCG(1, 2))
	random.Shuffle(len(shuffled.Listening), func(i, j int) {
		shuffled.Listening[i], shuffled.Listening[j] = shuffled.Listening[j], shuffled.Listening[i]
	})
	random.Shuffle(len(shuffled.Executables), func(i, j int) {
		shuffled.Executables[i], shuffled.Executables[j] = shuffled.Executables[j], shuffled.Executables[i]
	})

	first, _, _ := fitted(t, client.FitCheckin(client.Checkin{}, facts))
	second, _, _ := fitted(t, client.FitCheckin(client.Checkin{}, shuffled))

	if !bytes.Equal(first, second) {
		t.Error("the same facts in another order gave another check-in")
	}
}

// AC-host-runtime-facts-6
func TestTheAgentSendsACheckInWithinTheCap(t *testing.T) {
	runner := &fakeSensor{socketsErr: sensor.ErrSocketsNotStarted}
	for i := range sensor.MaxExecutables {
		path := "/opt/" + strings.Repeat("c", 200) + fmt.Sprintf("/tool-%05d", i)
		runner.runs = append(runner.runs, sensor.Run{Executable: onHost(path)[0], LastSeen: sensorStart.Add(time.Duration(i) * time.Second)})
	}

	h := sensorHarness(t, ubuntuRoot(t), runner)

	checkin := h.api.callsTo(client.CheckinPath)[0]
	got, _ := runtimeSent(t, checkin)
	if len(checkin.Body) > client.CheckinBytes || !got.Truncated || got.ExecutableCount != sensor.MaxExecutables {
		t.Errorf("check-in %d bytes, truncated %v, count %d", len(checkin.Body), got.Truncated, got.ExecutableCount)
	}
}
