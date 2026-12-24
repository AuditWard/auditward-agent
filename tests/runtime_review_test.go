package tests

import (
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/AuditWard/auditward-agent/internal/client"
	"github.com/AuditWard/auditward-agent/internal/inventory"
	"github.com/AuditWard/auditward-agent/internal/sensor"
	"github.com/cilium/ebpf"
)

const (
	evidencePath = "/usr/local/bin/backdoor"
	containerNS  = 4026532500
)

func fillUser(seen *sensor.Executables, uid uint32, count int, from time.Time) {
	for i := range count {
		seen.RecordBy(onHost(toolPath(i))[0], uid, from.Add(time.Duration(i+1)*time.Second))
	}
}

// AC-host-runtime-facts-11
func TestAUserCannotFlushAnExecutableRootRanAfterThem(t *testing.T) {
	seen := sensor.NewExecutables()
	evidence := onHost(evidencePath)[0]
	seen.RecordBy(evidence, userUID, sensorStart)
	seen.RecordBy(evidence, 0, sensorStart.Add(time.Minute))

	fillUser(seen, userUID, sensor.MaxExecutablesPerUID+10, sensorStart.Add(time.Hour))

	if !slices.Contains(seen.Recent(sensorStart.Add(3*time.Hour)), evidence) {
		t.Error("the user flushed an executable root ran after them")
	}
}

// AC-host-runtime-facts-11
func TestAUserRerunningRootsExecutableCannotFlushIt(t *testing.T) {
	seen := sensor.NewExecutables()
	evidence := onHost(evidencePath)[0]
	seen.RecordBy(evidence, 0, sensorStart)
	seen.RecordBy(evidence, userUID, sensorStart.Add(time.Minute))

	fillUser(seen, userUID, sensor.MaxExecutablesPerUID+10, sensorStart.Add(time.Hour))

	if !slices.Contains(seen.Recent(sensorStart.Add(3*time.Hour)), evidence) {
		t.Error("the user flushed an executable root ran, by running it again")
	}
}

// AC-host-runtime-facts-11
func TestAnExecutableAnotherUserRanLastBelongsToThem(t *testing.T) {
	seen := sensor.NewExecutables()
	shared := onHost("/usr/bin/git")[0]
	seen.RecordBy(shared, userUID, sensorStart)
	seen.RecordBy(shared, otherUID, sensorStart.Add(time.Minute))

	fillUser(seen, userUID, sensor.MaxExecutablesPerUID+10, sensorStart.Add(time.Hour))

	if !slices.Contains(seen.Recent(sensorStart.Add(3*time.Hour)), shared) {
		t.Error("a user flushed an executable another user ran after them")
	}
}

// AC-host-runtime-facts-11
func TestAnExecutableMovedToAUserAtTheCapReplacesTheirOldest(t *testing.T) {
	seen := sensor.NewExecutables()
	shared := onHost("/usr/bin/git")[0]
	seen.RecordBy(shared, userUID, sensorStart)
	fillUser(seen, otherUID, sensor.MaxExecutablesPerUID, sensorStart)

	seen.RecordBy(shared, otherUID, sensorStart.Add(time.Hour))

	got := seen.Recent(sensorStart.Add(2 * time.Hour))
	if !slices.Contains(got, shared) || slices.Contains(got, onHost(toolPath(0))[0]) || seen.Capped() != 1 {
		t.Errorf("capped %d, shared kept %v, oldest kept %v", seen.Capped(), slices.Contains(got, shared),
			slices.Contains(got, onHost(toolPath(0))[0]))
	}
}

// AC-host-runtime-facts-12
func TestTheSocketObjectHoldsTheHostNamespaceIterator(t *testing.T) {
	spec, err := sensor.SocketsSpec()
	if err != nil {
		t.Fatal(err)
	}

	program, ok := spec.Programs[sensor.HostNamespaceProgram]
	if !ok || program.Type != ebpf.Tracing || program.AttachType != ebpf.AttachTraceIter || program.SectionName != "iter/task" {
		t.Errorf("host namespace program %+v, want a task iterator", program)
	}
}

// AC-host-runtime-facts-12
func TestAListenerWhoseProgramWasDeletedSaysSo(t *testing.T) {
	deleted := header(afInet, protoTCP, "0.0.0.0", 443, 900)
	deleted.Flags = sensor.FlagDeleted

	got, err := sensor.DecodeSockets(listenerRecord(t, deleted, nginx))

	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || !got[0].Deleted || got[0].Executable.Path != nginx {
		t.Fatalf("got %+v, want the path flagged deleted", got)
	}
	ports := client.SocketPorts(got)
	if len(ports) != 1 || !ports[0].Deleted || ports[0].Executable != nginx {
		t.Errorf("ports %+v, want the deleted flag carried", ports)
	}
}

// AC-host-runtime-facts-12
func TestTheSameProgramDeletedOrNotIsTwoPorts(t *testing.T) {
	live := socket(inventory.TCP, "0.0.0.0", 443, 900, nginx)
	gone := live
	gone.Deleted = true

	ports := client.SocketPorts([]sensor.Socket{gone, live})

	if len(ports) != 2 || ports[0].Deleted || !ports[1].Deleted {
		t.Errorf("ports %+v, want the live one and then the deleted one", ports)
	}
}

// AC-host-runtime-facts-12
func TestTheCheckInCarriesTheHostMountNamespaceAndDeletedPorts(t *testing.T) {
	gone := socket(inventory.TCP, "0.0.0.0", 443, 900, nginx)
	gone.Deleted = true
	inContainer := socket(inventory.TCP, "0.0.0.0", 8080, 901, nginx)
	inContainer.Executable.MountNS = containerNS
	runner := &fakeSensor{sockets: []sensor.Socket{gone, inContainer}, hostNS: hostMountNS}

	h := sensorHarness(t, ubuntuRoot(t), runner)

	checkin := h.api.callsTo(client.CheckinPath)[0]
	if keys := runtimeKeys(t, checkin); !slices.Contains(keys, "host_mount_ns") {
		t.Fatalf("runtime keys %q, want host_mount_ns", keys)
	}
	_, raw := runtimeSent(t, checkin)
	if !strings.Contains(string(raw), `"host_mount_ns":4026531840`) {
		t.Errorf("runtime %s, want the host mount namespace", raw)
	}
	got, _ := runtimeSent(t, checkin)
	want := []client.ListeningPort{
		{Protocol: "tcp", Family: "ipv4", Address: "0.0.0.0", Port: 443, Executable: nginx, MountNS: hostMountNS, Deleted: true},
		{Protocol: "tcp", Family: "ipv4", Address: "0.0.0.0", Port: 8080, Executable: nginx, MountNS: containerNS},
	}
	if !reflect.DeepEqual(got.Listening, want) {
		t.Errorf("listening %+v\nwant %+v", got.Listening, want)
	}
}

// AC-host-runtime-facts-12
func TestWithoutTheHostNamespaceTheKeyIsLeftOut(t *testing.T) {
	h := sensorHarness(t, ubuntuRoot(t), &fakeSensor{socketsErr: sensor.ErrSocketsNotStarted})

	if keys := runtimeKeys(t, h.api.callsTo(client.CheckinPath)[0]); slices.Contains(keys, "host_mount_ns") {
		t.Errorf("runtime keys %q, want no host_mount_ns", keys)
	}
}

// AC-host-runtime-facts-12
func TestTheHostNamespaceSurvivesTheBudget(t *testing.T) {
	facts := bigFacts(inventory.MaxListeners, sensor.MaxExecutables)
	facts.HostMountNS = hostMountNS

	_, _, runtime := fitted(t, client.FitCheckin(client.Checkin{Identity: hugeIdentity()}, facts))

	if !strings.Contains(string(runtime), `"host_mount_ns":4026531840`) {
		t.Error("the host mount namespace was cut")
	}
}
