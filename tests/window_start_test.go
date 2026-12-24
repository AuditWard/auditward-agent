package tests

import (
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"testing"
	"time"

	"github.com/AuditWard/auditward-agent/internal/client"
	"github.com/AuditWard/auditward-agent/internal/sensor"
)

const windowSecondsKey = "window_seconds"

func sentWindow(t *testing.T, runtime []byte) (json.RawMessage, bool) {
	t.Helper()
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(runtime, &fields); err != nil {
		t.Fatal(err)
	}
	raw, ok := fields[windowSecondsKey]
	return raw, ok
}

func sentRuntimeBody(t *testing.T, c call) []byte {
	t.Helper()
	var body struct {
		Runtime json.RawMessage `json:"runtime"`
	}
	if err := json.Unmarshal(c.Body, &body); err != nil {
		t.Fatal(err)
	}
	return body.Runtime
}

// AC-host-window-start-1
func TestTheWindowStartsAtTheFirstFinishedScan(t *testing.T) {
	clk := &steppedClock{now: sensorStart}
	mappings := newMappings(clk)
	if started := mappings.WindowStartedAt(); !started.IsZero() {
		t.Fatalf("a mapping iterator that never scanned has a window from %v", started)
	}

	mappings.Record(mapped(execUID, libcPath))
	clk.now = sensorStart.Add(sensor.MappingInterval)
	mappings.Record(mapped(execUID, libsslPath))

	if started := mappings.WindowStartedAt(); !started.Equal(sensorStart) {
		t.Errorf("window started at %v, want the first scan's time %v", started, sensorStart)
	}
}

// AC-host-window-start-1
func TestAFailedScanStartsNoWindow(t *testing.T) {
	mappings := newMappings(&steppedClock{now: sensorStart})

	if err := mappings.Scan(); err == nil {
		t.Fatal("a scan before Start succeeded")
	}

	if started := mappings.WindowStartedAt(); !started.IsZero() {
		t.Errorf("a failed scan started a window at %v", started)
	}
}

// AC-host-window-start-1
func TestABrokenScanStartsNoWindowAndTheNextWholeScanDoes(t *testing.T) {
	clk := &steppedClock{now: sensorStart}
	mappings := newMappings(clk)
	whole := mappingRecord(t, hostMapping(10, 0, 1), libcPath)
	broken := mappingRecord(t, hostMapping(11, 0, 2), libsslPath)

	if err := mappings.Ingest(streamOf(whole, broken[:len(broken)-3])); !errors.Is(err, sensor.ErrShortRecord) {
		t.Fatalf("error %v, want a short record", err)
	}
	if started := mappings.WindowStartedAt(); !started.IsZero() {
		t.Fatalf("a scan cut by a broken record started a window at %v", started)
	}
	clk.now = sensorStart.Add(sensor.MappingInterval)
	if err := mappings.Ingest(streamOf(whole, broken)); err != nil {
		t.Fatal(err)
	}

	if started := mappings.WindowStartedAt(); !started.Equal(clk.now) {
		t.Errorf("window started at %v, want the first whole scan's time %v", started, clk.now)
	}
}

// AC-host-window-start-1
func TestAMappingIteratorThatNeverLoadedHasNoWindow(t *testing.T) {
	clk := &steppedClock{now: sensorStart}
	mappings := newMappings(clk)
	runtime := &sensor.Runtime{Log: quietLog(), Exec: newExec(clk), Sockets: &sensor.Sockets{}, Mappings: mappings}

	mappings.Record(mapped(execUID, libcPath))

	if started := runtime.WindowStartedAt(); !started.IsZero() {
		t.Errorf("the runtime has a window from %v although the mapping iterator never loaded", started)
	}
}

// AC-host-window-start-1
func TestTheCheckInCarriesTheWindowAgeInWholeSeconds(t *testing.T) {
	age := 8*24*time.Hour + 90*time.Second + 900*time.Millisecond
	runner := &fakeSensor{hostNS: hostMountNS, mapping: true, window: start.Add(-age)}

	h := sensorHarness(t, ubuntuRoot(t), runner)

	got, ok := sentWindow(t, sentRuntimeBody(t, h.api.callsTo(client.CheckinPath)[0]))
	if want := "691290"; !ok || string(got) != want {
		t.Errorf("window_seconds %s (sent %v), want %s", got, ok, want)
	}
}

// AC-host-window-start-1
func TestNoWindowIsSentBeforeAScanOrWithoutTheSensor(t *testing.T) {
	notScanned := sensorHarness(t, ubuntuRoot(t), &fakeSensor{hostNS: hostMountNS})
	withoutSensor := enrolledHarness(t, ubuntuRoot(t), 1)
	withoutSensor.api.on(client.CheckinPath, reply{Status: 200, Body: checkinOK})
	withoutSensor.api.on(client.InventoryPath, reply{Status: 201, Body: inventoryOK})
	if err := withoutSensor.run(); err == nil {
		t.Fatal("Run returned nil")
	}

	for name, h := range map[string]*harness{"no finished scan": notScanned, "no sensor": withoutSensor} {
		runtime := sentRuntimeBody(t, h.api.callsTo(client.CheckinPath)[0])
		if got, ok := sentWindow(t, runtime); ok {
			t.Errorf("%s: window_seconds %s sent", name, got)
		}
	}
}

// AC-host-window-start-1
func TestTheWindowAgeIsKeptWhenTheBudgetCutsTheLists(t *testing.T) {
	facts := realisticFacts(client.MaxUnloadedELFPackages + 30)
	facts.Window = 8 * 24 * time.Hour

	_, _, runtime := fitted(t, client.FitCheckin(client.Checkin{}, facts))

	got, ok := sentWindow(t, runtime)
	if want := "691200"; !ok || string(got) != want {
		t.Errorf("window_seconds %s (sent %v) in a cut runtime, want %s", got, ok, want)
	}
	var keys map[string]json.RawMessage
	if err := json.Unmarshal(runtime, &keys); err != nil {
		t.Fatal(err)
	}
	if _, cut := keys["truncated"]; !cut {
		t.Errorf("runtime keys %q, want a cut runtime", slices.Sorted(maps.Keys(keys)))
	}
}
