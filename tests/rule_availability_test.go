package tests

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"slices"
	"syscall"
	"testing"

	"github.com/AuditWard/auditward-agent/internal/client"
	"github.com/AuditWard/auditward-agent/internal/rules"
	"github.com/AuditWard/auditward-agent/internal/sensor"
	"github.com/cilium/ebpf"
)

const unavailableRulesKey = "unavailable_rules"

type sentUnavailable struct {
	Rule   string `json:"rule"`
	Reason string `json:"reason"`
}

func (s *fakeSensor) Refused() map[sensor.Optional]string {
	return s.refused
}

func unavailableSent(t *testing.T, c call) ([]sentUnavailable, bool) {
	t.Helper()
	var body struct {
		Runtime map[string]json.RawMessage `json:"runtime"`
	}
	if err := json.Unmarshal(c.Body, &body); err != nil {
		t.Fatal(err)
	}
	raw, ok := body.Runtime[unavailableRulesKey]
	if !ok {
		return nil, false
	}
	var got []sentUnavailable
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	return got, true
}

// AC-host-rule-availability-1
func TestRefusalReasonTellsAnUnsupportedKernelFromAnyOtherRefusal(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want string
	}{
		{"not-supported", fmt.Errorf("create raw tracepoint: %w", ebpf.ErrNotSupported), sensor.UnsupportedKernel},
		{"denied", fmt.Errorf("load program handle_file_open: %w", syscall.EPERM), sensor.KernelRefused},
		{"verifier", errors.New("load program handle_rename: invalid argument"), sensor.KernelRefused},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := sensor.RefusalReason(tc.err); got != tc.want {
				t.Errorf("RefusalReason(%v) = %q, want %q", tc.err, got, tc.want)
			}
		})
	}
}

// AC-host-rule-availability-1
func TestTheCheckinListsTheRulesWhoseProgramsTheKernelRefused(t *testing.T) {
	runner := &fakeSensor{refused: map[sensor.Optional]string{
		sensor.FileWritePrograms: sensor.UnsupportedKernel,
		sensor.SocketIterator:    sensor.KernelRefused,
	}}

	h := capableHarness(t, &fakeKernel{}, runner)

	got, ok := unavailableSent(t, h.api.callsTo(client.CheckinPath)[0])
	want := []sentUnavailable{
		{Rule: rules.UnexpectedListener, Reason: sensor.KernelRefused},
		{Rule: rules.CredentialFileWrite, Reason: sensor.UnsupportedKernel},
	}
	if !ok || !reflect.DeepEqual(got, want) {
		t.Errorf("unavailable rules %+v (sent %v), want %+v", got, ok, want)
	}
}

// AC-host-rule-availability-1
func TestOneRefusedProgramListsOnlyItsRule(t *testing.T) {
	runner := &fakeSensor{refused: map[sensor.Optional]string{sensor.FileWritePrograms: sensor.KernelRefused}}

	h := capableHarness(t, &fakeKernel{}, runner)

	got, _ := unavailableSent(t, h.api.callsTo(client.CheckinPath)[0])
	want := []sentUnavailable{{Rule: rules.CredentialFileWrite, Reason: sensor.KernelRefused}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("unavailable rules %+v, want %+v", got, want)
	}
}

// AC-host-rule-availability-1
func TestTheCheckinLeavesTheListOutWhenEveryProgramLoaded(t *testing.T) {
	h := capableHarness(t, &fakeKernel{}, &fakeSensor{})

	checkin := h.api.callsTo(client.CheckinPath)[0]
	if got, ok := unavailableSent(t, checkin); ok {
		t.Errorf("unavailable rules %+v, want the key left out", got)
	}
	if slices.Contains(runtimeKeys(t, checkin), unavailableRulesKey) {
		t.Error("runtime carries unavailable_rules with every program loaded")
	}
}

// AC-host-rule-availability-1
func TestTheCheckinLeavesTheListOutWhenTheSensorDoesNotRun(t *testing.T) {
	runner := &fakeSensor{
		err:     errors.New("load program handle_exec: verifier said no"),
		refused: map[sensor.Optional]string{sensor.FileWritePrograms: sensor.KernelRefused},
	}

	h := capableHarness(t, &fakeKernel{}, runner)

	if got, ok := unavailableSent(t, h.api.callsTo(client.CheckinPath)[0]); ok {
		t.Errorf("unavailable rules %+v without the sensor, want the key left out", got)
	}
}

// AC-host-rule-availability-1
func TestFitCheckinKeepsTheUnavailableRulesWithTheSensorFacts(t *testing.T) {
	unavailable := []client.UnavailableRule{{Rule: rules.CredentialFileWrite, Reason: sensor.UnsupportedKernel}}
	facts := client.RuntimeFacts{Sensor: &client.SensorCounters{}, Unavailable: unavailable}

	fitted := client.FitCheckin(client.Checkin{AgentVersion: "0.2.0"}, facts)

	if got := fitted.Runtime[unavailableRulesKey]; !reflect.DeepEqual(got, unavailable) {
		t.Errorf("runtime unavailable_rules %#v, want %#v", got, unavailable)
	}
	without := client.FitCheckin(client.Checkin{AgentVersion: "0.2.0"}, client.RuntimeFacts{Unavailable: unavailable})
	if _, ok := without.Runtime[unavailableRulesKey]; ok {
		t.Error("unavailable_rules sent without the sensor facts")
	}
}

// AC-host-rule-availability-2
func TestARuleTurnedOffByTheServerIsNotReportedUnavailable(t *testing.T) {
	h := enrolledHarness(t, ubuntuRoot(t), 2)
	h.agent.Kernel = &fakeKernel{}
	runner := &fakeSensor{}
	h.agent.Sensor = runner
	h.agent.DropCapabilities = runner.drop
	h.api.on(client.CheckinPath, checkinWith(`["credential_file_write","unexpected_listener"]`))
	h.api.on(client.InventoryPath, reply{Status: http.StatusCreated, Body: inventoryOK})

	_ = h.run()

	checkins := h.api.callsTo(client.CheckinPath)
	if len(checkins) < 2 {
		t.Fatalf("%d check-ins, want 2", len(checkins))
	}
	for index, checkin := range checkins {
		if got, ok := unavailableSent(t, checkin); ok {
			t.Errorf("check-in %d lists unavailable rules %+v after the server turned them off", index, got)
		}
	}
}
