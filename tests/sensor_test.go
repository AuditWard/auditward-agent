package tests

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"unicode/utf8"

	"github.com/AuditWard/auditward-agent/internal/client"
	"github.com/AuditWard/auditward-agent/internal/sensor"
	"github.com/cilium/ebpf"
)

type fakeKernel struct {
	btf     error
	ringbuf error
	probes  int
}

func (k *fakeKernel) BTF() error {
	k.probes++
	return k.btf
}

func (k *fakeKernel) Ringbuf() error {
	return k.ringbuf
}

// AC-agent-ebpf-probe-1
func TestProbeReportsBothFeaturesAndThatThisVersionRunsNoPrograms(t *testing.T) {
	got, err := sensor.Probe(&fakeKernel{})

	want := sensor.Features{BTF: true, Ringbuf: true, Reason: sensor.NoProgramsReason}
	if got != want || err != nil {
		t.Errorf("features %+v (error %v), want %+v", got, err, want)
	}
}

// AC-agent-ebpf-probe-2
func TestProbeNamesTheMissingFeature(t *testing.T) {
	missingMap := fmt.Errorf("create ring buffer map: %w", sensor.ErrMissing)
	denied := fmt.Errorf("create ring buffer map: %w", syscall.EPERM)
	cases := []struct {
		name   string
		kernel *fakeKernel
		want   sensor.Features
	}{
		{"no-btf", &fakeKernel{btf: sensor.ErrMissing}, sensor.Features{Ringbuf: true, Reason: sensor.NoBTFReason}},
		{"no-ringbuf", &fakeKernel{ringbuf: missingMap}, sensor.Features{BTF: true, Reason: sensor.NoRingbufReason}},
		{"no-permission", &fakeKernel{ringbuf: denied}, sensor.Features{BTF: true, Reason: sensor.NoPermissionReason}},
		{
			"neither",
			&fakeKernel{btf: sensor.ErrMissing, ringbuf: missingMap},
			sensor.Features{Reason: sensor.NoBTFReason + " " + sensor.NoRingbufReason},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got, err := sensor.Probe(tc.kernel); got != tc.want || err != nil {
				t.Errorf("features %+v (error %v), want %+v", got, err, tc.want)
			}
		})
	}
}

// AC-agent-ebpf-probe-2
func TestThePermissionReasonNamesTheCapabilitiesForOldAndNewKernels(t *testing.T) {
	for _, capability := range []string{"CAP_BPF", "CAP_PERFMON", "CAP_SYS_ADMIN"} {
		if !strings.Contains(sensor.NoPermissionReason, capability) {
			t.Errorf("permission reason %q does not name %s", sensor.NoPermissionReason, capability)
		}
	}
}

// AC-agent-ebpf-probe-2
func TestAnUnexpectedProbeErrorSendsAPlainReasonAndReturnsTheRawError(t *testing.T) {
	raw := "bpf syscall: " + strings.Repeat("é", 400)

	got, err := sensor.Probe(&fakeKernel{ringbuf: errors.New(raw)})

	want := sensor.Features{BTF: true, Reason: sensor.ProbeFailedReason}
	if got != want {
		t.Errorf("features %+v, want %+v", got, want)
	}
	if err == nil || !strings.Contains(err.Error(), raw) {
		t.Errorf("error %v does not carry the raw probe error", err)
	}
	if count := utf8.RuneCountInString(sensor.ProbeFailedReason); count > sensor.MaxReasonLength {
		t.Errorf("reason is %d characters, want at most %d", count, sensor.MaxReasonLength)
	}
}

// AC-agent-ebpf-probe-2
func TestTheHostRingbufProbeMapsTheKernelsAnswer(t *testing.T) {
	root := t.TempDir()
	writeFile(t, filepath.Join(root, sensor.BTFPath), "BTF")
	unsupported := sensor.Host{Root: root, HaveRingbuf: func() error {
		return fmt.Errorf("detect support for RingBuf: %w", ebpf.ErrNotSupported)
	}}
	denied := sensor.Host{Root: root, HaveRingbuf: func() error {
		return fmt.Errorf("detect support for RingBuf: %w", syscall.EPERM)
	}}
	present := sensor.Host{Root: root, HaveRingbuf: func() error { return nil }}

	if err := unsupported.Ringbuf(); !errors.Is(err, sensor.ErrMissing) {
		t.Errorf("unsupported ring buffer: %v, want ErrMissing", err)
	}
	if got, _ := sensor.Probe(denied); got != (sensor.Features{BTF: true, Reason: sensor.NoPermissionReason}) {
		t.Errorf("denied ring buffer gives %+v", got)
	}
	all := sensor.Features{BTF: true, Ringbuf: true, Reason: sensor.NoProgramsReason}
	if got, err := sensor.Probe(present); got != all || err != nil {
		t.Errorf("present ring buffer gives %+v (error %v)", got, err)
	}
}

// AC-agent-ebpf-probe-3
func TestTheAgentLogsTheRawErrorOfAFailedProbe(t *testing.T) {
	h := enrolledHarness(t, ubuntuRoot(t), 1)
	h.agent.Kernel = &fakeKernel{ringbuf: errors.New("bpf syscall: unexpected answer 42")}
	h.api.on(client.CheckinPath, reply{Status: http.StatusOK, Body: checkinOK})
	h.api.on(client.InventoryPath, reply{Status: http.StatusCreated, Body: inventoryOK})

	if err := h.run(); !errors.Is(err, context.Canceled) {
		t.Fatalf("Run returned %v", err)
	}

	checkins := h.api.callsTo(client.CheckinPath)
	if len(checkins) != 1 {
		t.Fatalf("%d check-ins, want 1", len(checkins))
	}
	if got := featuresSent(t, checkins[0]); got.Reason != sensor.ProbeFailedReason {
		t.Errorf("check-in reason %q, want %q", got.Reason, sensor.ProbeFailedReason)
	}
	if !strings.Contains(h.logs.String(), "unexpected answer 42") {
		t.Errorf("the log does not hold the raw probe error: %s", h.logs.String())
	}
}

// AC-agent-ebpf-probe-2
func TestTheHostProbeFindsBTFOnlyWhenSysfsHasIt(t *testing.T) {
	root := t.TempDir()
	host := sensor.Host{Root: root}
	if err := host.BTF(); !errors.Is(err, sensor.ErrMissing) {
		t.Errorf("BTF without the file: %v, want ErrMissing", err)
	}

	writeFile(t, filepath.Join(root, sensor.BTFPath), "BTF")

	if err := host.BTF(); err != nil {
		t.Errorf("BTF with the file: %v", err)
	}
}

func featuresSent(t *testing.T, c call) sensor.Features {
	t.Helper()
	var body struct {
		Features sensor.Features `json:"features"`
	}
	if err := json.Unmarshal(c.Body, &body); err != nil {
		t.Fatalf("%s body: %v", c.Path, err)
	}
	return body.Features
}

// AC-agent-ebpf-probe-3
func TestTheAgentProbesOnceAndSendsTheFeaturesWithTheInventory(t *testing.T) {
	h := newHarness(t, ubuntuRoot(t), 2)
	kernel := &fakeKernel{btf: sensor.ErrMissing}
	h.agent.Kernel = kernel
	h.api.on(client.EnrollPath, reply{Status: http.StatusCreated, Body: enrollOK})
	h.api.on(client.CheckinPath, reply{Status: http.StatusOK, Body: checkinOK})
	h.api.on(client.InventoryPath, reply{Status: http.StatusCreated, Body: inventoryOK})

	err := h.run()

	if !errors.Is(err, context.Canceled) {
		t.Fatalf("Run returned %v", err)
	}
	if kernel.probes != 1 {
		t.Errorf("probed %d times, want once at start", kernel.probes)
	}
	want := sensor.Features{Ringbuf: true, Reason: sensor.NoBTFReason}
	enrolls := h.api.callsTo(client.EnrollPath)
	if len(enrolls) != 1 {
		t.Fatalf("%d enrollments, want 1", len(enrolls))
	}
	if got := featuresSent(t, enrolls[0]); got != want {
		t.Errorf("enrollment features %+v, want %+v", got, want)
	}
	checkins := h.api.callsTo(client.CheckinPath)
	if len(checkins) != 2 {
		t.Fatalf("%d check-ins, want 2", len(checkins))
	}
	for i, checkin := range checkins {
		if got := featuresSent(t, checkin); got != want {
			t.Errorf("check-in %d features %+v, want %+v", i, got, want)
		}
	}
	if uploads := h.api.callsTo(client.InventoryPath); len(uploads) != 1 {
		t.Errorf("%d inventory uploads, want 1 with detection off", len(uploads))
	}
}
