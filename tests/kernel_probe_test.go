//go:build kerneltest

package tests

import (
	"os"
	"testing"

	"github.com/AuditWard/auditward-agent/internal/sensor"
)

// featuresEnv tells the probe test what the kernel matrix booted: present on a supported kernel, missing on the old one.
const featuresEnv = "AUDITWARD_KERNEL_FEATURES"

// AC-agent-kernel-matrix-4
func TestKernelProbeAnswersForThisKernel(t *testing.T) {
	want := map[string]sensor.Features{
		"present": {BTF: true, Ringbuf: true, Reason: sensor.NoProgramsReason},
		"missing": {Reason: sensor.NoBTFReason + " " + sensor.NoRingbufReason},
	}
	expected := os.Getenv(featuresEnv)
	if expected == "" {
		expected = "present"
	}
	wanted, ok := want[expected]
	if !ok {
		t.Fatalf("%s=%q, want present or missing", featuresEnv, expected)
	}

	found, err := sensor.Probe(sensor.Host{Root: "/", HaveRingbuf: sensor.HaveRingbuf})

	if err != nil {
		t.Errorf("the probe failed: %v", err)
	}
	if found != wanted {
		t.Errorf("probe found %+v, want %+v", found, wanted)
	}
}
