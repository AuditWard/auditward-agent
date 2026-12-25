package tests

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/AuditWard/auditward-agent/internal/client"
	"github.com/AuditWard/auditward-agent/internal/sensor"
)

func TestTheLogNamesNoReasonAgainstDetectionThatRuns(t *testing.T) {
	h := enrolledHarness(t, ubuntuRoot(t), 1)
	h.agent.Kernel = &fakeKernel{}
	h.agent.Sensor = &fakeSensor{}
	h.agent.Detections = client.NewDetections(h.agent.Client, quietLog(), time.Now, detectionsBackoff)
	h.api.on(client.CheckinPath, reply{Status: http.StatusOK, Body: checkinOK})
	h.api.on(client.InventoryPath, reply{Status: http.StatusCreated, Body: inventoryOK})

	if err := h.run(); !errors.Is(err, context.Canceled) {
		t.Fatalf("Run returned %v", err)
	}

	logs := h.logs.String()
	if !strings.Contains(logs, "Probed the kernel for eBPF features") || !strings.Contains(logs, "and runtime detection") {
		t.Fatalf("the log misses the probe or the start: %s", logs)
	}
	if strings.Contains(logs, sensor.NoProgramsReason) {
		t.Errorf("the log says detection is missing while it runs: %s", logs)
	}
}
