//go:build kerneltest

package tests

import (
	"bytes"
	"context"
	"log/slog"
	"testing"
	"time"

	"github.com/AuditWard/auditward-agent/internal/sensor"
)

// cilium/ebpf reports a missing attach target as not supported, as on a kernel without the hooked function; the kprobe
// fallback misses it too and the reason stays fentry's.
// AC-host-rule-availability-1 AC-arm64-credential-kprobe-3
func TestKernelAMissingFileWriteHookGivesTheUnsupportedKernelReason(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	var logs bytes.Buffer
	runner := &sensor.Exec{
		Log: slog.New(slog.NewTextHandler(&logs, nil)), Now: time.Now, Seen: sensor.NewExecutables(),
		FileOpenHook: missingHook,
	}
	if err := runner.Start(ctx); err != nil {
		t.Fatalf("the exec sensor did not start without its file write programs: %v", err)
	}

	if got := runner.FileWritesRefused(); got != sensor.UnsupportedKernel {
		t.Errorf("file write refusal %q, want %q", got, sensor.UnsupportedKernel)
	}
}

// AC-host-rule-availability-1 AC-arm64-credential-kprobe-1
func TestKernelLoadedFileWriteProgramsGiveNoRefusal(t *testing.T) {
	runner, _ := startSensor(t)
	requireFileWrites(t, runner)

	if got := runner.FileWritesRefused(); got != "" {
		t.Errorf("file write refusal %q with the programs loaded, want none", got)
	}
}
