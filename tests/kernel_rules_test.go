//go:build kerneltest

package tests

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/AuditWard/auditward-agent/internal/rules"
	"github.com/AuditWard/auditward-agent/internal/sensor"
)

// startDetector loads the exec program with the rules on its events. The test process stands in for the agent's
// parent check with Self 0, since it is the parent of every program it runs.
func startDetector(t *testing.T) *hitLog {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	hits := &hitLog{}
	detector := rules.NewDetector("/proc", 0, time.Now, rules.SystemUsers(), hits.report)
	go detector.Run(ctx, quietLog())
	runner := &sensor.Exec{Log: quietLog(), Now: time.Now, Seen: sensor.NewExecutables(), Observe: detector.Observe}
	if err := runner.Start(ctx); err != nil {
		t.Fatalf("loading the exec program: %v", err)
	}
	return hits
}

func (h *hitLog) waitFor(match func(rules.Hit) bool) (rules.Hit, bool) {
	for range int(eventTimeout / (100 * time.Millisecond)) {
		if index := slices.IndexFunc(h.all(), match); index >= 0 {
			return h.all()[index], true
		}
		time.Sleep(100 * time.Millisecond)
	}
	return rules.Hit{}, false
}

// AC-agent-temp-exec-rule-11
func TestKernelExecFromTempFiresWithTheChain(t *testing.T) {
	hits := startDetector(t)
	tempDir, err := os.MkdirTemp("/tmp", "auditward-rule-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(tempDir) })
	inTemp := filepath.Join(tempDir, "auditward-dropped")
	copyTrue(t, inTemp)
	if err := os.MkdirAll("/opt", 0o755); err != nil {
		t.Fatal(err)
	}
	optDir, err := os.MkdirTemp("/opt", "auditward-rule-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(optDir) })
	deletedPath := filepath.Join(optDir, "auditward-unlinked")
	copyTrue(t, deletedPath)
	unlinked, err := os.Open(deletedPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { unlinked.Close() })
	if err := os.Remove(deletedPath); err != nil {
		t.Fatal(err)
	}
	memfd := newMemfd(t, "auditward-rule-payload")
	root := rules.SystemUsers()(0)
	self, err := os.Readlink("/proc/self/exe")
	if err != nil {
		t.Fatal(err)
	}

	commands := map[string]*exec.Cmd{inTemp: exec.Command(inTemp), deletedPath: exec.Command("/proc/self/fd/3"), "/memfd:auditward-rule-payload": exec.Command("/proc/self/fd/3")}
	commands[deletedPath].ExtraFiles = []*os.File{unlinked}
	commands["/memfd:auditward-rule-payload"].ExtraFiles = []*os.File{memfd}
	pids := map[string]uint32{}
	for path, command := range commands {
		if err := command.Run(); err != nil {
			t.Fatalf("running %s: %v", path, err)
		}
		pids[path] = uint32(command.Process.Pid)
	}

	for path, pid := range pids {
		hit, ok := hits.waitFor(func(h rules.Hit) bool { return h.Chain[0].PID == pid })
		if !ok {
			t.Errorf("no hit for %s (pid %d): %+v", path, pid, hits.all())
			continue
		}
		if hit.Rule != rules.ExecFromTemp || hit.Count != 1 || len(hit.Chain) < 2 {
			t.Errorf("hit %+v, want exec_from_temp with a count of 1 and a parent", hit)
			continue
		}
		if want := (rules.Step{PID: pid, Executable: path, User: root}); hit.Chain[0] != want {
			t.Errorf("first step %+v, want %+v", hit.Chain[0], want)
		}
		if want := (rules.Step{PID: uint32(os.Getpid()), Executable: self, User: root}); hit.Chain[1] != want {
			t.Errorf("second step %+v, want the test process %+v", hit.Chain[1], want)
		}
	}
}

// AC-agent-temp-exec-rule-3
func TestKernelExecFromTempSeesAPathTooDeepForTheProgram(t *testing.T) {
	hits := startDetector(t)
	tempDir, err := os.MkdirTemp("/tmp", "auditward-deep-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(tempDir) })
	binary := tempDir
	for range sensor.MaxWalk + 5 {
		binary = filepath.Join(binary, "d")
	}
	binary = filepath.Join(binary, "auditward-deep")
	original, err := os.ReadFile("/usr/bin/sleep")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(binary), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(binary, original, 0o755); err != nil {
		t.Fatal(err)
	}
	// The program keeps running until the hit arrives, so the agent can read its path from /proc on any kernel.
	command := exec.Command(binary, "30")
	if err := command.Start(); err != nil {
		t.Fatalf("running %s: %v", binary, err)
	}
	t.Cleanup(func() {
		_ = command.Process.Kill()
		_ = command.Wait()
	})

	pid := uint32(command.Process.Pid)
	hit, ok := hits.waitFor(func(h rules.Hit) bool { return h.Chain[0].PID == pid })
	if !ok {
		t.Fatalf("no hit for the deep binary (pid %d): %+v", pid, hits.all())
	}
	if hit.Rule != rules.ExecFromTemp || !strings.HasPrefix(hit.Chain[0].Executable, "/tmp/auditward-deep-") {
		t.Errorf("hit %+v, want exec_from_temp naming a path under /tmp", hit)
	}
}
