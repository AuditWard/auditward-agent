//go:build kerneltest

package tests

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/AuditWard/auditward-agent/internal/rules"
)

// startKept runs a command and keeps it running until the test ends, so the agent can read /proc on any kernel.
func startKept(t *testing.T, command *exec.Cmd) uint32 {
	t.Helper()
	if err := command.Start(); err != nil {
		t.Fatalf("running %s: %v", command.Path, err)
	}
	t.Cleanup(func() {
		_ = command.Process.Kill()
		_ = command.Wait()
	})
	return uint32(command.Process.Pid)
}

// AC-agent-miner-rule-5
func TestKernelCryptoMinerFiresOnANameAndOnAPoolAddress(t *testing.T) {
	hits := startDetector(t)
	if err := os.MkdirAll("/opt", 0o755); err != nil {
		t.Fatal(err)
	}
	optDir, err := os.MkdirTemp("/opt", "auditward-miner-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(optDir) })
	named := filepath.Join(optDir, "xmrig")
	original, err := os.ReadFile("/usr/bin/sleep")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(named, original, 0o755); err != nil {
		t.Fatal(err)
	}
	sleep, err := filepath.EvalSymlinks("/usr/bin/sleep")
	if err != nil {
		t.Fatal(err)
	}
	flagged := exec.Command(sleep, "30")
	flagged.Args[0] = "stratum+tcp://pool.example.com:3333"
	pids := map[string]uint32{named: startKept(t, exec.Command(named, "30")), sleep: startKept(t, flagged)}
	root := rules.SystemUsers()(0)
	self, err := os.Readlink("/proc/self/exe")
	if err != nil {
		t.Fatal(err)
	}

	for path, pid := range pids {
		hit, ok := hits.waitFor(func(h rules.Hit) bool { return h.Rule == rules.CryptoMiner && h.Chain[0].PID == pid })
		if !ok {
			t.Errorf("no crypto_miner hit for %s (pid %d): %+v", path, pid, hits.all())
			continue
		}
		if hit.Count != 1 || len(hit.Chain) < 2 {
			t.Errorf("hit %+v, want a count of 1 and a parent", hit)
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
