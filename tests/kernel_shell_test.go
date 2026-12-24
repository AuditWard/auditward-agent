//go:build kerneltest

package tests

import (
	"context"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/AuditWard/auditward-agent/internal/rules"
	"github.com/AuditWard/auditward-agent/internal/sensor"
)

// startServiceDetector loads the exec program and the socket iterator, with the rules reading the iterator for
// listeners, as the agent wires them.
func startServiceDetector(t *testing.T) *hitLog {
	t.Helper()
	sockets := startSockets(t)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	hits := &hitLog{}
	detector := rules.NewDetector("/proc", 0, time.Now, rules.SystemUsers(), hits.report)
	detector.Listening = sockets.Listening
	detector.HostMountNS = sockets.HostMountNS
	go detector.Run(ctx, quietLog())
	runner := &sensor.Exec{Log: quietLog(), Now: time.Now, Seen: sensor.NewExecutables(), Observe: detector.Observe}
	if err := runner.Start(ctx); err != nil {
		t.Fatalf("loading the exec program: %v", err)
	}
	return hits
}

// shellCopy copies /bin/sh to a file named sh outside the temp folders, so exec_from_temp stays out of the test.
func shellCopy(t *testing.T) string {
	t.Helper()
	if err := os.MkdirAll("/opt", 0o755); err != nil {
		t.Fatal(err)
	}
	dir, err := os.MkdirTemp("/opt", "auditward-shell-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	original, err := os.ReadFile("/bin/sh")
	if err != nil {
		t.Fatal(err)
	}
	shell := filepath.Join(dir, "sh")
	if err := os.WriteFile(shell, original, 0o755); err != nil {
		t.Fatal(err)
	}
	return shell
}

// sleepingShell runs the shell on a command that keeps it running, since a last command would replace it.
func sleepingShell(t *testing.T, shell string) *exec.Cmd {
	t.Helper()
	sleep, err := filepath.EvalSymlinks("/usr/bin/sleep")
	if err != nil {
		t.Fatal(err)
	}
	return exec.Command(shell, "-c", sleep+" 30; exit 0")
}

func checkServiceHit(t *testing.T, hits *hitLog, pid uint32, shell string) rules.Hit {
	t.Helper()
	hit, ok := hits.waitFor(func(h rules.Hit) bool { return h.Rule == rules.NetworkServiceShell && h.Chain[0].PID == pid })
	if !ok {
		t.Fatalf("no network_service_shell hit for %s (pid %d): %+v", shell, pid, hits.all())
	}
	root := rules.SystemUsers()(0)
	self, err := os.Readlink("/proc/self/exe")
	if err != nil {
		t.Fatal(err)
	}
	if hit.Count != 1 || len(hit.Chain) < 2 {
		t.Fatalf("hit %+v, want a count of 1 and a parent", hit)
	}
	if want := (rules.Step{PID: pid, Executable: shell, User: root}); hit.Chain[0] != want {
		t.Errorf("first step %+v, want %+v", hit.Chain[0], want)
	}
	if want := (rules.Step{PID: uint32(os.Getpid()), Executable: self, User: root}); hit.Chain[1] != want {
		t.Errorf("second step %+v, want the test process %+v", hit.Chain[1], want)
	}
	return hit
}

// AC-agent-service-shell-rule-7
func TestKernelNetworkServiceShellFiresUnderAListener(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	hits := startServiceDetector(t)
	shell := shellCopy(t)

	pid := startKept(t, sleepingShell(t, shell))

	checkServiceHit(t, hits, pid, shell)
}

// AC-agent-service-shell-rule-7
func TestKernelNetworkServiceShellFiresOnAReverseShell(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	accepted := make(chan net.Conn, 1)
	go func() {
		if conn, err := listener.Accept(); err == nil {
			accepted <- conn
		}
	}()
	conn, err := net.Dial("tcp4", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	select {
	case server := <-accepted:
		defer server.Close()
	case <-time.After(eventTimeout):
		t.Fatal("the local listener never accepted the connection")
	}
	socket, err := conn.(*net.TCPConn).File()
	if err != nil {
		t.Fatal(err)
	}
	defer socket.Close()
	hits := startServiceDetector(t)
	shell := shellCopy(t)
	command := sleepingShell(t, shell)
	command.Stdin, command.Stdout = socket, socket

	pid := startKept(t, command)

	hit := checkServiceHit(t, hits, pid, shell)
	address := listener.Addr().(*net.TCPAddr)
	if want := (&rules.Remote{IP: "127.0.0.1", Port: uint16(address.Port)}); hit.Remote == nil || *hit.Remote != *want {
		t.Errorf("remote %+v, want the listener %+v", hit.Remote, want)
	}
}
