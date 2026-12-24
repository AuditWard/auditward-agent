package tests

import (
	"bufio"
	"crypto/tls"
	"encoding/binary"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/AuditWard/auditward-agent/internal/sensor"
)

const (
	// The kernel's struct bpf_ringbuf_hdr in front of every record.
	ringHeaderBytes = 8
	// A second of execs and their exits at 200 execs/s.
	recordsBeforeWakeup = 400
	cappedProcs         = 2
	operatorProcs       = 3
	schedTraceTimeout   = 30 * time.Second
	// The trace prints from runtime start, before main runs, so only lines after the agent's first log line count.
	agentStartedLog = "Starting the AuditWard agent"
)

var schedTrace = regexp.MustCompile(`gomaxprocs=(\d+)`)

// ringRecordSize is how many bytes of the ring buffer one exec or exit record takes, header and alignment included.
func ringRecordSize() int {
	return (binary.Size(sensor.RawEvent{}) + ringHeaderBytes + 7) &^ 7
}

// AC-agent-batched-wakeups-5
func TestHalfTheRingBufferHoldsASecondOfEventsBeforeTheForcedWakeup(t *testing.T) {
	spec, err := sensor.ExecSpec()
	if err != nil {
		t.Fatal(err)
	}

	record := ringRecordSize()
	half := int(spec.Maps[sensor.EventsMap].MaxEntries) / 2

	if half/record < recordsBeforeWakeup {
		t.Errorf("half the ring buffer holds %d records of %d bytes, want at least %d", half/record, record,
			recordsBeforeWakeup)
	}
}

// agentBinary builds the agent once per test into a temporary directory.
func agentBinary(t *testing.T) string {
	t.Helper()
	binary := filepath.Join(t.TempDir(), "auditward-agent")
	build := exec.Command("go", "build", "-o", binary, "../cmd/auditward-agent")
	build.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("building the agent: %v\n%s", err, out)
	}
	return binary
}

// hangingAPI answers no request until the test ends, so a started agent keeps waiting on its enrollment.
func hangingAPI(t *testing.T) (string, string) {
	t.Helper()
	done := make(chan struct{})
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { <-done }))
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS12}
	server.StartTLS()
	t.Cleanup(func() {
		close(done)
		server.Close()
	})
	ca := filepath.Join(t.TempDir(), "ca.pem")
	block := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
	if err := os.WriteFile(ca, block, 0o600); err != nil {
		t.Fatal(err)
	}
	return server.URL, ca
}

// startedProcs runs the agent with the Go scheduler trace on and answers the GOMAXPROCS the trace reports.
func startedProcs(t *testing.T, binary string, env ...string) int {
	t.Helper()
	url, ca := hangingAPI(t)
	dir := t.TempDir()
	token := filepath.Join(dir, "token")
	if err := os.WriteFile(token, []byte("enroll-token"), 0o600); err != nil {
		t.Fatal(err)
	}
	agent := exec.Command(binary, "-api", url, "-state-dir", filepath.Join(dir, "state"), "-token-file", token)
	agent.Env = append(os.Environ(), append(env, "SSL_CERT_FILE="+ca, "GODEBUG=schedtrace=10")...)
	stderr, err := agent.StderrPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := agent.Start(); err != nil {
		t.Fatal(err)
	}
	defer agent.Wait()
	defer agent.Process.Kill()
	found := make(chan int, 1)
	go func() {
		lines := bufio.NewScanner(stderr)
		started := false
		for lines.Scan() {
			started = started || strings.Contains(lines.Text(), agentStartedLog)
			if match := schedTrace.FindStringSubmatch(lines.Text()); started && match != nil {
				procs, _ := strconv.Atoi(match[1])
				found <- procs
				return
			}
		}
		close(found)
	}()
	select {
	case procs, ok := <-found:
		if !ok {
			t.Fatal("the agent stopped before the scheduler trace reported GOMAXPROCS")
		}
		return procs
	case <-time.After(schedTraceTimeout):
		t.Fatal("no scheduler trace line from the agent")
	}
	return 0
}

// AC-agent-batched-wakeups-3
func TestTheAgentCapsGOMAXPROCSUnlessTheOperatorSetsIt(t *testing.T) {
	binary := agentBinary(t)
	t.Setenv("GOMAXPROCS", "")
	os.Unsetenv("GOMAXPROCS")

	if got, want := startedProcs(t, binary), min(runtime.NumCPU(), cappedProcs); got != want {
		t.Errorf("GOMAXPROCS %d without the variable on %d CPUs, want %d", got, runtime.NumCPU(), want)
	}
	if got := startedProcs(t, binary, "GOMAXPROCS="+strconv.Itoa(operatorProcs)); got != operatorProcs {
		t.Errorf("GOMAXPROCS %d with the variable set to %d, want the operator's value", got, operatorProcs)
	}
}
