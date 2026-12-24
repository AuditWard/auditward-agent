package tests

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/AuditWard/auditward-agent/internal/client"
	"github.com/AuditWard/auditward-agent/internal/redact"
	"github.com/AuditWard/auditward-agent/internal/rules"
	"github.com/AuditWard/auditward-agent/internal/sensor"
)

// AC-agent-temp-exec-rule-4
func TestAnUnprivilegedPackageManagerOrScriptStillReports(t *testing.T) {
	proc := fakeProc(t, map[uint32]procEntry{
		310: {uid: "0", exe: "/usr/bin/python3.12", cmdline: "/usr/bin/python3\x00/root/run.py\x00/usr/bin/dnf\x00"},
		320: {uid: "0", exe: "/home/u/python3", cmdline: "python3\x00/usr/bin/dnf\x00"},
		330: {uid: "1000", exe: "/usr/bin/python3.12", cmdline: "/usr/bin/python3\x00/usr/bin/unattended-upgrade\x00"},
	})
	detector, hits := newTestDetector(proc)
	detector.Handle(procExec(200, 1000, "/usr/bin/dpkg", 1))
	detector.Handle(procExec(210, 1000, "/usr/bin/rpm", 1))

	detector.Handle(procExec(500, 1000, "/tmp/payload", 200, 1))
	detector.Handle(procExec(501, 1000, "/tmp/payload", 210, 1))
	detector.Handle(procExec(502, 0, "/tmp/payload", 310, 1))
	detector.Handle(procExec(503, 0, "/tmp/payload", 320, 1))
	detector.Handle(procExec(504, 1000, "/tmp/payload", 330, 1))

	var pids []uint32
	for _, hit := range hits.all() {
		pids = append(pids, hit.Chain[0].PID)
	}
	if want := []uint32{500, 501, 502, 503, 504}; !reflect.DeepEqual(pids, want) {
		t.Errorf("hits for %v, want every one of %v reported", pids, want)
	}
}

// AC-agent-temp-exec-rule-3
func TestAPathTooDeepIsReadFromProcOrReportedWithAMarker(t *testing.T) {
	deep := "/tmp" + strings.Repeat("/d", 25) + "/payload"
	proc := fakeProc(t, map[uint32]procEntry{
		700: {uid: "0", exe: deep, cmdline: "payload\x00"},
		701: {uid: "1000", cmdline: deep + "\x00--run\x00"},
		702: {uid: "1000", cmdline: "/usr/lib" + strings.Repeat("/d", 25) + "/tool\x00"},
		703: {uid: "1000", cmdline: "payload\x00"},
		704: {uid: "0", exe: "/usr/lib" + strings.Repeat("/d", 25) + "/tool", cmdline: deep + "\x00"},
	})
	detector, hits := newTestDetector(proc)
	truncated := func(pid uint32, deleted bool) sensor.Event {
		return sensor.Event{Kind: sensor.KindExec, PID: pid, UID: 0, Truncated: true, Deleted: deleted, Parents: []uint32{1}}
	}

	for _, event := range []sensor.Event{truncated(700, false), truncated(701, false), truncated(702, false), truncated(703, true), truncated(704, false)} {
		detector.Handle(event)
	}

	got := map[uint32]string{}
	for _, hit := range hits.all() {
		got[hit.Chain[0].PID] = hit.Chain[0].Executable
	}
	want := map[uint32]string{
		700: deep,
		701: deep + rules.TruncatedMarker,
		703: rules.TooDeepExecutable,
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("hits %v, want %v", got, want)
	}
}

// AC-agent-temp-exec-rule-1
func TestEachArgumentIsRedactedBeforeTheyAreJoined(t *testing.T) {
	cases := []struct {
		name string
		args []string
		want string
	}{
		{"value with a space", []string{"app", "--api-token", "two words", "next"}, "app --api-token [redacted] next"},
		{"unclosed quote", []string{"app", "--password='abc", "next"}, "app --password=[redacted] next"},
		{"value that looks like a flag", []string{"app", "--password", "-x9secret", "-v"}, "app --password [redacted] -v"},
		{"quote inside a value", []string{"app", `--token=a"b c`, "-v"}, "app --token=[redacted] -v"},
		{"assignment with a quote", []string{"env", `DB_PASS=a'b c`, "./run"}, "env DB_PASS=[redacted] ./run"},
		{"short password flag apart", []string{"mysql", "-u", "root", "-p", "two words", "shop"}, "mysql -u root -p [redacted] shop"},
		{"short password flag attached", []string{"/usr/bin/mysql", "-pa b", "shop"}, "/usr/bin/mysql -p[redacted] shop"},
		{"redis-cli password with a space", []string{"redis-cli", "-a", "s3 cret", "ping"}, "redis-cli -a [redacted] ping"},
		{"ssh port stays", []string{"ssh", "-p", "2222", "deploy@web"}, "ssh -p 2222 deploy@web"},
		{"curl user", []string{"curl", "-u", "admin:hun ter2", "https://x"}, "curl -u [redacted] https://x"},
		{"bare sensitive word", []string{"aws", "configure", "set", "aws_secret_access_key", "two words"}, "aws configure set aws_secret_access_key [redacted]"},
		{"plain arguments", []string{"/usr/bin/python3", "/opt/app/manage.py", "runserver"}, "/usr/bin/python3 /opt/app/manage.py runserver"},
		{"flag at the end", []string{"app", "--password"}, "app --password"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := redact.Arguments(c.args); got != c.want {
				t.Errorf("Arguments(%q) = %q, want %q", c.args, got, c.want)
			}
		})
	}
}

// AC-agent-temp-exec-rule-1
func TestAHitRedactsItsArgumentsOneByOne(t *testing.T) {
	proc := fakeProc(t, map[uint32]procEntry{500: {uid: "0", cmdline: "/tmp/x\x00--api-token\x00two words\x00--password\x00-x9secret\x00"}})
	detector, hits := newTestDetector(proc)

	detector.Handle(procExec(500, 0, "/tmp/x", 1))

	got := hits.all()
	if len(got) != 1 || got[0].CommandLine != "/tmp/x --api-token [redacted] --password [redacted]" {
		t.Errorf("hits %+v, want the command line redacted argument by argument", got)
	}
}

// AC-agent-temp-exec-rule-1
func TestRedactionCoversUserFlagsHeadersBareWordsAndSlashRuns(t *testing.T) {
	slashRun := "wJalrXUtnFEMI/K7MDENG/" + "bPxRfiCYFAKEKEY12"
	cases := []struct {
		name string
		in   string
		want string
	}{
		{"curl -u", "curl -u admin:hunter2 https://x", "curl -u [redacted] https://x"},
		{"curl --user", "curl --user user:pass https://x", "curl --user [redacted] https://x"},
		{"curl --user=", "curl --user=user:pass https://x", "curl --user=[redacted] https://x"},
		{"api key header", "curl -H 'X-Api-Key: v123' https://x", "curl -H 'X-Api-Key: [redacted]' https://x"},
		{"auth token header", "curl -H X-Auth-Token: abc https://x", "curl -H X-Auth-Token: [redacted] https://x"},
		{"bare sensitive word", "aws configure set aws_secret_access_key abc123", "aws configure set aws_secret_access_key [redacted]"},
		{"bare word before a flag stays", "ssh-keygen -t ed25519", "ssh-keygen -t ed25519"},
		{"run with slashes", "export-tool " + slashRun + " x", "export-tool [redacted] x"},
		{"path with mixed case stays", "/usr/lib/x86_64-linux-gnu/libSSL3Helper/Module.so -v", "/usr/lib/x86_64-linux-gnu/libSSL3Helper/Module.so -v"},
		{"authorization header unchanged", `curl -H "Authorization: Bearer abc.def" x`, `curl -H "Authorization: Bearer [redacted]" x`},
		{"proxy authorization header", "curl -H Proxy-Authorization: Basic abc x", "curl -H Proxy-Authorization: Basic [redacted] x"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := redact.CommandLine(c.in); got != c.want {
				t.Errorf("CommandLine(%q) = %q, want %q", c.in, got, c.want)
			}
		})
	}
}

// AC-agent-temp-exec-rule-10
func TestTheAgentSendsAHitFromTheSensorToTheServer(t *testing.T) {
	h := enrolledHarness(t, ubuntuRoot(t), 1)
	h.agent.Kernel = &fakeKernel{}
	h.agent.Sensor = &fakeSensor{}
	detections := client.NewDetections(h.agent.Client, quietLog(), time.Now, detectionsBackoff)
	h.agent.Detections = detections
	h.api.on(client.CheckinPath, reply{Status: http.StatusOK, Body: checkinOK})
	h.api.on(client.InventoryPath, reply{Status: http.StatusCreated, Body: inventoryOK})
	h.api.on(client.DetectionsPath, reply{Status: http.StatusCreated, Body: detectionsOK})
	detector := rules.NewDetector(fakeProc(t, nil), agentPID, time.Now, testUsers, detections.Report)
	detector.Handle(procExec(500, 0, "/tmp/payload", 1))
	h.clock.hooks[1] = func() {
		for range 50 {
			if len(h.api.callsTo(client.DetectionsPath)) > 0 {
				return
			}
			time.Sleep(100 * time.Millisecond)
		}
	}

	if err := h.run(); !errors.Is(err, context.Canceled) {
		t.Fatalf("Run returned %v", err)
	}

	calls := h.api.callsTo(client.DetectionsPath)
	if len(calls) != 1 {
		t.Fatalf("%d detection uploads, want 1", len(calls))
	}
	assertSentWithLength(t, calls[0])
	if got := firstPID(t, decodeBatch(t, calls[0]).Hits[0]); got != 500 {
		t.Errorf("sent the hit of pid %d, want 500", got)
	}
}

// slowAnswers hands each answer back only after a pause, so the detections sender is still busy with a batch the
// server took when the check-in loop ends. It signals answered once an answer is in hand, because the fake server
// records a call before it writes the answer, and a cancel in between rightly leaves the batch unsent.
type slowAnswers struct {
	next     http.RoundTripper
	pause    time.Duration
	answered chan struct{}
}

func (s slowAnswers) RoundTrip(request *http.Request) (*http.Response, error) {
	response, err := s.next.RoundTrip(request)
	if err != nil {
		return nil, err
	}
	body, err := io.ReadAll(response.Body)
	response.Body.Close()
	if err != nil {
		return nil, err
	}
	response.Body = io.NopCloser(bytes.NewReader(body))
	select {
	case s.answered <- struct{}{}:
	default:
	}
	time.Sleep(s.pause)
	return response, nil
}

func TestRunReturnsOnlyOnceTheSenderHasSavedWhatTheServerTook(t *testing.T) {
	h := enrolledHarness(t, ubuntuRoot(t), 1)
	h.agent.Kernel = &fakeKernel{}
	h.agent.Sensor = &fakeSensor{}
	slow := *h.agent.Client
	answered := make(chan struct{}, 1)
	transport := slowAnswers{next: h.api.srv.Client().Transport, pause: 500 * time.Millisecond, answered: answered}
	slow.HTTP = &http.Client{Transport: transport}
	detections := client.NewDetections(&slow, quietLog(), time.Now, detectionsBackoff)
	h.agent.Detections = detections
	h.api.on(client.CheckinPath, reply{Status: http.StatusOK, Body: checkinOK})
	h.api.on(client.InventoryPath, reply{Status: http.StatusCreated, Body: inventoryOK})
	h.api.on(client.DetectionsPath, reply{Status: http.StatusCreated, Body: detectionsOK})
	detector := rules.NewDetector(fakeProc(t, nil), agentPID, time.Now, testUsers, detections.Report)
	detector.Handle(procExec(500, 0, "/tmp/payload", 1))
	h.clock.hooks[1] = func() {
		select {
		case <-answered:
		case <-time.After(5 * time.Second):
		}
	}

	if err := h.run(); !errors.Is(err, context.Canceled) {
		t.Fatalf("Run returned %v", err)
	}

	if _, err := os.Stat(filepath.Join(h.agent.StateDir, client.SpoolFile+".sent")); err != nil {
		t.Fatalf("Run returned before the sender saved the sent mark: %v", err)
	}
	if calls := h.api.callsTo(client.DetectionsPath); len(calls) != 1 {
		t.Fatalf("%d detection uploads, want 1", len(calls))
	}
	reopened := client.NewSpool()
	if err := reopened.Open(filepath.Join(h.agent.StateDir, client.SpoolFile)); err != nil {
		t.Fatal(err)
	}
	reopened.Wait()
	if got := reopened.Len(); got != 0 {
		t.Errorf("a restarted agent would send %d hits the server already took", got)
	}
}
