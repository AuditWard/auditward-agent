package tests

import (
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/AuditWard/auditward-agent/internal/rules"
	"github.com/AuditWard/auditward-agent/internal/sensor"
)

const agentPID = 77

var ruleClock = time.Date(2026, 3, 2, 10, 0, 0, 0, time.UTC)

// AC-agent-temp-exec-rule-3
func TestExecFromTempMatchesTempFoldersMemfdsAndDeletedFiles(t *testing.T) {
	cases := []struct {
		path    string
		deleted bool
		want    bool
	}{
		{"/tmp/x", false, true},
		{"/tmp/.hidden/payload", false, true},
		{"/var/tmp/kinsing", false, true},
		{"/dev/shm/miner", false, true},
		{"/memfd:payload", true, true},
		{"/memfd:payload", false, true},
		{"/opt/app/old-binary", true, true},
		{"/usr/bin/bash", false, false},
		{"/tmpfoo/x", false, false},
		{"/var/tmpx/x", false, false},
		{"/home/user/tmp/x", false, false},
		{"/dev/shmem/x", false, false},
		{"", true, false},
	}
	for _, c := range cases {
		if got := rules.FromTemp(c.path, c.deleted); got != c.want {
			t.Errorf("FromTemp(%q, deleted %v) = %v, want %v", c.path, c.deleted, got, c.want)
		}
	}
}

// AC-agent-temp-exec-rule-4
func TestPackageManagersAreKnownByPathOrByTheirPythonScript(t *testing.T) {
	cases := []struct {
		executable string
		uid        uint32
		args       []string
		want       bool
	}{
		{"/usr/bin/dpkg", 0, nil, true},
		{"/usr/bin/apt-get", 0, []string{"apt-get", "install", "x"}, true},
		{"/usr/bin/apt", 0, nil, true},
		{"/usr/bin/aptitude", 0, nil, true},
		{"/usr/bin/rpm", 0, nil, true},
		{"/usr/bin/dnf5", 0, nil, true},
		{"/usr/bin/microdnf", 0, nil, true},
		{"/usr/bin/zypper", 0, nil, true},
		{"/usr/bin/dpkg (deleted)", 0, nil, true},
		{"/usr/bin/python3.12", 0, []string{"/usr/bin/python3", "/usr/bin/unattended-upgrade"}, true},
		{"/usr/bin/python3.9", 0, []string{"/usr/bin/python3", "-s", "/usr/bin/dnf", "install", "x"}, true},
		{"/usr/libexec/platform-python3.6", 0, []string{"/usr/libexec/platform-python", "/usr/bin/yum", "update"}, true},
		{"/usr/bin/python3", 0, []string{"python3", "/usr/bin/dnf-3"}, true},
		{"/usr/bin/python3", 0, []string{"python3", "/tmp/dnf"}, false},
		{"/usr/bin/python3", 0, []string{"python3", "-c", "x", "/usr/bin/dnf"}, false},
		{"/usr/bin/bash", 0, []string{"bash", "/usr/bin/dnf"}, false},
		{"/tmp/dpkg", 0, nil, false},
		{"[dpkg]", 0, nil, false},
		{"/usr/bin/bash", 0, nil, false},
	}
	for _, c := range cases {
		if got := rules.Installer(c.executable, c.uid, c.args); got != c.want {
			t.Errorf("Installer(%q, uid %d, %q) = %v, want %v", c.executable, c.uid, c.args, got, c.want)
		}
	}
}

// AC-agent-temp-exec-rule-4
func TestTheInstallerExclusionCannotBeReachedByAnUnprivilegedUser(t *testing.T) {
	cases := []struct {
		name       string
		executable string
		uid        uint32
		args       []string
	}{
		{"dpkg run by a user with its own admin dir", "/usr/bin/dpkg", 1000, []string{"dpkg", "--force-not-root", "--admindir", "/home/u/db", "-i", "x.deb"}},
		{"rpm run by a user with its own database", "/usr/bin/rpm", 1000, []string{"rpm", "--dbpath", "/home/u/db", "-i", "x.rpm"}},
		{"system python run by a user naming dnf", "/usr/bin/python3.12", 1000, []string{"/usr/bin/python3", "/usr/bin/dnf"}},
		{"dnf as a later argument of another script", "/usr/bin/python3.12", 0, []string{"python3", "/home/u/run.py", "/usr/bin/dnf"}},
		{"a python outside the system folders", "/home/u/python3", 0, []string{"python3", "/usr/bin/dnf"}},
		{"a python in /usr/local", "/usr/local/bin/python3", 0, []string{"python3", "/usr/bin/yum"}},
		{"a python in a subfolder of /usr/bin", "/usr/bin/x/python3", 0, []string{"python3", "/usr/bin/yum"}},
	}
	for _, c := range cases {
		if rules.Installer(c.executable, c.uid, c.args) {
			t.Errorf("%s: Installer(%q, uid %d, %q) = true, want false", c.name, c.executable, c.uid, c.args)
		}
	}
}

type procEntry struct {
	uid     string
	exe     string
	comm    string
	cmdline string
	fds     map[string]string
	net     map[string]string
	mountNS string
	ppid    string
}

func fakeProc(t *testing.T, entries map[uint32]procEntry) string {
	t.Helper()
	root := t.TempDir()
	for pid, entry := range entries {
		dir := filepath.Join(root, strconv.FormatUint(uint64(pid), 10))
		if entry.uid != "" {
			status := "Name:\tx\n"
			if entry.ppid != "" {
				status += "PPid:\t" + entry.ppid + "\n"
			}
			writeFile(t, filepath.Join(dir, "status"), status+"Uid:\t"+entry.uid+"\t"+entry.uid+"\t"+entry.uid+"\t"+entry.uid+"\n")
		}
		if entry.exe != "" {
			if err := os.MkdirAll(dir, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(entry.exe, filepath.Join(dir, "exe")); err != nil {
				t.Fatal(err)
			}
		}
		if entry.comm != "" {
			writeFile(t, filepath.Join(dir, "comm"), entry.comm+"\n")
		}
		if entry.cmdline != "" {
			writeFile(t, filepath.Join(dir, "cmdline"), entry.cmdline)
		}
		for fd, target := range entry.fds {
			if err := os.MkdirAll(filepath.Join(dir, "fd"), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(target, filepath.Join(dir, "fd", fd)); err != nil {
				t.Fatal(err)
			}
		}
		if entry.mountNS != "" {
			if err := os.MkdirAll(filepath.Join(dir, "ns"), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(entry.mountNS, filepath.Join(dir, "ns", "mnt")); err != nil {
				t.Fatal(err)
			}
		}
		for table, content := range entry.net {
			writeFile(t, filepath.Join(dir, "net", table), content)
		}
	}
	return root
}

type hitLog struct {
	mu   sync.Mutex
	hits []rules.Hit
}

func (h *hitLog) report(hit rules.Hit) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.hits = append(h.hits, hit)
}

func (h *hitLog) all() []rules.Hit {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]rules.Hit(nil), h.hits...)
}

func testUsers(uid uint32) string {
	switch uid {
	case 0:
		return "root"
	case 1000:
		return "deploy"
	}
	return strconv.FormatUint(uint64(uid), 10)
}

func newTestDetector(proc string) (*rules.Detector, *hitLog) {
	hits := &hitLog{}
	detector := rules.NewDetector(proc, agentPID, func() time.Time { return ruleClock }, testUsers, hits.report)
	return detector, hits
}

func procExec(pid uint32, uid uint32, path string, parents ...uint32) sensor.Event {
	return sensor.Event{Kind: sensor.KindExec, PID: pid, UID: uid, Path: path, Parents: parents}
}

// AC-agent-temp-exec-rule-5
func TestAHitNamesTheChainFromTheTableAndProcAndTheRedactedCommandLine(t *testing.T) {
	proc := fakeProc(t, map[uint32]procEntry{
		500: {uid: "1000", cmdline: "/tmp/x\x00--password\x00hunter2\x00"},
		300: {uid: "0", exe: "/usr/sbin/sshd", cmdline: "sshd: deploy\x00"},
		200: {uid: "0", comm: "systemd"},
	})
	detector, hits := newTestDetector(proc)
	detector.Handle(procExec(400, 1000, "/usr/bin/bash", 300, 200, 100))

	detector.Handle(procExec(500, 1000, "/tmp/x", 400, 300, 200, 100))

	got := hits.all()
	if len(got) != 1 {
		t.Fatalf("%d hits, want 1: %+v", len(got), got)
	}
	want := rules.Hit{
		Rule:       rules.ExecFromTemp,
		ObservedAt: ruleClock,
		Count:      1,
		Chain: []rules.Step{
			{PID: 500, Executable: "/tmp/x", User: "deploy"},
			{PID: 400, Executable: "/usr/bin/bash", User: "deploy"},
			{PID: 300, Executable: "/usr/sbin/sshd", User: "root"},
			{PID: 200, Executable: "[systemd]", User: "root"},
		},
		CommandLine: "/tmp/x --password [redacted]",
	}
	if !reflect.DeepEqual(got[0], want) {
		t.Errorf("hit %+v\nwant %+v", got[0], want)
	}
}

// AC-agent-temp-exec-rule-5
func TestAProcessGoneBeforeTheReadGetsAnEmptyCommandLine(t *testing.T) {
	detector, hits := newTestDetector(fakeProc(t, nil))
	detector.Handle(procExec(600, 4242, "/usr/bin/sh", 1))

	detector.Handle(sensor.Event{Kind: sensor.KindExec, PID: 601, UID: 4242, Path: "/memfd:x", Deleted: true, Parents: []uint32{600, 1}})

	got := hits.all()
	if len(got) != 1 {
		t.Fatalf("%d hits, want 1", len(got))
	}
	if got[0].CommandLine != "" || got[0].Chain[0].User != "4242" || got[0].Chain[0].Executable != "/memfd:x" {
		t.Errorf("hit %+v, want the memfd with uid 4242 and an empty command line", got[0])
	}
	if want := []rules.Step{{PID: 601, Executable: "/memfd:x", User: "4242"}, {PID: 600, Executable: "/usr/bin/sh", User: "4242"}}; !reflect.DeepEqual(got[0].Chain, want) {
		t.Errorf("chain %+v, want %+v (pid 1 is unreadable, so the chain stops)", got[0].Chain, want)
	}
}

// AC-agent-temp-exec-rule-5
func TestTheChainKeepsAtMostEightSteps(t *testing.T) {
	detector, hits := newTestDetector(fakeProc(t, nil))
	parents := []uint32{}
	for pid := uint32(110); pid > 100; pid-- {
		detector.Handle(procExec(pid, 0, "/usr/bin/bash"))
		parents = append(parents, pid)
	}

	detector.Handle(procExec(900, 0, "/var/tmp/x", parents...))

	got := hits.all()
	if len(got) != 1 || len(got[0].Chain) != rules.MaxChain || got[0].Chain[0].PID != 900 || got[0].Chain[7].PID != 104 {
		t.Errorf("hits %+v, want one with %d steps from 900 to 104", got, rules.MaxChain)
	}
}

// AC-agent-temp-exec-rule-5
func TestAnExitedProcessLeavesTheTable(t *testing.T) {
	detector, hits := newTestDetector(fakeProc(t, nil))
	detector.Handle(procExec(400, 0, "/usr/bin/dpkg"))
	detector.Handle(sensor.Event{Kind: sensor.KindExit, PID: 400})

	detector.Handle(procExec(500, 0, "/tmp/x", 400))

	got := hits.all()
	if len(got) != 1 || len(got[0].Chain) != 1 {
		t.Errorf("hits %+v, want one hit whose chain stops at the exited parent", got)
	}
}

// AC-agent-temp-exec-rule-3
func TestOtherExecsAndTruncatedPathsMakeNoHit(t *testing.T) {
	detector, hits := newTestDetector(fakeProc(t, nil))

	detector.Handle(procExec(500, 0, "/usr/bin/curl", 1))
	detector.Handle(sensor.Event{Kind: sensor.KindExec, PID: 501, Truncated: true, Parents: []uint32{1}})
	detector.Handle(sensor.Event{Kind: sensor.KindExit, PID: 500, Path: "/tmp/x"})

	if got := hits.all(); len(got) != 0 {
		t.Errorf("hits %+v, want none", got)
	}
}

// AC-agent-temp-exec-rule-4
func TestInstallersAndTheAgentItselfAreExcluded(t *testing.T) {
	proc := fakeProc(t, map[uint32]procEntry{
		310: {uid: "0", exe: "/usr/bin/python3.12", cmdline: "/usr/bin/python3\x00/usr/bin/unattended-upgrade\x00"},
		320: {uid: "0", exe: "/usr/bin/python3.12", cmdline: "/usr/bin/python3\x00/opt/app/run.py\x00"},
	})
	detector, hits := newTestDetector(proc)
	detector.Handle(procExec(200, 0, "/usr/bin/dpkg", 1))
	detector.Handle(procExec(210, 0, "/usr/bin/sh", 200, 1))

	detector.Handle(procExec(500, 0, "/tmp/postinst-helper", 200, 1))
	detector.Handle(procExec(501, 0, "/tmp/postinst-helper", 210, 200, 1))
	detector.Handle(procExec(502, 0, "/tmp/upgrade-helper", 310, 1))
	detector.Handle(procExec(503, 0, "/proc/self/exe", agentPID, 1))
	detector.Handle(sensor.Event{Kind: sensor.KindExec, PID: 504, Path: "/opt/auditward-agent", Deleted: true, Parents: []uint32{agentPID, 1}})
	detector.Handle(procExec(505, 0, "/tmp/app-helper", 320, 1))

	got := hits.all()
	if len(got) != 1 || got[0].Chain[0].PID != 505 {
		t.Errorf("hits %+v, want only the one under a plain Python script", got)
	}
}

func mergeHit(at time.Duration, parent string) rules.Hit {
	return rules.Hit{
		Rule:       rules.ExecFromTemp,
		ObservedAt: ruleClock.Add(at),
		Count:      1,
		Chain:      []rules.Step{{PID: 9, Executable: "/tmp/x", User: "root"}, {PID: 8, Executable: parent, User: "root"}},
	}
}

// AC-agent-temp-exec-rule-6
func TestTheSameRuleExecutableAndParentMergeWithinTenMinutes(t *testing.T) {
	merger := rules.NewMerger()
	if merger.Window != 10*time.Minute {
		t.Errorf("window %s, want 10 minutes", merger.Window)
	}
	first := mergeHit(0, "/usr/bin/bash")
	if got := merger.Add(first); !reflect.DeepEqual(got, []rules.Hit{first}) {
		t.Fatalf("first hit queued %+v, want it at once", got)
	}
	if got := merger.Add(mergeHit(time.Minute, "/usr/bin/bash")); len(got) != 0 {
		t.Errorf("second hit queued %+v, want it only counted", got)
	}
	last := mergeHit(2*time.Minute, "/usr/bin/bash")
	last.CommandLine = "/tmp/x --last"
	if got := merger.Add(last); len(got) != 0 {
		t.Errorf("third hit queued %+v, want it only counted", got)
	}
	other := mergeHit(time.Minute, "/usr/sbin/cron")
	if got := merger.Add(other); !reflect.DeepEqual(got, []rules.Hit{other}) {
		t.Errorf("hit with another parent queued %+v, want it at once", got)
	}
	if got := merger.Flush(ruleClock.Add(9 * time.Minute)); len(got) != 0 {
		t.Errorf("flush inside the window gave %+v", got)
	}

	closed := merger.Flush(ruleClock.Add(10 * time.Minute))

	want := last
	want.Count = 2
	if !reflect.DeepEqual(closed, []rules.Hit{want}) {
		t.Errorf("flush gave %+v, want one hit with count 2 and the last details", closed)
	}
	again := mergeHit(11*time.Minute, "/usr/bin/bash")
	if got := merger.Add(again); !reflect.DeepEqual(got, []rules.Hit{again}) {
		t.Errorf("hit after the window queued %+v, want it at once", got)
	}
}

// AC-agent-temp-exec-rule-6
func TestAHitAfterAnUnflushedWindowQueuesTheWindowFirst(t *testing.T) {
	merger := rules.NewMerger()
	merger.Add(mergeHit(0, "/usr/bin/bash"))
	merger.Add(mergeHit(time.Minute, "/usr/bin/bash"))

	late := mergeHit(10*time.Minute, "/usr/bin/bash")
	got := merger.Add(late)

	counted := mergeHit(time.Minute, "/usr/bin/bash")
	if !reflect.DeepEqual(got, []rules.Hit{counted, late}) {
		t.Errorf("queued %+v, want the closed window's hit then the new one", got)
	}
}
