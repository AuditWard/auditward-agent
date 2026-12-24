package tests

import (
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/AuditWard/auditward-agent/internal/rules"
	"github.com/AuditWard/auditward-agent/internal/sensor"
)

const (
	shellHostNS      = 4026531840
	shellHostNSLink  = "mnt:[4026531840]"
	shellContainerNS = 4026532999
)

const socketTableHeader = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"

var errNoIterator = errors.New("the socket iterator is not loaded")

func serviceHits(hits []rules.Hit) []rules.Hit {
	var found []rules.Hit
	for _, hit := range hits {
		if hit.Rule == rules.NetworkServiceShell {
			found = append(found, hit)
		}
	}
	return found
}

func serviceHitFor(hits []rules.Hit, pid uint32) (rules.Hit, bool) {
	for _, hit := range serviceHits(hits) {
		if hit.Chain[0].PID == pid {
			return hit, true
		}
	}
	return rules.Hit{}, false
}

// socketRow is one line of a /proc/net socket table with the kernel's hex addresses.
func socketRow(local string, remote string, state string, inode string) string {
	return "   0: " + local + " " + remote + " " + state + " 00000000:00000000 00:00000000 00000000     0        0 " + inode +
		" 1 0000000000000000 20 4 30 10 -1\n"
}

type listeners struct {
	sockets []sensor.Socket
	err     error
	calls   int
}

func (l *listeners) listening() ([]sensor.Socket, error) {
	l.calls++
	return l.sockets, l.err
}

func listenerAt(pid uint32, path string) *listeners {
	return &listeners{sockets: []sensor.Socket{{Protocol: "tcp", Port: 8080, PID: pid, Executable: sensor.Executable{MountNS: shellHostNS, Path: path}}}}
}

// hostExec is an exec in the host's mount namespace, where an excluded parent must run.
func hostExec(pid uint32, uid uint32, path string, parents ...uint32) sensor.Event {
	event := procExec(pid, uid, path, parents...)
	event.MountNS = shellHostNS
	return event
}

func shellHostMountNS() (uint32, error) {
	return shellHostNS, nil
}

func serviceDetector(proc string, listening *listeners) (*rules.Detector, *hitLog) {
	detector, hits := newTestDetector(proc)
	detector.HostMountNS = shellHostMountNS
	if listening != nil {
		detector.Listening = listening.listening
	}
	return detector, hits
}

// AC-agent-service-shell-rule-1
func TestShellsAndInterpretersAreKnownByTheirBaseName(t *testing.T) {
	cases := []struct {
		path string
		args []string
		want bool
	}{
		{"/usr/bin/dash", nil, true},
		{"/bin/sh", nil, true},
		{"/usr/bin/bash", nil, true},
		{"/usr/bin/rbash", nil, true},
		{"/usr/bin/zsh", nil, true},
		{"/usr/bin/zsh-5.9", nil, true},
		{"/usr/bin/ksh93", nil, true},
		{"/usr/bin/mksh", nil, true},
		{"/usr/bin/ash", nil, true},
		{"/usr/bin/tcsh", nil, true},
		{"/usr/bin/csh", nil, true},
		{"/usr/bin/fish", nil, true},
		{"/opt/x/sh", nil, true},
		{"/memfd:sh", nil, true},
		{"/usr/bin/python3.12", nil, true},
		{"/usr/bin/python3", nil, true},
		{"/usr/bin/python", nil, true},
		{"/usr/libexec/platform-python3.6", nil, true},
		{"/usr/bin/pypy3", nil, true},
		{"/usr/bin/perl", nil, true},
		{"/usr/bin/perl5.36.0", nil, true},
		{"/usr/bin/ruby3.2", nil, true},
		{"/usr/bin/php8.2", nil, true},
		{"/usr/bin/php", nil, true},
		{"/usr/bin/node", nil, true},
		{"/usr/bin/nodejs", nil, true},
		{"/usr/bin/lua5.4", nil, true},
		{"/usr/bin/luajit", nil, true},
		{"/bin/busybox", []string{"sh", "-c", "id"}, true},
		{"/bin/busybox", []string{"/bin/ash"}, true},
		{"/bin/busybox", []string{"busybox", "sh"}, true},
		{"/bin/busybox", []string{"busybox", "ls"}, false},
		{"/bin/busybox", []string{"ls", "/"}, false},
		{"/bin/busybox", nil, false},
		{"/usr/sbin/php-fpm8.2", nil, false},
		{"/usr/bin/python3-config", nil, false},
		{"/usr/bin/bashbug", nil, false},
		{"/usr/bin/sleep", []string{"sh"}, false},
		{"/usr/bin/sshd", nil, false},
		{"/opt/sh/server", nil, false},
		{"/usr/bin/nodemon", nil, false},
		{"/usr/bin/perldoc", nil, false},
		{rules.TooDeepExecutable, nil, false},
		{"", nil, false},
	}
	for _, c := range cases {
		if got := rules.ShellOrInterpreter(c.path, c.args); got != c.want {
			t.Errorf("ShellOrInterpreter(%q, %q) = %v, want %v", c.path, c.args, got, c.want)
		}
	}
}

// AC-agent-service-shell-rule-2
func TestAShellUnderAListenerWithinThreeLevelsFires(t *testing.T) {
	cases := []struct {
		name    string
		path    string
		pid     uint32
		parents []uint32
		want    bool
	}{
		{"the listener is the parent", "/usr/bin/dash", 500, []uint32{300, 1}, true},
		{"the listener is the grandparent", "/usr/bin/bash", 500, []uint32{400, 300, 1}, true},
		{"the listener is the third ancestor", "/usr/bin/python3.12", 500, []uint32{401, 402, 300, 1}, true},
		{"the listener is the fourth ancestor", "/usr/bin/dash", 500, []uint32{401, 402, 403, 300, 1}, false},
		{"the shell holds the listener itself", "/usr/bin/bash", 300, []uint32{200}, true},
		{"not a shell", "/usr/bin/curl", 500, []uint32{300, 1}, false},
		{"no listener above", "/usr/bin/dash", 500, []uint32{400, 200}, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			detector, hits := serviceDetector(fakeProc(t, nil), listenerAt(300, "/opt/app/server"))

			detector.Handle(procExec(c.pid, 1000, c.path, c.parents...))

			if _, got := serviceHitFor(hits.all(), c.pid); got != c.want {
				t.Errorf("network_service_shell hit %v, want %v (hits %+v)", got, c.want, hits.all())
			}
		})
	}
}

// AC-agent-service-shell-rule-2
func TestWithoutTheSocketIteratorTheListenerPartNeverFires(t *testing.T) {
	for name, listening := range map[string]*listeners{"not set": nil, "failing": {err: errNoIterator}} {
		t.Run(name, func(t *testing.T) {
			detector, hits := serviceDetector(fakeProc(t, nil), listening)

			detector.Handle(procExec(500, 1000, "/usr/bin/dash", 300, 1))

			if got := serviceHits(hits.all()); len(got) != 0 {
				t.Errorf("hits %+v, want none", got)
			}
		})
	}
}

// AC-agent-service-shell-rule-3
func TestRootSystemParentsStopTheWalk(t *testing.T) {
	cases := []struct {
		path string
		uid  uint32
		want bool
	}{
		{"/usr/sbin/sshd", 0, false},
		{"/usr/lib/openssh/sshd-session", 0, false},
		{"/usr/libexec/openssh/sshd-session", 0, false},
		{"/usr/libexec/openssh/sshd-auth", 0, false},
		{"/usr/bin/login", 0, false},
		{"/usr/sbin/cron", 0, false},
		{"/usr/sbin/crond", 0, false},
		{"/usr/lib/systemd/systemd", 0, false},
		{"/lib/systemd/systemd-executor", 0, false},
		{"/usr/bin/containerd", 0, false},
		{"/usr/local/bin/containerd", 0, false},
		{"/usr/bin/containerd-shim-runc-v2", 0, false},
		{"/usr/sbin/runc", 0, false},
		{"/usr/bin/crun", 0, false},
		{"/usr/bin/dockerd", 0, false},
		{"/usr/bin/conmon", 0, false},
		{"/usr/libexec/podman/conmon", 0, false},
		{"/usr/bin/crio", 0, false},
		{"/usr/sbin/sshd", 1000, true},
		{"/usr/lib/systemd/systemd", 1000, true},
		{"/home/deploy/sshd", 0, true},
		{"/opt/bin/containerd-shim-runc-v2", 0, true},
		{"/usr/sbin/sshd-wrapper", 0, true},
		{"/usr/bin/systemctl", 0, true},
		{"/usr/bin/cronjob", 0, true},
		{"/usr/bin/node", 0, true},
	}
	for _, c := range cases {
		t.Run(c.path, func(t *testing.T) {
			detector, hits := serviceDetector(fakeProc(t, nil), listenerAt(300, "/opt/app/server"))
			detector.Handle(hostExec(400, c.uid, c.path, 300, 1))

			detector.Handle(procExec(500, c.uid, "/usr/bin/bash", 400, 300, 1))

			if _, got := serviceHitFor(hits.all(), 500); got != c.want {
				t.Errorf("parent %s run by uid %d: hit %v, want %v (hits %+v)", c.path, c.uid, got, c.want, hits.all())
			}
		})
	}
}

// AC-agent-service-shell-rule-3
func TestExcludedParentNeedsRootAndASystemFolder(t *testing.T) {
	cases := []struct {
		path string
		uid  uint32
		want bool
	}{
		{"/usr/sbin/sshd", 0, true},
		{"/usr/sbin/sshd (deleted)", 0, true},
		{"/usr/local/sbin/sshd", 0, true},
		{"/sbin/crond", 0, true},
		{"/bin/login", 0, true},
		{"/usr/sbin/sshd", 1000, false},
		{"/tmp/sshd", 0, false},
		{"/var/lib/sshd", 0, false},
		{"/usr/sbinx/sshd", 0, false},
		{"[sshd]", 0, false},
		{"sshd", 0, false},
		{"", 0, false},
	}
	for _, c := range cases {
		if got := rules.ExcludedParent(c.path, c.uid); got != c.want {
			t.Errorf("ExcludedParent(%q, %d) = %v, want %v", c.path, c.uid, got, c.want)
		}
	}
}

// AC-agent-service-shell-rule-3
func TestAListeningRootSshdTheAgentCannotReadIsKnownByTheIteratorsPath(t *testing.T) {
	cases := []struct {
		name string
		uid  string
		path string
		want bool
	}{
		{"root sshd from /usr/sbin", "0", "/usr/sbin/sshd", false},
		{"sshd run by a user", "1000", "/usr/sbin/sshd", true},
		{"root program elsewhere", "0", "/opt/sshd", true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			proc := fakeProc(t, map[uint32]procEntry{300: {uid: c.uid, comm: "sshd"}})
			detector, hits := serviceDetector(proc, listenerAt(300, c.path))

			detector.Handle(procExec(500, 1000, "/usr/bin/bash", 410, 300, 1))

			if _, got := serviceHitFor(hits.all(), 500); got != c.want {
				t.Errorf("hit %v, want %v (hits %+v)", got, c.want, hits.all())
			}
		})
	}
}

// AC-agent-service-shell-rule-3
func TestPidOneStopsTheWalkAndANameInBracketsDoesNot(t *testing.T) {
	detector, hits := serviceDetector(fakeProc(t, nil), listenerAt(1, "/usr/lib/systemd/systemd"))
	detector.Handle(procExec(500, 0, "/usr/bin/dash", 1))
	detector.Handle(procExec(501, 0, "/usr/bin/dash", 400, 1))
	if got := serviceHits(hits.all()); len(got) != 0 {
		t.Errorf("hits %+v, want none under pid 1", got)
	}

	proc := fakeProc(t, map[uint32]procEntry{
		400: {uid: "0", comm: "sshd"},
		410: {uid: "0", exe: "/usr/sbin/sshd (deleted)", mountNS: shellHostNSLink},
	})
	detector, hits = serviceDetector(proc, listenerAt(300, "/opt/app/server"))
	detector.Handle(procExec(502, 1000, "/usr/bin/bash", 400, 300, 1))
	detector.Handle(procExec(503, 1000, "/usr/bin/bash", 410, 300, 1))

	if _, ok := serviceHitFor(hits.all(), 502); !ok {
		t.Errorf("hits %+v, want one for pid 502: an unreadable [sshd] does not stop the walk", hits.all())
	}
	if _, ok := serviceHitFor(hits.all(), 503); ok {
		t.Errorf("hits %+v, want none for pid 503: a deleted root /usr/sbin/sshd stops the walk", hits.all())
	}
}

// AC-agent-service-shell-rule-4
func TestAShellWithAnInetSocketOnStdinOrStdoutFiresWithTheRemoteEnd(t *testing.T) {
	cases := []struct {
		name   string
		fds    map[string]string
		net    map[string]string
		want   bool
		remote *rules.Remote
	}{
		{
			"tcp on stdin",
			map[string]string{"0": "socket:[1111]", "1": "socket:[1111]"},
			map[string]string{"tcp": socketTableHeader + socketRow("0100007F:1F90", "0500000A:115C", "01", "1111")},
			true, &rules.Remote{IP: "10.0.0.5", Port: 4444},
		},
		{
			"tcp on stdout only",
			map[string]string{"0": "pipe:[22]", "1": "socket:[1112]"},
			map[string]string{"tcp": socketTableHeader + socketRow("0100007F:1F90", "0500000A:115C", "01", "999") + socketRow("0100007F:1F91", "0600000A:01BB", "01", "1112")},
			true, &rules.Remote{IP: "10.0.0.6", Port: 443},
		},
		{
			"an IPv4-mapped tcp6 socket",
			map[string]string{"0": "socket:[1113]"},
			map[string]string{"tcp": socketTableHeader, "tcp6": socketTableHeader + socketRow("00000000000000000000000000000000:1F90", "0000000000000000FFFF00000500000A:115C", "01", "1113")},
			true, &rules.Remote{IP: "10.0.0.5", Port: 4444},
		},
		{
			"an IPv6 socket",
			map[string]string{"1": "socket:[1114]"},
			map[string]string{"tcp6": socketTableHeader + socketRow("00000000000000000000000000000000:1F90", "B80D0120000000000000000001000000:115C", "01", "1114")},
			true, &rules.Remote{IP: "2001:db8::1", Port: 4444},
		},
		{
			"a connected udp socket",
			map[string]string{"0": "socket:[1115]"},
			map[string]string{"udp": socketTableHeader + socketRow("0100007F:A000", "0500000A:0035", "01", "1115")},
			true, &rules.Remote{IP: "10.0.0.5", Port: 53},
		},
		{
			"an inet socket with no remote port",
			map[string]string{"0": "socket:[1116]"},
			map[string]string{"tcp": socketTableHeader + socketRow("00000000:1F90", "00000000:0000", "0A", "1116")},
			true, nil,
		},
		{
			"a pipe and a terminal",
			map[string]string{"0": "pipe:[22]", "1": "/dev/pts/0"},
			map[string]string{"tcp": socketTableHeader + socketRow("0100007F:1F90", "0500000A:115C", "01", "22")},
			false, nil,
		},
		{
			"a unix socket in no table",
			map[string]string{"0": "/dev/null", "1": "socket:[3333]"},
			map[string]string{"tcp": socketTableHeader + socketRow("0100007F:1F90", "0500000A:115C", "01", "33330")},
			false, nil,
		},
		{"no readable descriptors", nil, nil, false, nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			proc := fakeProc(t, map[uint32]procEntry{500: {uid: "1000", fds: c.fds, net: c.net}})
			detector, hits := serviceDetector(proc, nil)

			detector.Handle(procExec(500, 1000, "/usr/bin/bash", 400, 1))

			hit, got := serviceHitFor(hits.all(), 500)
			if got != c.want {
				t.Fatalf("hit %v, want %v (hits %+v)", got, c.want, hits.all())
			}
			if got && !reflect.DeepEqual(hit.Remote, c.remote) {
				t.Errorf("remote %+v, want %+v", hit.Remote, c.remote)
			}
		})
	}
}

// AC-agent-service-shell-rule-4
func TestTheReverseShellCheckSkipsOtherProgramsAndExcludedParents(t *testing.T) {
	reverse := procEntry{
		uid: "0",
		fds: map[string]string{"0": "socket:[1111]", "1": "socket:[1111]"},
		net: map[string]string{"tcp": socketTableHeader + socketRow("0100007F:1F90", "0500000A:115C", "01", "1111")},
	}
	proc := fakeProc(t, map[uint32]procEntry{500: reverse, 501: reverse, 502: reverse})
	detector, hits := serviceDetector(proc, nil)
	detector.Handle(hostExec(400, 0, "/usr/lib/systemd/systemd", 1))
	detector.Handle(procExec(410, 1000, "/usr/bin/socat", 1))

	detector.Handle(procExec(500, 0, "/usr/bin/curl", 410, 1))
	detector.Handle(procExec(501, 0, "/usr/bin/dash", 400, 1))
	detector.Handle(procExec(502, 0, "/usr/bin/dash", 410, 1))

	var pids []uint32
	for _, hit := range serviceHits(hits.all()) {
		pids = append(pids, hit.Chain[0].PID)
	}
	if want := []uint32{502}; !reflect.DeepEqual(pids, want) {
		t.Errorf("hits for %v, want %v: not curl, not a shell started by root systemd", pids, want)
	}
}

type movingClock struct {
	now time.Time
}

func (c *movingClock) Now() time.Time {
	return c.now
}

// AC-agent-service-shell-rule-5
func TestTheListenersAreReadAtMostOncePerFiveSecondsAndOnlyForShells(t *testing.T) {
	if rules.ListenerTTL != 5*time.Second {
		t.Errorf("listener TTL %s, want 5 seconds", rules.ListenerTTL)
	}
	clock := &movingClock{now: ruleClock}
	hits := &hitLog{}
	listening := listenerAt(300, "/opt/app/server")
	detector := rules.NewDetector(fakeProc(t, nil), agentPID, clock.Now, testUsers, hits.report)
	detector.Listening = listening.listening

	detector.Handle(procExec(490, 0, "/usr/bin/curl", 300, 1))
	detector.Handle(procExec(491, 0, "/tmp/helper", 300, 1))
	if listening.calls != 0 {
		t.Fatalf("%d iterator reads for programs that are not shells, want none", listening.calls)
	}
	detector.Handle(procExec(500, 0, "/usr/bin/dash", 300, 1))
	clock.now = ruleClock.Add(4900 * time.Millisecond)
	detector.Handle(procExec(501, 0, "/usr/bin/dash", 300, 1))
	detector.Handle(procExec(502, 0, "/usr/bin/bash", 300, 1))
	if listening.calls != 1 {
		t.Errorf("%d iterator reads within 5 seconds, want 1", listening.calls)
	}
	clock.now = ruleClock.Add(5 * time.Second)
	detector.Handle(procExec(503, 0, "/usr/bin/dash", 300, 1))

	if listening.calls != 2 {
		t.Errorf("%d iterator reads after 5 seconds, want 2", listening.calls)
	}
	if got := len(serviceHits(hits.all())); got != 4 {
		t.Errorf("%d hits, want 4", got)
	}
}

// AC-agent-service-shell-rule-5
func TestAFailedIteratorReadCountsAsNoListenersUntilItExpires(t *testing.T) {
	clock := &movingClock{now: ruleClock}
	hits := &hitLog{}
	listening := &listeners{err: errNoIterator}
	detector := rules.NewDetector(fakeProc(t, nil), agentPID, clock.Now, testUsers, hits.report)
	detector.Listening = listening.listening

	detector.Handle(procExec(500, 0, "/usr/bin/dash", 300, 1))
	*listening = listeners{calls: listening.calls, sockets: listenerAt(300, "/opt/app/server").sockets}
	clock.now = ruleClock.Add(time.Second)
	detector.Handle(procExec(501, 0, "/usr/bin/dash", 300, 1))
	if got := serviceHits(hits.all()); len(got) != 0 || listening.calls != 1 {
		t.Fatalf("hits %+v after %d reads, want none after 1 within 5 seconds of the failure", got, listening.calls)
	}
	clock.now = ruleClock.Add(5 * time.Second)
	detector.Handle(procExec(502, 0, "/usr/bin/dash", 300, 1))

	if _, ok := serviceHitFor(hits.all(), 502); !ok || listening.calls != 2 {
		t.Errorf("hits %+v after %d reads, want one for pid 502 after a second read", hits.all(), listening.calls)
	}
}

// AC-agent-service-shell-rule-6
func TestAServiceShellHitCarriesTheChainAndTheRedactedCommandLine(t *testing.T) {
	proc := fakeProc(t, map[uint32]procEntry{500: {uid: "1000", cmdline: procArgs("sh", "-c", "id", "--password", "hunter2")}})
	detector, hits := newTestDetector(proc)
	detector.Handle(procExec(300, 1000, "/usr/bin/node", 1))
	detector.Listening = listenerAt(300, "/usr/bin/node").listening

	detector.Handle(procExec(500, 1000, "/usr/bin/dash", 300, 1))

	want := []rules.Hit{{
		Rule:       rules.NetworkServiceShell,
		ObservedAt: ruleClock,
		Count:      1,
		Chain: []rules.Step{
			{PID: 500, Executable: "/usr/bin/dash", User: "deploy"},
			{PID: 300, Executable: "/usr/bin/node", User: "deploy"},
		},
		CommandLine: "sh -c id --password [redacted]",
	}}
	if got := hits.all(); !reflect.DeepEqual(got, want) {
		t.Errorf("hits %+v\nwant %+v", got, want)
	}
}

// AC-agent-service-shell-rule-6
func TestAReverseShellHitCarriesItsRemoteAndMergesApartFromOtherRules(t *testing.T) {
	proc := fakeProc(t, map[uint32]procEntry{500: {
		uid: "0",
		fds: map[string]string{"0": "socket:[1111]", "1": "socket:[1111]"},
		net: map[string]string{"tcp": socketTableHeader + socketRow("0100007F:1F90", "0500000A:115C", "01", "1111")},
	}})
	detector, hits := serviceDetector(proc, nil)

	detector.Handle(procExec(500, 0, "/tmp/sh", 410, 1))

	byRule := map[string]rules.Hit{}
	for _, hit := range hits.all() {
		byRule[hit.Rule] = hit
	}
	service, temp := byRule[rules.NetworkServiceShell], byRule[rules.ExecFromTemp]
	if len(byRule) != 2 || service.Chain[0].PID != 500 || temp.Chain[0].PID != 500 {
		t.Fatalf("hits %+v, want one exec_from_temp and one network_service_shell for pid 500", hits.all())
	}
	if want := (&rules.Remote{IP: "10.0.0.5", Port: 4444}); !reflect.DeepEqual(service.Remote, want) || temp.Remote != nil {
		t.Errorf("remotes %+v and %+v, want %+v on network_service_shell only", service.Remote, temp.Remote, want)
	}
	merger := rules.NewMerger()
	if queued := len(merger.Add(temp)) + len(merger.Add(service)); queued != 2 {
		t.Errorf("queued %d hits, want both: the rules do not share a merge window", queued)
	}
}

// AC-agent-service-shell-rule-6
func TestTheAgentsOwnShellsMakeNoServiceShellHit(t *testing.T) {
	proc := fakeProc(t, map[uint32]procEntry{500: {
		uid: "0",
		fds: map[string]string{"0": "socket:[1111]"},
		net: map[string]string{"tcp": socketTableHeader + socketRow("0100007F:1F90", "0500000A:115C", "01", "1111")},
	}})
	detector, hits := serviceDetector(proc, listenerAt(agentPID, "/usr/local/bin/auditward-agent"))

	detector.Handle(procExec(500, 0, "/usr/bin/dash", agentPID, 1))

	if got := hits.all(); len(got) != 0 {
		t.Errorf("hits %+v, want none for the agent's own child", got)
	}
}
