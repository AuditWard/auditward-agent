package tests

import (
	"context"
	"encoding/json"
	"net/netip"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/AuditWard/auditward-agent/internal/inventory"
	"github.com/AuditWard/auditward-agent/internal/rules"
	"github.com/AuditWard/auditward-agent/internal/sensor"
)

const (
	webServer    = "/opt/web/server"
	javaServer   = "/opt/java/bin/java"
	listenSecret = "s3cr3tvalue"
)

var anyAddress = netip.MustParseAddr("0.0.0.0")

func tcpListener(pid uint32, path string, port uint16) sensor.Socket {
	return sensor.Socket{
		Protocol: inventory.TCP, Address: anyAddress, Port: port, PID: pid,
		Executable: sensor.Executable{Path: path, MountNS: shellHostNS},
	}
}

func listenerHits(hits []rules.Hit) []rules.Hit {
	var found []rules.Hit
	for _, hit := range hits {
		if hit.Rule == rules.UnexpectedListener {
			found = append(found, hit)
		}
	}
	return found
}

func listenerPorts(hits []rules.Hit) []uint16 {
	var ports []uint16
	for _, hit := range listenerHits(hits) {
		ports = append(ports, hit.Listen.Port)
	}
	return ports
}

type listenerWatch struct {
	detector  *rules.Detector
	hits      *hitLog
	clock     *movingClock
	listening *listeners
}

func newListenerWatch(proc string, sockets ...sensor.Socket) *listenerWatch {
	clock := &movingClock{now: ruleClock}
	hits := &hitLog{}
	listening := &listeners{sockets: sockets}
	detector := rules.NewDetector(proc, agentPID, clock.Now, testUsers, hits.report)
	detector.Listening = listening.listening
	detector.HostMountNS = shellHostMountNS
	return &listenerWatch{detector: detector, hits: hits, clock: clock, listening: listening}
}

// learned is a watch whose 15-minute learning period is over, having seen the sockets listed.
func learned(proc string, sockets ...sensor.Socket) *listenerWatch {
	w := newListenerWatch(proc, sockets...)
	w.detector.CheckListeners()
	w.clock.now = ruleClock.Add(rules.ListenerLearning)
	w.detector.CheckListeners()
	return w
}

func (w *listenerWatch) open(sockets ...sensor.Socket) {
	w.listening.sockets = append(w.listening.sockets, sockets...)
	w.clock.now = w.clock.now.Add(rules.ListenerPollInterval)
	w.detector.CheckListeners()
}

func listenerProc(t *testing.T) string {
	return fakeProc(t, map[uint32]procEntry{
		700: {uid: "1000", ppid: "650", cmdline: procArgs(webServer, "--port", "4444", "--token", listenSecret)},
		650: {uid: "1000", ppid: "1", exe: "/usr/bin/bash"},
		1:   {uid: "0", ppid: "0", exe: "/usr/lib/systemd/systemd"},
	})
}

// AC-host-new-detections-1
func TestTheListenersAreReadEveryThirtySecondsAfterAFifteenMinuteLearningPeriod(t *testing.T) {
	if rules.ListenerPollInterval != 30*time.Second || rules.ListenerLearning != 15*time.Minute {
		t.Errorf("poll interval %s and learning %s, want 30 seconds and 15 minutes", rules.ListenerPollInterval,
			rules.ListenerLearning)
	}
	if !strings.Contains(strings.Join(rules.Names, ","), rules.UnexpectedListener) || rules.UnexpectedListener != "unexpected_listener" {
		t.Errorf("rule names %v, want unexpected_listener among them", rules.Names)
	}
}

// AC-host-new-detections-1
func TestANewListenerFiresOnceWithItsChainCommandLineAndPort(t *testing.T) {
	w := learned(listenerProc(t), tcpListener(500, "/usr/sbin/nginx", 80))
	if got := listenerHits(w.hits.all()); len(got) != 0 {
		t.Fatalf("hits %+v while learning, want none", got)
	}

	w.open(tcpListener(700, webServer, 4444))
	w.open(tcpListener(701, webServer, 4444))
	w.open()

	got := listenerHits(w.hits.all())
	if len(got) != 1 {
		t.Fatalf("hits %+v, want exactly one for the new listener", got)
	}
	hit := got[0]
	wantChain := []rules.Step{
		{PID: 700, Executable: webServer, User: "deploy"},
		{PID: 650, Executable: "/usr/bin/bash", User: "deploy"},
		{PID: 1, Executable: "/usr/lib/systemd/systemd", User: "root"},
	}
	if !reflect.DeepEqual(hit.Chain, wantChain) {
		t.Errorf("chain %+v, want %+v", hit.Chain, wantChain)
	}
	if hit.Listen == nil || *hit.Listen != (rules.Remote{IP: "0.0.0.0", Port: 4444}) || hit.Remote != nil {
		t.Errorf("listen %+v and remote %+v, want 0.0.0.0 port 4444 and no remote", hit.Listen, hit.Remote)
	}
	if strings.Contains(hit.CommandLine, listenSecret) || !strings.Contains(hit.CommandLine, "--port 4444") {
		t.Errorf("command line %q, want it redacted and kept otherwise", hit.CommandLine)
	}
	if hit.Count != 1 || !hit.ObservedAt.Equal(ruleClock.Add(rules.ListenerLearning+rules.ListenerPollInterval)) {
		t.Errorf("count %d at %s, want 1 at the read that saw it", hit.Count, hit.ObservedAt)
	}
	body, err := json.Marshal(hit)
	if err != nil || !strings.Contains(string(body), `"listen":{"ip":"0.0.0.0","port":4444}`) {
		t.Errorf("hit JSON %s (%v), want the listen endpoint", body, err)
	}
}

// AC-host-new-detections-1
func TestTheSamePathOnANewPortFiresAndAnotherPathOnAKnownPortFires(t *testing.T) {
	w := learned(listenerProc(t), tcpListener(700, webServer, 8080))

	w.open(tcpListener(700, webServer, 8081), tcpListener(800, "/opt/other/server", 8080))

	if got, want := listenerPorts(w.hits.all()), []uint16{8080, 8081}; !reflect.DeepEqual(sortedPorts(got), want) {
		t.Errorf("hit ports %v, want %v", got, want)
	}
}

func sortedPorts(ports []uint16) []uint16 {
	sorted := append([]uint16(nil), ports...)
	for i := range sorted {
		for j := i + 1; j < len(sorted); j++ {
			if sorted[j] < sorted[i] {
				sorted[i], sorted[j] = sorted[j], sorted[i]
			}
		}
	}
	return sorted
}

// AC-host-new-detections-2
func TestListenersSeenWhileLearningOnLoopbackOrUDPDoNotFire(t *testing.T) {
	w := newListenerWatch(listenerProc(t))
	w.detector.CheckListeners()
	w.clock.now = ruleClock.Add(rules.ListenerLearning - time.Second)
	w.listening.sockets = append(w.listening.sockets, tcpListener(700, webServer, 4444))
	w.detector.CheckListeners()
	w.clock.now = ruleClock.Add(rules.ListenerLearning)

	loopback := tcpListener(701, webServer, 5000)
	loopback.Address = netip.MustParseAddr("127.0.0.1")
	loopback6 := tcpListener(701, webServer, 5001)
	loopback6.Address = netip.MustParseAddr("::1")
	mapped := tcpListener(701, webServer, 5002)
	mapped.Address = netip.MustParseAddr("::ffff:127.0.0.1")
	udp := tcpListener(701, webServer, 5003)
	udp.Protocol = inventory.UDP
	w.open(loopback, loopback6, mapped, udp)

	if got := listenerHits(w.hits.all()); len(got) != 0 {
		t.Errorf("hits %+v, want none for a listener learned, on loopback or on UDP", got)
	}
}

// AC-host-new-detections-2
func TestRootExcludedServicesInTheHostNamespaceDoNotFire(t *testing.T) {
	proc := fakeProc(t, map[uint32]procEntry{
		900: {uid: "0", ppid: "1"},
		901: {uid: "0", ppid: "1"},
		902: {uid: "0", ppid: "1"},
		903: {uid: "1000", ppid: "1"},
		1:   {uid: "0", ppid: "0", exe: "/usr/lib/systemd/systemd"},
	})
	w := learned(proc)
	inContainer := tcpListener(902, "/usr/sbin/sshd", 2223)
	inContainer.Executable.MountNS = shellContainerNS

	w.open(
		tcpListener(900, "/usr/sbin/sshd", 2222),
		tcpListener(1, "/usr/lib/systemd/systemd", 9100),
		tcpListener(901, "/usr/bin/containerd", 10010),
		inContainer,
		tcpListener(903, "/usr/sbin/sshd", 2224),
	)

	if got, want := sortedPorts(listenerPorts(w.hits.all())), []uint16{2223, 2224}; !reflect.DeepEqual(got, want) {
		t.Errorf("hit ports %v, want %v: only a container's sshd and a non-root sshd", got, want)
	}
}

// AC-host-new-detections-2
func TestEphemeralPortsCountOncePerProgram(t *testing.T) {
	proc := listenerProc(t)
	writeFile(t, filepath.Join(proc, "sys", "net", "ipv4", "ip_local_port_range"), "32768\t60999\n")
	w := learned(proc, tcpListener(710, "/opt/learned/agent", 33000))

	w.open(tcpListener(710, "/opt/learned/agent", 34000))
	w.open(tcpListener(700, javaServer, 40000))
	w.open(tcpListener(700, javaServer, 45000))
	w.open(tcpListener(720, "/opt/other/server", 45000))
	w.open(tcpListener(700, javaServer, 8081))
	w.open(tcpListener(700, javaServer, 61000))

	if got, want := listenerPorts(w.hits.all()), []uint16{40000, 45000, 8081, 61000}; !reflect.DeepEqual(got, want) {
		t.Errorf("hit ports %v, want %v", got, want)
	}
}

// AC-host-new-detections-2
func TestWithoutAPortRangeFileTheKernelDefaultRangeIsEphemeral(t *testing.T) {
	w := learned(listenerProc(t))

	w.open(tcpListener(700, javaServer, 32768))
	w.open(tcpListener(700, javaServer, 60999))
	w.open(tcpListener(700, javaServer, 32767))

	if got, want := listenerPorts(w.hits.all()), []uint16{32768, 32767}; !reflect.DeepEqual(got, want) {
		t.Errorf("hit ports %v, want %v", got, want)
	}
}

// AC-host-new-detections-2
func TestAFailedReadStartsNoLearningPeriod(t *testing.T) {
	w := newListenerWatch(listenerProc(t))
	w.listening.err = errNoIterator
	w.detector.CheckListeners()
	w.clock.now = ruleClock.Add(10 * time.Minute)
	w.listening.err = nil
	w.detector.CheckListeners()
	w.clock.now = ruleClock.Add(rules.ListenerLearning + time.Minute)
	w.open(tcpListener(700, webServer, 4444))
	if got := listenerHits(w.hits.all()); len(got) != 0 {
		t.Fatalf("hits %+v, want none 16 minutes after a failed read and 6 after the first good one", got)
	}

	w.clock.now = ruleClock.Add(10*time.Minute + rules.ListenerLearning)
	w.open(tcpListener(700, webServer, 4445))

	if got, want := listenerPorts(w.hits.all()), []uint16{4445}; !reflect.DeepEqual(got, want) {
		t.Errorf("hit ports %v, want %v", got, want)
	}
}

// AC-host-new-detections-2
func TestAnOwnerTheIteratorCouldNotNameIsReadFromProc(t *testing.T) {
	proc := fakeProc(t, map[uint32]procEntry{
		730: {uid: "1000", ppid: "1", exe: "/opt/deep/server"},
		731: {uid: "1000", ppid: "1", comm: "hidden"},
	})
	w := learned(proc)
	deep := tcpListener(730, "", 7000)
	hidden := tcpListener(731, "", 7001)
	gone := tcpListener(732, "", 7002)

	w.open(deep, hidden, gone)

	var executables []string
	for _, hit := range listenerHits(w.hits.all()) {
		executables = append(executables, hit.Chain[0].Executable)
	}
	if want := []string{"/opt/deep/server", "[hidden]"}; !reflect.DeepEqual(executables, want) {
		t.Errorf("executables %v, want %v", executables, want)
	}
}

// AC-host-new-detections-2
func TestPastTheKnownCapANewListenerFiresWithoutBeingKept(t *testing.T) {
	var sockets []sensor.Socket
	for port := range rules.MaxKnownListeners {
		sockets = append(sockets, tcpListener(700, webServer, uint16(1000+port)))
	}
	w := learned(listenerProc(t), sockets...)

	w.open(tcpListener(700, javaServer, 9999))
	w.open()

	if got, want := listenerPorts(w.hits.all()), []uint16{9999, 9999}; !reflect.DeepEqual(got, want) {
		t.Errorf("hit ports %v, want %v: reported at each read, never kept", got, want)
	}
}

// AC-host-new-detections-3
func TestAPathExceptionSkipsItsListenerInTheHostNamespaceOnly(t *testing.T) {
	w := learned(listenerProc(t))
	switches := &rules.Switches{}
	if _, ignored := switches.Except([]rules.Exception{
		{Rule: rules.UnexpectedListener, Path: webServer},
		{Rule: rules.UnexpectedListener, Parent: "/usr/bin/bash", Path: javaServer},
	}); ignored != 1 {
		t.Fatalf("%d exceptions ignored, want 1: the rule takes a path and no parent", ignored)
	}
	w.detector.Switches = switches
	inContainer := tcpListener(701, webServer, 4445)
	inContainer.Executable.MountNS = shellContainerNS
	deleted := tcpListener(702, webServer, 4446)
	deleted.Deleted = true

	w.open(tcpListener(700, webServer, 4444), inContainer, deleted, tcpListener(703, javaServer, 4447))

	if got, want := sortedPorts(listenerPorts(w.hits.all())), []uint16{4445, 4446, 4447}; !reflect.DeepEqual(got, want) {
		t.Errorf("hit ports %v, want %v", got, want)
	}
}

// AC-host-new-detections-3
func TestWithTheRuleOffTheIteratorIsNotReadAndTurningItOnLearnsAgain(t *testing.T) {
	w := learned(listenerProc(t))
	switches := &rules.Switches{}
	switches.Set([]string{rules.UnexpectedListener})
	w.detector.Switches = switches
	calls := w.listening.calls

	w.open(tcpListener(700, webServer, 4444))
	if got := listenerHits(w.hits.all()); len(got) != 0 || w.listening.calls != calls {
		t.Fatalf("hits %+v after %d more reads, want none and no read with the rule off", got, w.listening.calls-calls)
	}

	switches.Set(nil)
	w.open(tcpListener(700, webServer, 4445))
	if got := listenerHits(w.hits.all()); len(got) != 0 {
		t.Fatalf("hits %+v right after turning the rule on, want none while it learns again", got)
	}
	w.clock.now = w.clock.now.Add(rules.ListenerLearning)
	w.open(tcpListener(700, webServer, 4446))

	if got, want := listenerPorts(w.hits.all()), []uint16{4446}; !reflect.DeepEqual(got, want) {
		t.Errorf("hit ports %v, want %v", got, want)
	}
}

type countingListeners struct {
	mu    sync.Mutex
	calls int
}

func (c *countingListeners) listening() ([]sensor.Socket, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.calls++
	return nil, nil
}

func (c *countingListeners) count() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.calls
}

// AC-host-new-detections-1
func TestRunReadsTheListenersOnItsInterval(t *testing.T) {
	hits := &hitLog{}
	counting := &countingListeners{}
	detector := rules.NewDetector(fakeProc(t, nil), agentPID, time.Now, testUsers, hits.report)
	if detector.ListenerEvery != rules.ListenerPollInterval {
		t.Errorf("listener interval %s, want %s by default", detector.ListenerEvery, rules.ListenerPollInterval)
	}
	detector.ListenerEvery = time.Millisecond
	detector.Listening = counting.listening
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go detector.Run(ctx, quietLog())

	for range 2000 {
		if counting.count() >= 2 {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Errorf("%d listener reads, want at least 2", counting.count())
}
