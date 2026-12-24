//go:build kerneltest

package tests

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/AuditWard/auditward-agent/internal/rules"
	"github.com/AuditWard/auditward-agent/internal/sensor"
)

const (
	connectHelperEnv = "AUDITWARD_CONNECT_HELPER"
	// mappedPrefix marks a helper address to reach from an IPv6 socket through its IPv4-mapped form.
	mappedPrefix = "mapped:"
	missingHook  = "auditward_no_such_tracepoint"
)

// connectHelper opens a TCP connection to each comma-separated address in turn, prints "connected" and waits until
// its stdin closes, so the agent can still read its /proc entry.
func connectHelper() {
	var open []func() error
	for _, address := range strings.Split(os.Getenv(connectHelperEnv), ",") {
		if mapped, ok := strings.CutPrefix(address, mappedPrefix); ok {
			remote, err := net.ResolveTCPAddr("tcp4", mapped)
			if err != nil {
				fmt.Println(err)
				os.Exit(1)
			}
			file, err := mappedDial(remote)
			if err != nil {
				fmt.Println(err)
				os.Exit(1)
			}
			open = append(open, file.Close)
			continue
		}
		conn, err := net.Dial("tcp", address)
		if err != nil {
			fmt.Println(err)
			os.Exit(1)
		}
		open = append(open, conn.Close)
	}
	fmt.Println("connected")
	_, _ = bufio.NewReader(os.Stdin).ReadString('\n')
	for _, closeConn := range open {
		_ = closeConn()
	}
	os.Exit(0)
}

func listenOn(t *testing.T, network string, address string) {
	t.Helper()
	listener, err := net.Listen(network, address)
	if err != nil {
		t.Fatalf("listening on %s: %v", address, err)
	}
	t.Cleanup(func() { listener.Close() })
}

// privateLocalAddress answers an RFC 1918 address of this host, as the cloud VM's docker bridge has; the matrix VMs
// have only loopback.
func privateLocalAddress(t *testing.T) (netip.Addr, bool) {
	t.Helper()
	addresses, err := net.InterfaceAddrs()
	if err != nil {
		t.Fatal(err)
	}
	for _, address := range addresses {
		prefix, err := netip.ParsePrefix(address.String())
		if err == nil && prefix.Addr().Is4() && prefix.Addr().IsPrivate() {
			return prefix.Addr(), true
		}
	}
	t.Logf("this host has no private IPv4 address; the kernel's private-range drop is covered where one exists")
	return netip.Addr{}, false
}

// execMarker runs /bin/true and waits until its exec event arrives, so every earlier record has been read.
func execMarker(t *testing.T, events *recorder) {
	t.Helper()
	marker := exec.Command("/bin/true")
	if err := marker.Run(); err != nil {
		t.Fatal(err)
	}
	pid := uint32(marker.Process.Pid)
	if _, ok := events.find(func(e sensor.Event) bool { return e.Kind == sensor.KindExec && e.PID == pid }); !ok {
		t.Fatalf("no exec event for the marker %d", pid)
	}
}

// poolListeners listens on 127.0.0.1 at the pool port 14444 and at a free port outside the pool list, and answers
// that port.
func poolListeners(t *testing.T) uint16 {
	t.Helper()
	pool, err := net.Listen("tcp4", "127.0.0.1:"+strconv.Itoa(poolPort))
	if err != nil {
		t.Fatalf("listening on the pool port: %v", err)
	}
	t.Cleanup(func() { pool.Close() })
	other, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { other.Close() })
	port := uint16(other.Addr().(*net.TCPAddr).Port)
	if slices.Contains(rules.PoolPorts, port) {
		t.Fatalf("the free port %d is a pool port", port)
	}
	return port
}

// connectFromChild starts a copy of the test binary that connects to the other port and then to the pool port, and
// answers its pid once both connections are open.
func connectFromChild(t *testing.T, other uint16) uint32 {
	t.Helper()
	return connectTo(t, fmt.Sprintf("127.0.0.1:%d", other), fmt.Sprintf("127.0.0.1:%d", poolPort))
}

// connectTo starts a copy of the test binary that connects to each address in turn and answers its pid once all are
// open.
func connectTo(t *testing.T, addresses ...string) uint32 {
	t.Helper()
	self, err := os.Readlink("/proc/self/exe")
	if err != nil {
		t.Fatal(err)
	}
	child := exec.Command(self)
	child.Env = append(os.Environ(), connectHelperEnv+"="+strings.Join(addresses, ","))
	stdin, err := child.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := child.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		stdin.Close()
		_ = child.Process.Kill()
		_ = child.Wait()
	})
	line, err := bufio.NewReader(stdout).ReadString('\n')
	if err != nil || strings.TrimSpace(line) != "connected" {
		t.Fatalf("the connect helper answered %q (%v)", line, err)
	}
	return uint32(child.Process.Pid)
}

// startPoolSensor starts the exec sensor watching the pool ports. allowLoopback is the test-only switch that lets the
// kernel pass loopback destinations.
func startPoolSensor(t *testing.T, observe func(sensor.Event), allowLoopback bool) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	runner := &sensor.Exec{
		Log: quietLog(), Now: time.Now, Seen: sensor.NewExecutables(), Observe: observe, Ports: rules.PoolPorts,
		AllowLoopback: allowLoopback,
	}
	if err := runner.Start(ctx); err != nil {
		t.Fatalf("loading the exec program: %v", err)
	}
}

func startPoolDetector(t *testing.T, destination func(netip.Addr) bool) *hitLog {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	hits := &hitLog{}
	detector := rules.NewDetector("/proc", 0, time.Now, rules.SystemUsers(), hits.report)
	detector.PoolDestination = destination
	go detector.Run(ctx, quietLog())
	startPoolSensor(t, detector.Observe, true)
	return hits
}

// AC-agent-miner-pool-ports-8
func TestKernelOnlyAConnectToAPoolPortReachesTheSensor(t *testing.T) {
	events := &recorder{}
	startPoolSensor(t, events.observe, true)
	other := poolListeners(t)

	pid := connectFromChild(t, other)

	isConnect := func(e sensor.Event) bool { return e.Kind == sensor.KindConnect && e.PID == pid }
	event, ok := events.find(isConnect)
	if !ok {
		t.Fatalf("no connect event for pid %d", pid)
	}
	if got := events.matching(isConnect, 1); len(got) != 1 {
		t.Errorf("connect events %+v, want only the pool port's", got)
	}
	if want := netip.MustParseAddrPort("127.0.0.1:" + strconv.Itoa(poolPort)); event.Remote != want {
		t.Errorf("remote %s, want %s", event.Remote, want)
	}
	comm, err := os.ReadFile(filepath.Join("/proc", strconv.FormatUint(uint64(pid), 10), "comm"))
	if err != nil {
		t.Fatal(err)
	}
	if event.UID != 0 || event.Comm != strings.TrimSpace(string(comm)) {
		t.Errorf("uid %d and comm %q, want 0 and %q", event.UID, event.Comm, strings.TrimSpace(string(comm)))
	}
	if _, err := os.Stat(filepath.Join("/proc", strconv.FormatUint(uint64(pid), 10), "task", strconv.FormatUint(uint64(event.Thread), 10))); err != nil {
		t.Errorf("thread %d is not a thread of pid %d: %v", event.Thread, pid, err)
	}
	if len(event.Parents) == 0 || event.Parents[0] != uint32(os.Getpid()) {
		t.Errorf("parents %v, want the test process first", event.Parents)
	}
}

// AC-agent-miner-pool-ports-9
func TestKernelCryptoMinerFiresOnAConnectionToAPoolPort(t *testing.T) {
	hits := startPoolDetector(t, acceptAll)
	other := poolListeners(t)
	self, err := os.Readlink("/proc/self/exe")
	if err != nil {
		t.Fatal(err)
	}

	pid := connectFromChild(t, other)

	hit, ok := hits.waitFor(func(h rules.Hit) bool { return h.Rule == rules.CryptoMiner && h.Remote != nil && h.Chain[0].PID == pid })
	if !ok {
		t.Fatalf("no crypto_miner connect hit for pid %d: %+v", pid, hits.all())
	}
	root := rules.SystemUsers()(0)
	if want := (&rules.Remote{IP: "127.0.0.1", Port: poolPort}); *hit.Remote != *want {
		t.Errorf("remote %+v, want %+v", hit.Remote, want)
	}
	if len(hit.Chain) < 2 {
		t.Fatalf("chain %+v, want the child and the test process", hit.Chain)
	}
	if want := (rules.Step{PID: pid, Executable: self, User: root}); hit.Chain[0] != want {
		t.Errorf("first step %+v, want %+v", hit.Chain[0], want)
	}
	if want := (rules.Step{PID: uint32(os.Getpid()), Executable: self, User: root}); hit.Chain[1] != want {
		t.Errorf("second step %+v, want the test process %+v", hit.Chain[1], want)
	}
	for _, h := range hits.all() {
		if h.Remote != nil && h.Remote.Port == other {
			t.Errorf("hit %+v for the port outside the pool list", h)
		}
	}
}

// AC-agent-miner-pool-ports-9
func TestKernelTheDefaultDestinationCheckSkipsALoopbackPool(t *testing.T) {
	hits := startPoolDetector(t, nil)
	other := poolListeners(t)
	sleep, err := filepath.EvalSymlinks("/usr/bin/sleep")
	if err != nil {
		t.Fatal(err)
	}

	pid := connectFromChild(t, other)
	marker := exec.Command(sleep, "30")
	marker.Args[0] = "stratum+tcp://pool.example.com:3333"
	markerPID := startKept(t, marker)

	if _, ok := hits.waitFor(func(h rules.Hit) bool { return h.Chain[0].PID == markerPID }); !ok {
		t.Fatalf("no hit for the marker process %d: %+v", markerPID, hits.all())
	}
	for _, h := range hits.all() {
		if h.Remote != nil || h.Rule == rules.CryptoMiner && h.Chain[0].PID == pid {
			t.Errorf("hit %+v for a loopback connection", h)
		}
	}
}

// AC-agent-miner-pool-ports-10
func TestKernelDropsConnectionsToLocalDestinationsBeforeTheRing(t *testing.T) {
	events := &recorder{}
	startPoolSensor(t, events.observe, false)
	poolListeners(t)
	addresses := []string{"127.0.0.1:" + strconv.Itoa(poolPort), mappedPrefix + "127.0.0.1:" + strconv.Itoa(poolPort)}
	if ipv6Available(t) {
		listenOn(t, "tcp6", "[::1]:"+strconv.Itoa(poolPort))
		addresses = append(addresses, "[::1]:"+strconv.Itoa(poolPort))
	} else {
		addresses = addresses[:1]
	}
	if private, ok := privateLocalAddress(t); ok {
		target := netip.AddrPortFrom(private, poolPort).String()
		listenOn(t, "tcp4", target)
		addresses = append(addresses, target)
	}

	pid := connectTo(t, addresses...)
	execMarker(t, events)

	if got := events.matching(func(e sensor.Event) bool { return e.Kind == sensor.KindConnect && e.PID == pid }, 0); len(got) != 0 {
		t.Errorf("connect events %+v reached the sensor for %v, want none", got, addresses)
	}
}

// AC-agent-miner-pool-ports-11
func TestKernelReportsIPv6AndIPv4MappedConnections(t *testing.T) {
	if !ipv6Available(t) {
		return
	}
	events := &recorder{}
	startPoolSensor(t, events.observe, true)
	poolListeners(t)
	listenOn(t, "tcp6", "[::1]:"+strconv.Itoa(poolPort))

	pid := connectTo(t, "[::1]:"+strconv.Itoa(poolPort), mappedPrefix+"127.0.0.1:"+strconv.Itoa(poolPort))

	got := events.matching(func(e sensor.Event) bool { return e.Kind == sensor.KindConnect && e.PID == pid }, 2)
	var remotes []string
	for _, event := range got {
		remotes = append(remotes, event.Remote.String())
	}
	if want := []string{"[::1]:14444", "127.0.0.1:14444"}; !slices.Equal(remotes, want) {
		t.Errorf("remotes %v, want %v", remotes, want)
	}
}

// AC-agent-miner-pool-ports-12
func TestKernelTheExecSensorRunsWhenTheConnectProgramCannotLoad(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	var logs bytes.Buffer
	events := &recorder{}
	runner := &sensor.Exec{
		Log: slog.New(slog.NewTextHandler(&logs, nil)), Now: time.Now, Seen: sensor.NewExecutables(),
		Observe: events.observe, Ports: rules.PoolPorts, AllowLoopback: true, ConnectHook: missingHook,
	}
	if err := runner.Start(ctx); err != nil {
		t.Fatalf("the exec sensor did not start without its connect program: %v", err)
	}
	poolListeners(t)

	pid := connectTo(t, "127.0.0.1:"+strconv.Itoa(poolPort))
	execMarker(t, events)

	if got := events.matching(func(e sensor.Event) bool { return e.Kind == sensor.KindConnect && e.PID == pid }, 0); len(got) != 0 {
		t.Errorf("connect events %+v without a connect program", got)
	}
	if !strings.Contains(logs.String(), "level=WARN") || !strings.Contains(logs.String(), "connection program") {
		t.Errorf("log %q, want a warning that names the connection program", logs.String())
	}
}
