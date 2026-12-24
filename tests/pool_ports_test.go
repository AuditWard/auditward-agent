package tests

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net/netip"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/AuditWard/auditward-agent/internal/rules"
	"github.com/AuditWard/auditward-agent/internal/sensor"
	"github.com/cilium/ebpf"
)

const (
	poolPort = 14444
	// AF_INET and AF_INET6 from the kernel's include/linux/socket.h.
	familyInet  = 2
	familyInet6 = 10
)

var poolAddress = netip.MustParseAddrPort("198.51.100.7:14444")

func connectRaw(pid uint32, family uint16, remote netip.AddrPort) sensor.RawConnection {
	raw := sensor.RawConnection{
		Kind:    uint32(sensor.KindConnect),
		Pid:     pid,
		Tid:     pid + 1,
		Uid:     execUID,
		Parents: [8]uint32{4000, 1},
		Family:  family,
		Port:    remote.Port(),
		Comm:    comm("worker"),
	}
	address := remote.Addr().AsSlice()
	copy(raw.Addr[:], address)
	return raw
}

func encodeConnection(t *testing.T, raw sensor.RawConnection) []byte {
	t.Helper()
	var buf bytes.Buffer
	if err := binary.Write(&buf, binary.NativeEndian, raw); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func connectEvent(pid uint32, uid uint32, remote netip.AddrPort, parents ...uint32) sensor.Event {
	return sensor.Event{Kind: sensor.KindConnect, PID: pid, Thread: pid, UID: uid, Comm: "worker", Parents: parents, Remote: remote}
}

func acceptAll(netip.Addr) bool {
	return true
}

// AC-agent-miner-pool-ports-1
func TestTheCommittedObjectHoldsTheConnectProgramAndItsPortMap(t *testing.T) {
	spec, err := sensor.ExecSpec()
	if err != nil {
		t.Fatal(err)
	}

	program, ok := spec.Programs[sensor.ConnectProgram]
	if !ok {
		t.Fatalf("no program %s in the object", sensor.ConnectProgram)
	}
	if program.Type != ebpf.Tracing || program.SectionName != "tp_btf/inet_sock_set_state" || program.License != "GPL" {
		t.Errorf("%s is %v in %q under %q, want a GPL tracing program in tp_btf/inet_sock_set_state",
			sensor.ConnectProgram, program.Type, program.SectionName, program.License)
	}
	flags, ok := spec.Maps[sensor.ConnectFlagsMap]
	if !ok || flags.Type != ebpf.Array || flags.MaxEntries != 1 || flags.ValueSize != 4 {
		t.Errorf("flag map %+v, want a one-slot array of one 32-bit flag word", flags)
	}
	ports, ok := spec.Maps[sensor.ConnectPortsMap]
	if !ok || ports.Type != ebpf.Hash || ports.KeySize != 2 || ports.MaxEntries != sensor.MaxConnectPorts || sensor.MaxConnectPorts > 64 {
		t.Errorf("port map %+v, want a hash map of at most 64 two-byte ports", ports)
	}
}

// AC-agent-miner-pool-ports-2
func TestAConnectRecordDecodesWithItsProcessAndRemote(t *testing.T) {
	got, err := sensor.DecodeEvent(encodeConnection(t, connectRaw(execPID, familyInet, poolAddress)))
	if err != nil {
		t.Fatal(err)
	}

	want := sensor.Event{
		Kind:    sensor.KindConnect,
		PID:     execPID,
		Thread:  execPID + 1,
		UID:     execUID,
		Parents: []uint32{4000, 1},
		Comm:    "worker",
		Remote:  poolAddress,
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("decoded %+v\nwant %+v", got, want)
	}
}

// AC-agent-miner-pool-ports-2
func TestAnIPv6ConnectRecordKeepsItsAddressAndAMappedOneReadsAsIPv4(t *testing.T) {
	for _, c := range []struct {
		remote string
		want   string
	}{
		{"[2001:db8::7]:20128", "[2001:db8::7]:20128"},
		{"[::ffff:198.51.100.7]:14444", "198.51.100.7:14444"},
	} {
		got, err := sensor.DecodeEvent(encodeConnection(t, connectRaw(execPID, familyInet6, netip.MustParseAddrPort(c.remote))))
		if err != nil {
			t.Fatal(err)
		}
		if got.Kind != sensor.KindConnect || got.Remote != netip.MustParseAddrPort(c.want) {
			t.Errorf("%s decoded as %v %s, want a connect to %s", c.remote, got.Kind, got.Remote, c.want)
		}
	}
}

// AC-agent-miner-pool-ports-2
func TestAShortConnectRecordIsAnError(t *testing.T) {
	record := encodeConnection(t, connectRaw(execPID, familyInet, poolAddress))

	if _, err := sensor.DecodeEvent(record[:len(record)-1]); !errors.Is(err, sensor.ErrShortRecord) {
		t.Errorf("short connect record: %v, want ErrShortRecord", err)
	}
	if _, err := sensor.DecodeEvent(record[:3]); !errors.Is(err, sensor.ErrShortRecord) {
		t.Errorf("record without a kind: %v, want ErrShortRecord", err)
	}
}

// AC-agent-miner-pool-ports-2
func TestAConnectEventReachesObserveButNeverTheExecutablesSet(t *testing.T) {
	clk := &steppedClock{now: sensorStart}
	runner := newExec(clk)
	var observed []sensor.Event
	runner.Observe = func(event sensor.Event) { observed = append(observed, event) }

	runner.Handle(encodeConnection(t, connectRaw(execPID, familyInet, poolAddress)))

	if len(observed) != 1 || observed[0].Kind != sensor.KindConnect {
		t.Errorf("observed %+v, want the connect event", observed)
	}
	if got := runner.Executables(clk.now); len(got) != 0 {
		t.Errorf("executables %+v, want none from a connect event", got)
	}
}

// AC-agent-miner-pool-ports-3
func TestThePoolPortListIsTheConservativeOneAndFitsTheMap(t *testing.T) {
	want := []uint16{
		10016, 10032, 10064, 10128, 10512, 11024, 12048, 13333, 14096, 14444, 14445, 14446, 15555, 18192, 20004, 20008,
		20016, 20032, 20064, 20128, 20256, 20512, 21024, 22048, 23333, 24096, 28192,
	}
	got := slices.Sorted(slices.Values(rules.PoolPorts))

	if !reflect.DeepEqual(got, want) {
		t.Errorf("pool ports %v\nwant %v", got, want)
	}
	if len(rules.PoolPorts) > sensor.MaxConnectPorts {
		t.Errorf("%d pool ports, more than the %d the map holds", len(rules.PoolPorts), sensor.MaxConnectPorts)
	}
	for _, common := range []uint16{80, 443, 3333, 4444, 5555, 7777, 8080, 9000, 9999, 10256, 17777, 19999, 20000} {
		if slices.Contains(rules.PoolPorts, common) {
			t.Errorf("port %d is listed, but other software uses it", common)
		}
	}
}

// AC-agent-miner-pool-ports-4
func TestAConnectionToAPoolPortFiresWithTheChainRemoteAndCommandLine(t *testing.T) {
	proc := fakeProc(t, map[uint32]procEntry{
		500: {uid: "1000", cmdline: procArgs("/opt/app/worker", "--config", "c.json", "--token", "abc123")},
		300: {uid: "0", exe: "/usr/lib/systemd/systemd", cmdline: procArgs("/sbin/init")},
	})
	detector, hits := newTestDetector(proc)
	detector.Handle(procExec(500, 1000, "/opt/app/worker", 300))

	detector.Handle(connectEvent(500, 1000, poolAddress, 300))

	got := hits.all()
	if len(got) != 1 {
		t.Fatalf("%d hits, want 1: %+v", len(got), got)
	}
	want := rules.Hit{
		Rule:       rules.CryptoMiner,
		ObservedAt: ruleClock,
		Count:      1,
		Chain: []rules.Step{
			{PID: 500, Executable: "/opt/app/worker", User: "deploy"},
			{PID: 300, Executable: "/usr/lib/systemd/systemd", User: "root"},
		},
		Remote:      &rules.Remote{IP: "198.51.100.7", Port: poolPort},
		CommandLine: "/opt/app/worker --config c.json --token [redacted]",
	}
	if !reflect.DeepEqual(got[0], want) {
		t.Errorf("hit %+v\nwant %+v", got[0], want)
	}
}

// AC-agent-miner-pool-ports-4
func TestAConnectingProcessTheDetectorCannotNameShowsItsComm(t *testing.T) {
	detector, hits := newTestDetector(fakeProc(t, map[uint32]procEntry{
		610: {uid: "0", comm: "kworker"},
	}))

	detector.Handle(connectEvent(600, 0, netip.MustParseAddrPort("[2001:db8::7]:20128")))
	detector.Handle(connectEvent(610, 0, poolAddress))

	got := hits.all()
	if len(got) != 2 {
		t.Fatalf("%d hits, want 2: %+v", len(got), got)
	}
	if want := []rules.Step{{PID: 600, Executable: "[worker]", User: "root"}}; !reflect.DeepEqual(got[0].Chain, want) {
		t.Errorf("chain %+v, want %+v from the event's comm", got[0].Chain, want)
	}
	if want := (&rules.Remote{IP: "2001:db8::7", Port: 20128}); !reflect.DeepEqual(got[0].Remote, want) {
		t.Errorf("remote %+v, want %+v", got[0].Remote, want)
	}
	if want := []rules.Step{{PID: 610, Executable: "[kworker]", User: "root"}}; !reflect.DeepEqual(got[1].Chain, want) {
		t.Errorf("chain %+v, want %+v from /proc", got[1].Chain, want)
	}
}

// AC-agent-miner-pool-ports-5
func TestPublicAddressRefusesLoopbackPrivateLinkLocalAndUnspecified(t *testing.T) {
	for address, want := range map[string]bool{
		"198.51.100.7":           true,
		"8.8.8.8":                true,
		"2001:db8::7":            true,
		"::ffff:198.51.100.7":    true,
		"127.0.0.1":              false,
		"127.8.9.10":             false,
		"::1":                    false,
		"::ffff:127.0.0.1":       false,
		"10.1.2.3":               false,
		"172.16.0.9":             false,
		"172.31.255.1":           false,
		"192.168.1.20":           false,
		"::ffff:192.168.1.20":    false,
		"fd12:3456::1":           false,
		"169.254.169.254":        false,
		"fe80::1":                false,
		"0.0.0.0":                false,
		"::":                     false,
		"::ffff:169.254.169.254": false,
	} {
		if got := rules.PublicAddress(netip.MustParseAddr(address)); got != want {
			t.Errorf("PublicAddress(%s) = %v, want %v", address, got, want)
		}
	}
}

// AC-agent-miner-pool-ports-5
func TestConnectionsThatCannotReachAPoolOrComeFromTheAgentMakeNoHit(t *testing.T) {
	detector, hits := newTestDetector(fakeProc(t, nil))

	for _, remote := range []string{"127.0.0.1:14444", "10.0.0.5:14444", "192.168.1.2:20128", "[fd00::1]:14444",
		"169.254.1.1:14444", "[fe80::1]:14444", "0.0.0.0:14444", "[::ffff:10.0.0.5]:14444"} {
		detector.Handle(connectEvent(500, 0, netip.MustParseAddrPort(remote), 1))
	}
	for _, port := range []uint16{443, 3333, 8080, 14443} {
		detector.Handle(connectEvent(501, 0, netip.AddrPortFrom(poolAddress.Addr(), port), 1))
	}
	detector.Handle(connectEvent(agentPID, 0, poolAddress, 1))
	detector.Handle(connectEvent(502, 0, poolAddress, agentPID, 1))

	if got := hits.all(); len(got) != 0 {
		t.Errorf("hits %+v, want none", got)
	}
}

// AC-agent-miner-pool-ports-5
func TestAnInjectedDestinationCheckDecidesWhichAddressesCount(t *testing.T) {
	detector, hits := newTestDetector(fakeProc(t, nil))
	detector.PoolDestination = acceptAll

	detector.Handle(connectEvent(500, 0, netip.MustParseAddrPort("127.0.0.1:14444"), 1))
	detector.Handle(connectEvent(501, 0, netip.MustParseAddrPort("127.0.0.1:8080"), 1))

	got := hits.all()
	if len(got) != 1 || got[0].Chain[0].PID != 500 {
		t.Errorf("hits %+v, want one for the loopback pool port only", got)
	}
}

// AC-agent-miner-pool-ports-6
func TestATurnedOffMinerRuleNeverEvaluatesConnections(t *testing.T) {
	detector, hits, switches := switchedDetector(fakeProc(t, nil), rules.CryptoMiner)
	checked := 0
	detector.PoolDestination = func(netip.Addr) bool {
		checked++
		return true
	}

	detector.Handle(connectEvent(500, 0, poolAddress, 1))

	if got := hits.all(); len(got) != 0 || checked != 0 {
		t.Errorf("hits %+v and %d destination checks, want none of either", got, checked)
	}
	switches.Set(nil)
	detector.Handle(connectEvent(501, 0, poolAddress, 1))
	if got := hits.all(); len(got) != 1 || got[0].Rule != rules.CryptoMiner || checked != 1 {
		t.Errorf("hits %+v after the rule came back on, want one crypto_miner hit", got)
	}
}

func connectHit(at time.Duration, remote string) rules.Hit {
	hit := rules.Hit{
		Rule:       rules.CryptoMiner,
		ObservedAt: ruleClock.Add(at),
		Count:      1,
		Chain:      []rules.Step{{PID: 9, Executable: "/opt/app/worker", User: "root"}, {PID: 1, Executable: "/sbin/init", User: "root"}},
	}
	if remote != "" {
		address := netip.MustParseAddrPort(remote)
		hit.Remote = &rules.Remote{IP: address.Addr().String(), Port: address.Port()}
	}
	return hit
}

// AC-agent-miner-pool-ports-7
func TestConnectHitsMergeByRemoteAddressAndApartFromTheExecHit(t *testing.T) {
	merger := rules.NewMerger()

	first := connectHit(0, "198.51.100.7:14444")
	queued := merger.Add(first)
	counted := merger.Add(connectHit(time.Minute, "198.51.100.7:14444"))
	otherPort := connectHit(2*time.Minute, "198.51.100.7:20128")
	countedPort := merger.Add(otherPort)
	otherHost := connectHit(time.Minute, "198.51.100.8:14444")
	exec := connectHit(time.Minute, "")

	if !reflect.DeepEqual(queued, []rules.Hit{first}) || len(counted) != 0 || len(countedPort) != 0 {
		t.Errorf("queued %+v, %+v and %+v, want the first at once and the same address on any port only counted",
			queued, counted, countedPort)
	}
	for _, hit := range []rules.Hit{otherHost, exec} {
		if got := merger.Add(hit); !reflect.DeepEqual(got, []rules.Hit{hit}) {
			t.Errorf("hit to %+v queued %+v, want its own window", hit.Remote, got)
		}
	}
	closed := merger.Flush(ruleClock.Add(10 * time.Minute))
	if len(closed) != 1 || closed[0].Count != 2 || !reflect.DeepEqual(closed[0].Remote, otherPort.Remote) {
		t.Errorf("flush gave %+v, want one merged hit of 2 for the first address, with the last port", closed)
	}
}

// AC-agent-miner-pool-ports-7
func TestAPortScanOfOneHostMakesOneHit(t *testing.T) {
	merger := rules.NewMerger()
	queued := 0

	for index, port := range rules.PoolPorts {
		remote := netip.AddrPortFrom(poolAddress.Addr(), port).String()
		queued += len(merger.Add(connectHit(time.Duration(index)*time.Second, remote)))
	}

	if queued != 1 {
		t.Errorf("a scan of every pool port queued %d hits, want 1", queued)
	}
}
