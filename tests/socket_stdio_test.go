package tests

import (
	"encoding/binary"
	"net/netip"
	"reflect"
	"testing"

	"github.com/AuditWard/auditward-agent/internal/inventory"
	"github.com/AuditWard/auditward-agent/internal/rules"
	"github.com/AuditWard/auditward-agent/internal/sensor"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/btf"
)

const (
	afUnix    = 1
	protoSCTP = 132
	sockRaw   = 3
)

func stdioRecord(family uint16, protocol uint16, remote []byte, remotePort uint16, localPort uint16) sensor.RawEvent {
	raw := execEvent(execPID, hostMountNS, shellPath)
	raw.StdioFamily = family
	raw.StdioProtocol = protocol
	copy(raw.StdioRemote[:], remote)
	raw.StdioRemotePort = remotePort
	raw.StdioLocalPort = localPort
	return raw
}

// AC-agent-socket-stdio-2
func TestAnExecRecordDecodesTheSocketOnStdinOrStdout(t *testing.T) {
	cases := []struct {
		name string
		raw  sensor.RawEvent
		want *sensor.StdioSocket
	}{
		{
			"tcp over IPv4",
			stdioRecord(afInet, protoTCP, []byte{10, 0, 0, 5}, 4444, 46000),
			&sensor.StdioSocket{Protocol: inventory.TCP, Remote: netip.MustParseAddr("10.0.0.5"), RemotePort: 4444, LocalPort: 46000},
		},
		{
			"udp over IPv6",
			stdioRecord(afInet6, protoUDP, netip.MustParseAddr("2001:db8::1").AsSlice(), 53, 40000),
			&sensor.StdioSocket{Protocol: inventory.UDP, Remote: netip.MustParseAddr("2001:db8::1"), RemotePort: 53, LocalPort: 40000},
		},
		{
			"mptcp counts as tcp",
			stdioRecord(afInet, protoMPTCP, []byte{192, 0, 2, 7}, 443, 50000),
			&sensor.StdioSocket{Protocol: inventory.TCP, Remote: netip.MustParseAddr("192.0.2.7"), RemotePort: 443, LocalPort: 50000},
		},
		{
			"a listening socket with no remote",
			stdioRecord(afInet, protoTCP, nil, 0, 8080),
			&sensor.StdioSocket{Protocol: inventory.TCP, Remote: netip.MustParseAddr("0.0.0.0"), LocalPort: 8080},
		},
		{"no socket", stdioRecord(0, 0, nil, 0, 0), nil},
		{"a unix family", stdioRecord(afUnix, protoTCP, []byte{10, 0, 0, 5}, 4444, 1), nil},
		{"another protocol", stdioRecord(afInet, protoSCTP, []byte{10, 0, 0, 5}, 4444, 1), nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := sensor.DecodeEvent(encodeEvent(t, c.raw))

			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got.Stdio, c.want) {
				t.Errorf("socket %+v, want %+v", got.Stdio, c.want)
			}
			if got.PID != execPID || got.Path != shellPath {
				t.Errorf("event %+v, want the rest of the exec kept", got)
			}
		})
	}
}

// AC-agent-socket-stdio-2
func TestAnExitRecordNeverCarriesASocket(t *testing.T) {
	raw := stdioRecord(afInet, protoTCP, []byte{10, 0, 0, 5}, 4444, 46000)
	raw.Kind = uint32(sensor.KindExit)

	got, err := sensor.DecodeEvent(encodeEvent(t, raw))

	if err != nil || got.Stdio != nil {
		t.Errorf("exit decoded as %+v (error %v), want no socket", got, err)
	}
}

func stdioExec(pid uint32, uid uint32, path string, socket *sensor.StdioSocket, parents ...uint32) sensor.Event {
	event := procExec(pid, uid, path, parents...)
	event.Stdio = socket
	return event
}

func tcpStdio(remote string, remotePort uint16, localPort uint16) *sensor.StdioSocket {
	return &sensor.StdioSocket{Protocol: inventory.TCP, Remote: netip.MustParseAddr(remote), RemotePort: remotePort, LocalPort: localPort}
}

// AC-agent-socket-stdio-3
func TestAShellWithASocketInItsEventFiresWithoutReadingProc(t *testing.T) {
	cases := []struct {
		name   string
		socket *sensor.StdioSocket
		remote *rules.Remote
	}{
		{"tcp over IPv4", tcpStdio("10.0.0.5", 4444, 46000), &rules.Remote{IP: "10.0.0.5", Port: 4444}},
		{"an IPv4-mapped address", tcpStdio("::ffff:10.0.0.6", 443, 46001), &rules.Remote{IP: "10.0.0.6", Port: 443}},
		{"IPv6", tcpStdio("2001:db8::1", 4444, 46002), &rules.Remote{IP: "2001:db8::1", Port: 4444}},
		{
			"connected udp",
			&sensor.StdioSocket{Protocol: inventory.UDP, Remote: netip.MustParseAddr("10.0.0.5"), RemotePort: 53, LocalPort: 40000},
			&rules.Remote{IP: "10.0.0.5", Port: 53},
		},
		{"no remote port", tcpStdio("0.0.0.0", 0, 8080), nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			proc := fakeProc(t, map[uint32]procEntry{400: {uid: "1000", exe: "/opt/app/worker"}})
			detector, hits := serviceDetector(proc, nil)

			detector.Handle(stdioExec(500, 65534, "/usr/bin/bash", c.socket, 400, 1))

			hit, ok := serviceHitFor(hits.all(), 500)
			if !ok {
				t.Fatalf("hits %+v, want one from the event's socket with no /proc entry for the shell", hits.all())
			}
			if !reflect.DeepEqual(hit.Remote, c.remote) {
				t.Errorf("remote %+v, want %+v", hit.Remote, c.remote)
			}
		})
	}
}

// AC-agent-socket-stdio-3
func TestTheEventsSocketWinsOverProc(t *testing.T) {
	proc := fakeProc(t, map[uint32]procEntry{
		500: {
			uid: "1000",
			fds: map[string]string{"0": "socket:[1111]", "1": "socket:[1111]"},
			net: map[string]string{"tcp": socketTableHeader + socketRow("0100007F:1F90", "0900000A:01BB", "01", "1111")},
		},
	})
	detector, hits := serviceDetector(proc, nil)

	detector.Handle(stdioExec(500, 1000, "/usr/bin/bash", tcpStdio("10.0.0.5", 4444, 46000), 400, 1))

	hit, ok := serviceHitFor(hits.all(), 500)
	if !ok {
		t.Fatalf("hits %+v, want one", hits.all())
	}
	if want := (&rules.Remote{IP: "10.0.0.5", Port: 4444}); !reflect.DeepEqual(hit.Remote, want) {
		t.Errorf("remote %+v, want the event's %+v, not the /proc table's", hit.Remote, want)
	}
}

// AC-agent-socket-stdio-4
func TestAnEventWithNoSocketFallsBackToProc(t *testing.T) {
	proc := fakeProc(t, map[uint32]procEntry{
		500: {
			uid: "1000",
			fds: map[string]string{"0": "socket:[1111]", "1": "socket:[1111]"},
			net: map[string]string{"tcp": socketTableHeader + socketRow("0100007F:1F90", "0900000A:01BB", "01", "1111")},
		},
	})
	detector, hits := serviceDetector(proc, nil)

	detector.Handle(stdioExec(500, 1000, "/usr/bin/bash", nil, 400, 1))
	detector.Handle(stdioExec(501, 1000, "/usr/bin/bash", nil, 400, 1))

	hit, ok := serviceHitFor(hits.all(), 500)
	if !ok {
		t.Fatalf("hits %+v, want one from the /proc tables", hits.all())
	}
	if want := (&rules.Remote{IP: "10.0.0.9", Port: 443}); !reflect.DeepEqual(hit.Remote, want) {
		t.Errorf("remote %+v, want %+v", hit.Remote, want)
	}
	if _, ok := serviceHitFor(hits.all(), 501); ok {
		t.Errorf("hits %+v, want none for pid 501, which has no socket in its event or in /proc", hits.all())
	}
}

// AC-agent-socket-stdio-5
func TestPidOneSuppressesAnEventSocketOnlyWhenItListensOnItsLocalPort(t *testing.T) {
	udp := &sensor.StdioSocket{Protocol: inventory.UDP, Remote: netip.MustParseAddr("10.0.0.5"), RemotePort: 4444, LocalPort: 2222}
	cases := []struct {
		name      string
		socket    *sensor.StdioSocket
		listening *listeners
		want      bool
	}{
		{"systemd listens on the local port", tcpStdio("10.0.0.5", 4444, 2222), &listeners{sockets: []sensor.Socket{listenerOn(1, 2222)}}, false},
		{"systemd listens on another port", tcpStdio("10.0.0.5", 4444, 2222), &listeners{sockets: []sensor.Socket{listenerOn(1, 22)}}, true},
		{"another process listens on the port", tcpStdio("10.0.0.5", 4444, 2222), &listeners{sockets: []sensor.Socket{listenerOn(300, 2222)}}, true},
		{"systemd listens on tcp, the socket is udp", udp, &listeners{sockets: []sensor.Socket{listenerOn(1, 2222)}}, true},
		{"no iterator", tcpStdio("10.0.0.5", 4444, 2222), nil, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			detector, hits := serviceDetector(fakeProc(t, nil), c.listening)

			detector.Handle(stdioExec(500, 0, "/usr/bin/dash", c.socket, 1))

			if _, got := serviceHitFor(hits.all(), 500); got != c.want {
				t.Errorf("hit %v, want %v (hits %+v)", got, c.want, hits.all())
			}
		})
	}
}

// AC-agent-socket-stdio-5
func TestAnEventSocketKeepsTheExcludedParentsAndTheNameCheck(t *testing.T) {
	socket := tcpStdio("10.0.0.5", 4444, 46000)
	proc := fakeProc(t, map[uint32]procEntry{410: {uid: "0", exe: "/usr/sbin/sshd", mountNS: "mnt:[4026532999]"}})
	detector, hits := serviceDetector(proc, nil)
	detector.Handle(hostExec(400, 0, "/usr/lib/systemd/systemd", 1))
	detector.Handle(procExec(420, 1000, "/usr/sbin/sshd", 1))

	detector.Handle(stdioExec(500, 0, "/usr/bin/curl", socket, 420, 1))
	detector.Handle(stdioExec(501, 0, "/usr/bin/dash", socket, 400, 1))
	detector.Handle(stdioExec(502, 0, "/usr/bin/dash", socket, 420, 1))
	detector.Handle(stdioExec(503, 0, "/usr/bin/dash", socket, 410, 1))

	var pids []uint32
	for _, hit := range serviceHits(hits.all()) {
		pids = append(pids, hit.Chain[0].PID)
	}
	if want := []uint32{502, 503}; !reflect.DeepEqual(pids, want) {
		t.Errorf("hits for %v, want %v: not curl, not under root systemd on the host, but under a user's sshd and a "+
			"container's root sshd", pids, want)
	}
}

// sockBytesWith lays out a struct sock holding protocol and kind as the kernel does: in RHEL 8's bitfield unit, or as
// two u16 words with the bytes before them set.
func sockBytesWith(bitfield bool, protocol uint16, kind uint16) []byte {
	sock := make([]byte, sockBytes)
	if bitfield {
		unit := uint32(1)<<1 | uint32(0xf)<<4 | uint32(protocol)<<8 | uint32(kind)<<16
		binary.LittleEndian.PutUint32(sock[bitfieldUnit:], unit)
		return sock
	}
	for i := range wordOffset {
		sock[i] = 0xff
	}
	binary.LittleEndian.PutUint16(sock[wordOffset:], protocol)
	binary.LittleEndian.PutUint16(sock[wordOffset+2:], kind)
	return sock
}

// AC-agent-socket-stdio-1 AC-agent-socket-stdio-8
func TestBothProgramsReadTheSocketTypeAndProtocolOnBothLayouts(t *testing.T) {
	execSpec, err := sensor.ExecSpec()
	if err != nil {
		t.Fatal(err)
	}
	socketsSpec, err := sensor.SocketsSpec()
	if err != nil {
		t.Fatal(err)
	}
	programs := map[string]asm.Instructions{
		sensor.ExecProgram:    execSpec.Programs[sensor.ExecProgram].Instructions,
		sensor.SocketsProgram: socketsSpec.Programs[sensor.SocketsProgram].Instructions,
	}
	layouts := map[string]struct {
		sock     func() *btf.Struct
		bitfield bool
	}{"bitfield": {bitfieldSock, true}, "word": {wordSock, false}}
	for name, instructions := range programs {
		for layoutName, layout := range layouts {
			t.Run(name+" "+layoutName, func(t *testing.T) {
				kernel := kernelSpec(t, layout.sock())
				kind := relocatedRead(t, kernel, instructions, sockTypeAccess)
				protocol := relocatedRead(t, kernel, instructions, sockProtocolAccess)

				for _, socket := range []struct{ protocol, kind uint16 }{{protoTCP, sockStream}, {protoUDP, sockDgram}, {protoTCP, sockRaw}} {
					sock := sockBytesWith(layout.bitfield, socket.protocol, socket.kind)
					if got := kind.from(sock); got != uint64(socket.kind) {
						t.Errorf("sk_type read %d, want %d", got, socket.kind)
					}
					if got := protocol.from(sock); got != uint64(socket.protocol) {
						t.Errorf("sk_protocol read %d, want %d", got, socket.protocol)
					}
				}
			})
		}
	}
}
