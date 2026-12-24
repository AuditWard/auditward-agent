package tests

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net/netip"
	"reflect"
	"testing"

	"github.com/AuditWard/auditward-agent/internal/client"
	"github.com/AuditWard/auditward-agent/internal/inventory"
	"github.com/AuditWard/auditward-agent/internal/sensor"
	"github.com/cilium/ebpf"
)

const (
	afInet   = 2
	afInet6  = 10
	protoTCP = 6
	protoUDP = 17
	sshdPath = "/usr/sbin/sshd"
	nginx    = "/usr/sbin/nginx"
	dhclient = "/usr/sbin/dhclient"
)

func listenerRecord(t *testing.T, header sensor.ListenerHeader, path string) []byte {
	t.Helper()
	components, used := walked(path)
	header.PathLen = used
	var buf bytes.Buffer
	if err := binary.Write(&buf, binary.NativeEndian, header); err != nil {
		t.Fatal(err)
	}
	for _, c := range components[:used] {
		buf.WriteByte(byte(c))
	}
	return buf.Bytes()
}

func header(family uint16, protocol uint16, address string, port uint16, pid uint32) sensor.ListenerHeader {
	h := sensor.ListenerHeader{Pid: pid, MntNs: hostMountNS, Family: family, Protocol: protocol, Port: port, SockInode: 7000 + uint64(pid)}
	addr := netip.MustParseAddr(address)
	if addr.Is4() {
		raw := addr.As4()
		copy(h.Addr[:], raw[:])
	} else {
		raw := addr.As16()
		copy(h.Addr[:], raw[:])
	}
	return h
}

func socket(protocol inventory.Protocol, address string, port uint16, pid uint32, path string) sensor.Socket {
	return sensor.Socket{
		Protocol:   protocol,
		Address:    netip.MustParseAddr(address),
		Port:       port,
		PID:        pid,
		Executable: sensor.Executable{MountNS: hostMountNS, Path: path},
	}
}

// AC-host-runtime-facts-1
func TestTheCommittedObjectHoldsTheSocketIterator(t *testing.T) {
	spec, err := sensor.SocketsSpec()
	if err != nil {
		t.Fatal(err)
	}

	program, ok := spec.Programs[sensor.SocketsProgram]
	if !ok {
		t.Fatalf("no program %s in the object", sensor.SocketsProgram)
	}
	if program.Type != ebpf.Tracing || program.AttachType != ebpf.AttachTraceIter || program.SectionName != "iter/task_file" {
		t.Errorf("%s is %v/%v in %q, want a task_file iterator", sensor.SocketsProgram, program.Type, program.AttachType,
			program.SectionName)
	}
	if program.License != "GPL" {
		t.Errorf("license %q, want GPL", program.License)
	}
	scratch, ok := spec.Maps[sensor.ScratchMap]
	if !ok || scratch.Type != ebpf.PerCPUArray || scratch.MaxEntries != 1 {
		t.Errorf("scratch map %+v, want a one-slot per-CPU array", scratch)
	}
}

// AC-host-runtime-facts-1
func TestTheRecordHeaderMatchesTheProgramsLayout(t *testing.T) {
	if got := binary.Size(sensor.ListenerHeader{}); got != 48 {
		t.Fatalf("header is %d bytes, want 48", got)
	}
	if sensor.ListenerHeaderBytes != binary.Size(sensor.ListenerHeader{}) {
		t.Fatalf("ListenerHeaderBytes is %d, want the header's size", sensor.ListenerHeaderBytes)
	}
	kernel := reflect.TypeFor[sensor.RawListener]()
	path, ok := kernel.FieldByName("Path")
	if !ok || path.Offset != uintptr(sensor.ListenerHeaderBytes) {
		t.Fatalf("the program's path starts at %d, want right after the header", path.Offset)
	}
	ours := reflect.TypeFor[sensor.ListenerHeader]()
	for i := range ours.NumField() {
		field := ours.Field(i)
		theirs, ok := kernel.FieldByName(field.Name)
		if !ok || theirs.Offset != field.Offset || theirs.Type.Size() != field.Type.Size() {
			t.Errorf("header field %s at %d (%d bytes) does not match the program's", field.Name, field.Offset,
				field.Type.Size())
		}
	}
}

// AC-host-runtime-facts-2
func TestListenerRecordsDecodeWithTheirOwner(t *testing.T) {
	var stream []byte
	stream = append(stream, listenerRecord(t, header(afInet, protoTCP, "0.0.0.0", 22, 812), sshdPath)...)
	stream = append(stream, listenerRecord(t, header(afInet6, protoTCP, "::", 443, 900), nginx)...)
	stream = append(stream, listenerRecord(t, header(afInet, protoUDP, "10.0.2.15", 68, 640), dhclient)...)

	got, err := sensor.DecodeSockets(stream)

	if err != nil {
		t.Fatal(err)
	}
	want := []sensor.Socket{
		socket(inventory.TCP, "0.0.0.0", 22, 812, sshdPath),
		socket(inventory.TCP, "::", 443, 900, nginx),
		socket(inventory.UDP, "10.0.2.15", 68, 640, dhclient),
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v\nwant %+v", got, want)
	}
}

// AC-host-runtime-facts-2
func TestAListenerWhoseOwnerPathWasCutHasNoExecutable(t *testing.T) {
	cut := header(afInet, protoTCP, "0.0.0.0", 8080, 77)
	cut.Flags = sensor.FlagTruncated

	got, err := sensor.DecodeSockets(listenerRecord(t, cut, "/very/deep/partial"))

	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Executable != (sensor.Executable{MountNS: hostMountNS}) || got[0].Port != 8080 {
		t.Errorf("got %+v, want the port with an empty executable", got)
	}
}

// AC-host-runtime-facts-2
func TestACutOrOverlongListenerStreamIsAnError(t *testing.T) {
	whole := listenerRecord(t, header(afInet, protoTCP, "0.0.0.0", 22, 812), sshdPath)
	overlong := header(afInet, protoTCP, "0.0.0.0", 22, 812)
	overlong.PathLen = 4096
	var buf bytes.Buffer
	if err := binary.Write(&buf, binary.NativeEndian, overlong); err != nil {
		t.Fatal(err)
	}
	buf.Write(make([]byte, 4096))

	for name, stream := range map[string][]byte{
		"inside the header": whole[:sensor.ListenerHeaderBytes-1],
		"inside the path":   whole[:len(whole)-2],
		"overlong path":     buf.Bytes(),
	} {
		t.Run(name, func(t *testing.T) {
			if got, err := sensor.DecodeSockets(stream); err == nil || !errors.Is(err, sensor.ErrBadRecord) && !errors.Is(err, sensor.ErrShortRecord) {
				t.Errorf("decoded %+v with error %v, want a short or bad record error", got, err)
			}
		})
	}
}

// AC-host-runtime-facts-3
func TestListeningPortsAreKeptOncePerProgramWithoutLoopback(t *testing.T) {
	sockets := []sensor.Socket{
		socket(inventory.TCP, "0.0.0.0", 22, 812, sshdPath),
		socket(inventory.TCP, "0.0.0.0", 22, 813, sshdPath),
		socket(inventory.TCP, "127.0.0.1", 5432, 1200, "/usr/lib/postgresql/16/bin/postgres"),
		socket(inventory.TCP, "::1", 631, 1300, "/usr/sbin/cupsd"),
		socket(inventory.TCP, "::ffff:127.0.0.1", 8125, 1400, "/usr/bin/statsd"),
		socket(inventory.UDP, "127.0.0.53", 53, 500, "/usr/lib/systemd/systemd-resolved"),
		socket(inventory.TCP, "::", 443, 900, nginx),
		socket(inventory.TCP, "::", 443, 901, nginx),
		socket(inventory.UDP, "0.0.0.0", 68, 640, dhclient),
	}

	got := client.SocketPorts(sockets)

	want := []client.ListeningPort{
		{Protocol: "udp", Family: "ipv4", Address: "0.0.0.0", Port: 68, Executable: dhclient, MountNS: hostMountNS},
		{Protocol: "tcp", Family: "ipv6", Address: "::", Port: 443, Executable: nginx, MountNS: hostMountNS},
		{Protocol: "tcp", Family: "ipv4", Address: "0.0.0.0", Port: 22, Executable: sshdPath, MountNS: hostMountNS},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v\nwant %+v", got, want)
	}
}

// AC-host-runtime-facts-3
func TestAPortWithAnUnknownOwnerSortsFirst(t *testing.T) {
	unknown := socket(inventory.TCP, "0.0.0.0", 9000, 1, "")
	unknown.Executable = sensor.Executable{}

	got := client.SocketPorts([]sensor.Socket{socket(inventory.TCP, "0.0.0.0", 22, 812, sshdPath), unknown})

	if len(got) != 2 || got[0].Executable != "" || got[0].Port != 9000 {
		t.Errorf("got %+v, want the unknown owner first", got)
	}
}
