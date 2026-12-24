package tests

import (
	"bytes"
	"encoding/binary"
	"strings"
	"testing"

	"github.com/AuditWard/auditward-agent/internal/sensor"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/btf"
)

const (
	sockBytes = 1024
	// RHEL 8's 4.18.0-513: sk_protocol is bits 8 to 15 of the 32-bit unit at byte 536, between the flag bits and sk_type.
	bitfieldUnit = 536
	// A 5.6+ layout: sk_protocol is a u16 of its own, followed by sk_type.
	wordOffset = 516
	sockStream = 1
	sockDgram  = 2
	protoMPTCP = 262
	// The CO-RE accessors of sk_protocol and sk_type, the second and third members of the programs' struct sock.
	sockProtocolAccess = `Struct:"sock"[0:1],`
	sockTypeAccess     = `Struct:"sock"[0:2],`
)

// protocolRead is how the socket program reads sk_protocol once relocated: how many bytes at which offset, then a
// left and a right shift of the 64-bit value.
type protocolRead struct {
	offset, size, lshift, rshift int64
	found                        bool
}

func (r protocolRead) from(sock []byte) uint64 {
	var buf [8]byte
	copy(buf[:], sock[r.offset:r.offset+r.size])
	value := binary.LittleEndian.Uint64(buf[:])
	return value << r.lshift >> r.rshift
}

func kernelSpec(t *testing.T, sock *btf.Struct) *btf.Spec {
	t.Helper()
	builder, err := btf.NewBuilder([]btf.Type{sock}, nil)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := builder.Marshal(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	spec, err := btf.LoadSpecFromReader(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	return spec
}

func bitfieldSock() *btf.Struct {
	unit := &btf.Int{Name: "unsigned int", Size: 4}
	return &btf.Struct{Name: "sock", Size: sockBytes, Members: []btf.Member{
		{Name: "sk_padding", Type: unit, Offset: bitfieldUnit * 8, BitfieldSize: 1},
		{Name: "sk_kern_sock", Type: unit, Offset: bitfieldUnit*8 + 1, BitfieldSize: 1},
		{Name: "sk_userlocks", Type: unit, Offset: bitfieldUnit*8 + 4, BitfieldSize: 4},
		{Name: "sk_protocol", Type: unit, Offset: bitfieldUnit*8 + 8, BitfieldSize: 8},
		{Name: "sk_type", Type: unit, Offset: bitfieldUnit*8 + 16, BitfieldSize: 16},
	}}
}

func wordSock() *btf.Struct {
	word := &btf.Int{Name: "short unsigned int", Size: 2}
	return &btf.Struct{Name: "sock", Size: sockBytes, Members: []btf.Member{
		{Name: "sk_protocol", Type: word, Offset: wordOffset * 8},
		{Name: "sk_type", Type: word, Offset: wordOffset*8 + 16},
	}}
}

// relocatedProtocolRead relocates the socket program's accesses to sock.sk_protocol against the kernel and answers
// the read they make.
func relocatedProtocolRead(t *testing.T, kernel *btf.Spec) protocolRead {
	t.Helper()
	spec, err := sensor.SocketsSpec()
	if err != nil {
		t.Fatal(err)
	}
	return relocatedRead(t, kernel, spec.Programs[sensor.SocketsProgram].Instructions, sockProtocolAccess)
}

// relocatedRead relocates a program's accesses to one member of struct sock, named by its CO-RE accessor, against the
// kernel and answers the read they make. A relocation the program does not carry keeps the plain read: the local u16,
// unshifted.
func relocatedRead(t *testing.T, kernel *btf.Spec, instructions asm.Instructions, access string) protocolRead {
	t.Helper()
	var relocations []*btf.CORERelocation
	var positions []int
	for i := range instructions {
		relocation := btf.CORERelocationMetadata(&instructions[i])
		if relocation == nil {
			continue
		}
		text := relocation.String()
		if strings.Contains(text, access) {
			relocations = append(relocations, relocation)
			positions = append(positions, i)
		}
	}
	fixups, err := btf.CORERelocate(relocations, []*btf.Spec{kernel}, binary.LittleEndian,
		func(btf.Type) (btf.TypeID, error) { return 0, nil })
	if err != nil {
		t.Fatal(err)
	}
	read := protocolRead{size: 2}
	for i, fixup := range fixups {
		instruction := asm.Instruction(instructions[positions[i]])
		if err := fixup.Apply(&instruction); err != nil {
			t.Fatal(err)
		}
		kind := strings.TrimPrefix(strings.SplitN(relocations[i].String(), ",", 2)[0], "CORERelocation(")
		switch kind {
		case "byte_off":
			read.offset, read.found = instruction.Constant, true
		case "byte_sz":
			read.size = instruction.Constant
		case "lshift_u64":
			read.lshift = instruction.Constant
		case "rshift_u64":
			read.rshift = instruction.Constant
		}
	}
	if !read.found {
		t.Fatalf("the program has no relocated access %s", access)
	}
	return read
}

// AC-agent-old-kernel-iterators-4
func TestTheSocketProgramReadsAProtocolKeptInABitfield(t *testing.T) {
	read := relocatedProtocolRead(t, kernelSpec(t, bitfieldSock()))

	for _, socket := range []struct{ protocol, kind uint32 }{{protoTCP, sockStream}, {protoUDP, sockDgram}} {
		sock := make([]byte, sockBytes)
		unit := uint32(1)<<1 | uint32(0xf)<<4 | socket.protocol<<8 | socket.kind<<16
		binary.LittleEndian.PutUint32(sock[bitfieldUnit:], unit)
		if got := read.from(sock); got != uint64(socket.protocol) {
			t.Errorf("read %d bytes at %d shifted %d and %d: %d, want protocol %d", read.size, read.offset, read.lshift,
				read.rshift, got, socket.protocol)
		}
	}
}

// AC-agent-old-kernel-iterators-4
func TestTheSocketProgramReadsAProtocolKeptInAWord(t *testing.T) {
	read := relocatedProtocolRead(t, kernelSpec(t, wordSock()))

	for _, socket := range []struct{ protocol, kind uint16 }{{protoMPTCP, sockStream}, {protoUDP, sockDgram}} {
		sock := make([]byte, sockBytes)
		for i := range wordOffset {
			sock[i] = 0xff
		}
		binary.LittleEndian.PutUint16(sock[wordOffset:], socket.protocol)
		binary.LittleEndian.PutUint16(sock[wordOffset+2:], socket.kind)
		if got := read.from(sock); got != uint64(socket.protocol) {
			t.Errorf("read %d bytes at %d shifted %d and %d: %d, want protocol %d", read.size, read.offset, read.lshift,
				read.rshift, got, socket.protocol)
		}
	}
}
