package tests

import (
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
	"strings"
	"syscall"
	"testing"

	"github.com/AuditWard/auditward-agent/internal/sensor"
	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/btf"
)

const (
	// The local flavors of struct pt_regs the kprobe programs read their arguments through.
	ptRegsFlavor     = `Struct:"pt_regs___`
	x86PtRegsBytes   = 168
	arm64PtRegsBytes = 336
	arm64UserRegs    = 272
	arm64Registers   = 31
	registerBytes    = 8
)

// The byte offsets of the first four argument registers in x86_64's struct pt_regs.
var x86Arguments = []struct {
	name   string
	offset int64
}{{"di", 112}, {"si", 104}, {"dx", 96}, {"cx", 88}}

var errFentryNotSupported = fmt.Errorf("create raw tracepoint: %w", ebpf.ErrNotSupported)

// attempts records which attach a choice tried, in order, and answers the errors it is given.
type attempts struct {
	tried     []string
	fentryErr error
	kprobeErr error
}

func (a *attempts) fentry() error {
	a.tried = append(a.tried, sensor.FentryAttach)
	return a.fentryErr
}

func (a *attempts) kprobe() error {
	a.tried = append(a.tried, sensor.KprobeAttach)
	return a.kprobeErr
}

// AC-arm64-credential-kprobe-2
func TestFentryThatAttachesIsKeptAndNoKprobeIsTried(t *testing.T) {
	try := &attempts{}

	got, err := sensor.AttachFileWrites(try.fentry, try.kprobe)

	if err != nil || got != sensor.FentryAttach {
		t.Errorf("attached by %q with error %v, want fentry", got, err)
	}
	if want := []string{sensor.FentryAttach}; !slices.Equal(try.tried, want) {
		t.Errorf("tried %v, want only %v", try.tried, want)
	}
}

// AC-arm64-credential-kprobe-1
func TestAKprobeIsTriedWhenTheKernelDoesNotSupportFentry(t *testing.T) {
	try := &attempts{fentryErr: errFentryNotSupported}

	got, err := sensor.AttachFileWrites(try.fentry, try.kprobe)

	if err != nil || got != sensor.KprobeAttach {
		t.Errorf("attached by %q with error %v, want kprobe", got, err)
	}
	if want := []string{sensor.FentryAttach, sensor.KprobeAttach}; !slices.Equal(try.tried, want) {
		t.Errorf("tried %v, want %v", try.tried, want)
	}
}

// AC-arm64-credential-kprobe-3
func TestAFailedKprobeKeepsTheRefusalReasonFentryGave(t *testing.T) {
	try := &attempts{fentryErr: errFentryNotSupported, kprobeErr: fmt.Errorf("kprobe: %w", syscall.EPERM)}

	got, err := sensor.AttachFileWrites(try.fentry, try.kprobe)

	if got != "" || err == nil {
		t.Fatalf("attached by %q with error %v, want neither to attach", got, err)
	}
	if !errors.Is(err, errFentryNotSupported) || !strings.Contains(err.Error(), syscall.EPERM.Error()) {
		t.Errorf("error %q, want fentry's error with the kprobe's beside it", err)
	}
	if reason := sensor.RefusalReason(err); reason != sensor.UnsupportedKernel {
		t.Errorf("refusal reason %q, want %q as fentry alone gives", reason, sensor.UnsupportedKernel)
	}
}

// AC-arm64-credential-kprobe-3
func TestFentryRefusedForAnotherReasonTriesNoKprobe(t *testing.T) {
	try := &attempts{fentryErr: fmt.Errorf("load program handle_file_open: %w", syscall.EPERM)}

	got, err := sensor.AttachFileWrites(try.fentry, try.kprobe)

	if got != "" || sensor.RefusalReason(err) != sensor.KernelRefused {
		t.Errorf("attached by %q with error %v, want a %s refusal", got, err, sensor.KernelRefused)
	}
	if want := []string{sensor.FentryAttach}; !slices.Equal(try.tried, want) {
		t.Errorf("tried %v, want only %v", try.tried, want)
	}
}

// fileWriteKprobes maps each kprobe program to the fentry program it stands in for.
var fileWriteKprobes = map[string]string{
	sensor.FileOpenKprobe: sensor.FileOpenProgram,
	sensor.RenameKprobe:   sensor.RenameProgram,
	sensor.SymlinkKprobe:  sensor.SymlinkProgram,
	sensor.LinkKprobe:     sensor.LinkProgram,
}

// AC-arm64-credential-kprobe-1
func TestTheCommittedObjectHoldsAKprobeOnEachFileWriteFunction(t *testing.T) {
	spec, err := sensor.ExecSpec()
	if err != nil {
		t.Fatal(err)
	}

	for name, fentry := range fileWriteKprobes {
		program, ok := spec.Programs[name]
		if !ok {
			t.Fatalf("no program %s in the object", name)
		}
		function := spec.Programs[fentry].AttachTo
		if program.Type != ebpf.Kprobe || program.AttachTo != function || program.License != "GPL" {
			t.Errorf("%s is %v on %q with license %q, want a GPL kprobe on %q", name, program.Type, program.AttachTo,
				program.License, function)
		}
	}
}

func x86PtRegs() *btf.Struct {
	word := &btf.Int{Name: "long unsigned int", Size: registerBytes}
	regs := &btf.Struct{Name: "pt_regs", Size: x86PtRegsBytes}
	for _, argument := range x86Arguments {
		regs.Members = append(regs.Members, btf.Member{Name: argument.name, Type: word, Offset: btf.Bits(argument.offset * 8)})
	}
	slices.SortFunc(regs.Members, func(a, b btf.Member) int { return int(a.Offset) - int(b.Offset) })
	return regs
}

// arm64PtRegs is arm64's struct pt_regs: regs sits in an anonymous struct inside an anonymous union beside user_regs.
func arm64PtRegs() *btf.Struct {
	word := &btf.Int{Name: "long long unsigned int", Size: registerBytes}
	index := &btf.Int{Name: "int", Size: 4, Encoding: btf.Signed}
	registers := &btf.Array{Index: index, Type: word, Nelems: arm64Registers}
	members := []btf.Member{
		{Name: "regs", Type: registers},
		{Name: "sp", Type: word, Offset: arm64Registers * registerBytes * 8},
		{Name: "pc", Type: word, Offset: (arm64Registers + 1) * registerBytes * 8},
		{Name: "pstate", Type: word, Offset: (arm64Registers + 2) * registerBytes * 8},
	}
	user := &btf.Struct{Name: "user_pt_regs", Size: arm64UserRegs, Members: members}
	anonymous := &btf.Struct{Size: arm64UserRegs, Members: members}
	union := &btf.Union{Size: arm64UserRegs, Members: []btf.Member{{Name: "user_regs", Type: user}, {Type: anonymous}}}
	return &btf.Struct{Name: "pt_regs", Size: arm64PtRegsBytes, Members: []btf.Member{
		{Type: union},
		{Name: "orig_x0", Type: word, Offset: arm64UserRegs * 8},
	}}
}

// relocatedArguments relocates a program's reads of its pt_regs flavors against the kernel and answers the byte offsets
// the reads that survive make, in order; a read of the other architecture's flavor is poisoned and left out.
func relocatedArguments(t *testing.T, kernel *btf.Spec, name string) []int64 {
	t.Helper()
	spec, err := sensor.ExecSpec()
	if err != nil {
		t.Fatal(err)
	}
	instructions := spec.Programs[name].Instructions
	var relocations []*btf.CORERelocation
	var positions []int
	for i := range instructions {
		relocation := btf.CORERelocationMetadata(&instructions[i])
		if relocation != nil && strings.Contains(relocation.String(), ptRegsFlavor) &&
			strings.HasPrefix(relocation.String(), "CORERelocation(byte_off,") {
			relocations = append(relocations, relocation)
			positions = append(positions, i)
		}
	}
	fixups, err := btf.CORERelocate(relocations, []*btf.Spec{kernel}, binary.LittleEndian,
		func(btf.Type) (btf.TypeID, error) { return 0, nil })
	if err != nil {
		t.Fatal(err)
	}
	var offsets []int64
	for i, fixup := range fixups {
		instruction := asm.Instruction(instructions[positions[i]])
		if err := fixup.Apply(&instruction); err != nil {
			t.Fatal(err)
		}
		if instruction.Constant == btf.COREBadRelocationSentinel {
			continue
		}
		if !slices.Contains(offsets, instruction.Constant) {
			offsets = append(offsets, instruction.Constant)
		}
	}
	slices.Sort(offsets)
	return offsets
}

// AC-arm64-credential-kprobe-4
func TestTheKprobesReadEachArgumentFromTheRegisterOfTheRunningArchitecture(t *testing.T) {
	x86, arm64 := kernelSpec(t, x86PtRegs()), kernelSpec(t, arm64PtRegs())
	// The arguments each kprobe reads: the file it opens, the dentries of a rename (old and new), of a symbolic link
	// and of a hard link (old and new).
	arguments := map[string][]int{
		sensor.FileOpenKprobe: {0},
		sensor.RenameKprobe:   {1, 3},
		sensor.SymlinkKprobe:  {1},
		sensor.LinkKprobe:     {0, 2},
	}

	for name, used := range arguments {
		var wantX86, wantArm64 []int64
		for _, argument := range used {
			wantX86 = append(wantX86, x86Arguments[argument].offset)
			wantArm64 = append(wantArm64, int64(argument*registerBytes))
		}
		slices.Sort(wantX86)
		slices.Sort(wantArm64)
		if got := relocatedArguments(t, x86, name); !slices.Equal(got, wantX86) {
			t.Errorf("%s reads pt_regs at %v on x86_64, want %v", name, got, wantX86)
		}
		if got := relocatedArguments(t, arm64, name); !slices.Equal(got, wantArm64) {
			t.Errorf("%s reads pt_regs at %v on arm64, want %v", name, got, wantArm64)
		}
	}
}
