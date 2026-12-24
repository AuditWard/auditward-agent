package sensor

import (
	"fmt"
	"syscall"
	"unsafe"
)

const (
	CapPerfmon = 38
	CapBPF     = 39
	// From the kernel's include/uapi/linux/prctl.h and capability.h.
	prCapAmbient         = 47
	prCapAmbientClearAll = 4
	capabilityVersion3   = 0x20080522
	// Both capabilities sit in the second 32-bit word of each set.
	capBPFBit          = uint32(1) << (CapBPF - 32)
	sensorCapabilities = capBPFBit | uint32(1)<<(CapPerfmon-32)
)

type capHeader struct {
	version uint32
	pid     int32
}

type capData struct {
	effective   uint32
	permitted   uint32
	inheritable uint32
}

// DropCapabilities clears the ambient set and removes CAP_BPF and CAP_PERFMON from the effective, permitted and
// inheritable sets of every thread, so neither the agent nor a process it starts keeps them once the sensor is loaded.
// Capabilities are per thread, so this needs AllThreadsSyscall, which a cgo build refuses with ENOTSUP; the agent
// ships built without cgo. Where the kernel would then refuse to open the loaded iterators, it first starts the
// iterator helper.
func DropCapabilities() error {
	iterators.keep()
	return setCapabilities(func(data *[2]capData) {
		data[1].effective &^= sensorCapabilities
		data[1].permitted &^= sensorCapabilities
		data[1].inheritable &^= sensorCapabilities
	})
}

// keepOnlyCapBPF leaves the iterator helper CAP_BPF alone, which BPF_ITER_CREATE needs, and makes it undumpable, so
// the agent cannot trace it or read its memory.
func keepOnlyCapBPF() error {
	if err := setCapabilities(func(data *[2]capData) {
		data[0] = capData{}
		data[1] = capData{effective: capBPFBit, permitted: capBPFBit}
	}); err != nil {
		return err
	}
	if _, _, errno := syscall.RawSyscall(syscall.SYS_PRCTL, prSetDumpable, 0, 0); errno != 0 {
		return fmt.Errorf("turn dumpable off: %w", errno)
	}
	return nil
}

func setCapabilities(change func(*[2]capData)) error {
	if _, _, errno := syscall.AllThreadsSyscall6(syscall.SYS_PRCTL, prCapAmbient, prCapAmbientClearAll, 0, 0, 0, 0); errno != 0 {
		return fmt.Errorf("clear the ambient capabilities: %w", errno)
	}
	header := capHeader{version: capabilityVersion3}
	var data [2]capData
	if _, _, errno := syscall.RawSyscall(syscall.SYS_CAPGET, uintptr(unsafe.Pointer(&header)),
		uintptr(unsafe.Pointer(&data[0])), 0); errno != 0 {
		return fmt.Errorf("read the capabilities: %w", errno)
	}
	change(&data)
	if _, _, errno := syscall.AllThreadsSyscall(syscall.SYS_CAPSET, uintptr(unsafe.Pointer(&header)),
		uintptr(unsafe.Pointer(&data[0])), 0); errno != 0 {
		return fmt.Errorf("set the capabilities: %w", errno)
	}
	return nil
}
