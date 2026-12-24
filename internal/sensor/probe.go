package sensor

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/features"
)

const (
	BTFPath            = "sys/kernel/btf/vmlinux"
	MaxReasonLength    = 255
	NoProgramsReason   = "Runtime detection is not part of this agent version."
	NoBTFReason        = "This kernel has no BTF type information in /sys/kernel/btf/vmlinux."
	NoRingbufReason    = "This kernel has no BPF ring buffer."
	NoPermissionReason = "The agent may not load eBPF here. It needs root, or CAP_BPF and CAP_PERFMON " +
		"(CAP_SYS_ADMIN on kernels older than 5.8)."
	ProbeFailedReason = "The eBPF feature check failed on this host. See the agent log for details."
)

var ErrMissing = errors.New("the kernel lacks this eBPF feature")

type Features struct {
	BTF     bool   `json:"btf"`
	Ringbuf bool   `json:"ringbuf"`
	Reason  string `json:"reason"`
}

// Kernel answers whether this host offers each eBPF feature the sensor needs; Host checks the running kernel.
type Kernel interface {
	BTF() error
	Ringbuf() error
}

type Host struct {
	Root        string
	HaveRingbuf func() error
}

func HaveRingbuf() error {
	return features.HaveMapType(ebpf.RingBuf)
}

func (h Host) BTF() error {
	_, err := os.Stat(filepath.Join(h.Root, BTFPath))
	if errors.Is(err, fs.ErrNotExist) {
		return errors.Join(ErrMissing, err)
	}
	return err
}

func (h Host) Ringbuf() error {
	err := h.HaveRingbuf()
	if errors.Is(err, ebpf.ErrNotSupported) {
		return errors.Join(ErrMissing, err)
	}
	return err
}

// Probe checks each feature once. A non-empty reason means detection is off, which the server reads the same way.
// The error holds the raw answers that fit no known reason, for the agent's log only.
func Probe(kernel Kernel) (Features, error) {
	btf, ringbuf := kernel.BTF(), kernel.Ringbuf()
	var reasons []string
	var unexpected []error
	for _, check := range []struct {
		err     error
		missing string
	}{{btf, NoBTFReason}, {ringbuf, NoRingbufReason}} {
		switch {
		case check.err == nil:
		case errors.Is(check.err, ErrMissing):
			reasons = append(reasons, check.missing)
		case errors.Is(check.err, fs.ErrPermission):
			reasons = append(reasons, NoPermissionReason)
		default:
			reasons = append(reasons, ProbeFailedReason)
			unexpected = append(unexpected, check.err)
		}
	}
	if len(reasons) == 0 {
		reasons = append(reasons, NoProgramsReason)
	}
	found := Features{BTF: btf == nil, Ringbuf: ringbuf == nil, Reason: strings.Join(unique(reasons), " ")}
	return found, errors.Join(unexpected...)
}

func unique(reasons []string) []string {
	var kept []string
	for _, reason := range reasons {
		if !slices.Contains(kept, reason) {
			kept = append(kept, reason)
		}
	}
	return kept
}
