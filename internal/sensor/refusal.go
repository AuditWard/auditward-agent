package sensor

import (
	"errors"

	"github.com/cilium/ebpf"
)

// The reasons the check-in gives for an optional program the kernel would not run; the server holds the same two.
const (
	KernelRefused     = "kernel_refused"
	UnsupportedKernel = "unsupported_kernel"
)

// Optional names a group of programs a rule needs that the sensor runs without when the kernel refuses them.
type Optional string

const (
	FileWritePrograms Optional = "file_writes"
	SocketIterator    Optional = "socket_iterator"
)

// RefusalReason is UnsupportedKernel when cilium/ebpf found the kernel lacks what the program needs, as for a hooked
// function the kernel does not have, and KernelRefused for any other load or attach error. The file write programs
// fall back to kprobes where fentry is not supported (arm64 before Linux 6.4), so they are refused only when the
// kprobes fail too, with fentry's reason.
func RefusalReason(err error) string {
	if errors.Is(err, ebpf.ErrNotSupported) {
		return UnsupportedKernel
	}
	return KernelRefused
}
