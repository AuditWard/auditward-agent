//go:build kerneltest

package tests

import (
	"syscall"
	"unsafe"
)

// interfaceRequest is the kernel's struct ifreq with the flags member of its union.
type interfaceRequest struct {
	name  [syscall.IFNAMSIZ]byte
	flags uint16
	_     [22]byte
}

// The kernel test VM boots with only an initramfs, so nothing brings the loopback interface up and a connection to
// 127.0.0.1 is unreachable. Bringing it up here, when it is down and the test may, lets the tests connect locally.
func init() {
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		return
	}
	defer syscall.Close(fd)
	var request interfaceRequest
	copy(request.name[:], "lo")
	if loopbackIoctl(fd, syscall.SIOCGIFFLAGS, &request) != nil || request.flags&syscall.IFF_UP != 0 {
		return
	}
	request.flags |= syscall.IFF_UP
	_ = loopbackIoctl(fd, syscall.SIOCSIFFLAGS, &request)
}

func loopbackIoctl(fd int, request uintptr, data *interfaceRequest) error {
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), request, uintptr(unsafe.Pointer(data))); errno != 0 {
		return errno
	}
	return nil
}
