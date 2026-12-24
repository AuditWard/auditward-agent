package sensor

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"sync"
	"syscall"
	"unsafe"

	"github.com/cilium/ebpf/link"
)

const (
	// IteratorHelperName is the argv[0] of the process that opens iterators for the agent after the drop.
	IteratorHelperName = "auditward-iterator-helper"
	// From the kernel's include/uapi/linux/bpf.h and prctl.h.
	bpfIterCreate = 33
	prSetDumpable = 4
	// The helper finds its end of the socket pair at fd 3 and the iterator links from fd 4, as exec.Cmd passes them.
	helperConnFD    = 3
	helperFirstLink = 4
	maxHelperLinks  = 255
	maxReplyErrno   = 255
	replyCreated    = 0
)

var (
	sysBPF = map[string]uintptr{"amd64": 321, "arm64": 280}

	ErrIteratorHelperGone = errors.New("the iterator helper is not running")
	ErrBadIteratorRequest = errors.New("the iterator helper got an index it does not hold")
	ErrBadIteratorReply   = errors.New("the iterator helper sent no iterator")

	iterators = &iteratorRegistry{}
)

// Before 5.19 the kernel refuses every bpf() command to a process without CAP_BPF while unprivileged BPF is disabled,
// the default on Ubuntu, Debian and RHEL, so the agent cannot open its iterators after the drop there. The agent then
// starts this binary again as the iterator helper, which this init sends to its loop before main runs.
func init() {
	if len(os.Args) == 2 && os.Args[0] == IteratorHelperName {
		os.Exit(runIteratorHelper(os.Args[1]))
	}
}

func runIteratorHelper(count string) int {
	links, err := strconv.Atoi(count)
	if err != nil || links < 1 || links > maxHelperLinks {
		return 2
	}
	if err := keepOnlyCapBPF(); err != nil {
		return 1
	}
	if err := ServeIterators(helperConnFD, links, func(index int) (int, error) {
		return createIterator(helperFirstLink + index)
	}); err != nil {
		return 1
	}
	return 0
}

func createIterator(linkFD int) (int, error) {
	trap, ok := sysBPF[runtime.GOARCH]
	if !ok {
		return -1, syscall.ENOSYS
	}
	attr := struct{ linkFD, flags uint32 }{linkFD: uint32(linkFD)}
	fd, _, errno := syscall.Syscall(trap, bpfIterCreate, uintptr(unsafe.Pointer(&attr)), unsafe.Sizeof(attr))
	if errno != 0 {
		return -1, errno
	}
	return int(fd), nil
}

// ServeIterators answers each one-byte request on conn, an iterator index below links, with the file create opens
// for it, or with the errno create failed with. It returns, closing conn, when the agent closes its end or sends an
// index it does not hold.
func ServeIterators(conn int, links int, create func(index int) (int, error)) error {
	defer syscall.Close(conn)
	request := make([]byte, 1)
	for {
		n, _, _, _, err := syscall.Recvmsg(conn, request, nil, 0)
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		if err != nil {
			return err
		}
		if n == 0 {
			return nil
		}
		index := int(request[0])
		if index >= links {
			return fmt.Errorf("%w: %d of %d", ErrBadIteratorRequest, index, links)
		}
		fd, err := create(index)
		if err != nil {
			var errno syscall.Errno
			if !errors.As(err, &errno) || errno == 0 || errno > maxReplyErrno {
				errno = syscall.EIO
			}
			if err := syscall.Sendmsg(conn, []byte{byte(errno)}, nil, nil, syscall.MSG_NOSIGNAL); err != nil {
				return err
			}
			continue
		}
		err = syscall.Sendmsg(conn, []byte{replyCreated}, syscall.UnixRights(fd), nil, syscall.MSG_NOSIGNAL)
		syscall.Close(fd)
		if err != nil {
			return err
		}
	}
}

// IteratorClient asks the iterator helper for iterators, one request at a time.
type IteratorClient struct {
	mu   sync.Mutex
	conn int
}

func NewIteratorClient(conn int) *IteratorClient {
	return &IteratorClient{conn: conn}
}

func (c *IteratorClient) Open(index int) (io.ReadCloser, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.conn < 0 {
		return nil, ErrIteratorHelperGone
	}
	if err := syscall.Sendmsg(c.conn, []byte{byte(index)}, nil, nil, syscall.MSG_NOSIGNAL); err != nil {
		return nil, errors.Join(ErrIteratorHelperGone, err)
	}
	reply := make([]byte, 1)
	rights := make([]byte, syscall.CmsgSpace(4))
	n, rightsLen, _, _, err := syscall.Recvmsg(c.conn, reply, rights, syscall.MSG_CMSG_CLOEXEC)
	if err != nil {
		return nil, errors.Join(ErrIteratorHelperGone, err)
	}
	if n == 0 {
		return nil, ErrIteratorHelperGone
	}
	var fds []int
	if messages, err := syscall.ParseSocketControlMessage(rights[:rightsLen]); err == nil && len(messages) == 1 {
		fds, _ = syscall.ParseUnixRights(&messages[0])
	}
	if reply[0] != replyCreated || len(fds) != 1 {
		for _, fd := range fds {
			syscall.Close(fd)
		}
		if reply[0] != replyCreated {
			return nil, fmt.Errorf("can't create iterator: %w", syscall.Errno(reply[0]))
		}
		return nil, ErrBadIteratorReply
	}
	return os.NewFile(uintptr(fds[0]), "bpf_iter"), nil
}

// Close ends the helper, which stops when its end of the pair reads the close. A second Close does nothing.
func (c *IteratorClient) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.conn < 0 {
		return nil
	}
	err := syscall.Close(c.conn)
	c.conn = -1
	return err
}

// iteratorRegistry holds the attached iterators the agent reads. Once the helper runs, it opens those it holds.
type iteratorRegistry struct {
	mu        sync.Mutex
	links     []*link.Iter
	helper    *IteratorClient
	held      map[*link.Iter]int
	helperErr error
}

func (r *iteratorRegistry) add(links ...*link.Iter) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.links = append(r.links, links...)
}

func (r *iteratorRegistry) remove(links ...*link.Iter) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, removed := range links {
		for i, held := range r.links {
			if held == removed {
				r.links = append(r.links[:i], r.links[i+1:]...)
				break
			}
		}
		delete(r.held, removed)
	}
}

func (r *iteratorRegistry) open(iter *link.Iter) (io.ReadCloser, error) {
	r.mu.Lock()
	helper, helperErr := r.helper, r.helperErr
	index, held := r.held[iter]
	r.mu.Unlock()
	if helper != nil && held {
		return helper.Open(index)
	}
	reader, err := iter.Open()
	if err != nil && helperErr != nil {
		return nil, errors.Join(err, helperErr)
	}
	return reader, err
}

// keep runs before the capability drop. When this kernel refuses to open an iterator without the capabilities, it
// starts the helper with every attached iterator; a helper that fails to start leaves the iterators to fail as before.
func (r *iteratorRegistry) keep() {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.links) == 0 || r.helper != nil || opensWithoutCapabilities(r.links[0]) {
		return
	}
	if len(r.links) > maxHelperLinks {
		r.helperErr = fmt.Errorf("%w: %d iterators", ErrBadIteratorRequest, len(r.links))
		return
	}
	helper, err := startIteratorHelper(r.links)
	if err != nil {
		r.helperErr = fmt.Errorf("starting the iterator helper: %w", err)
		return
	}
	r.helper, r.held = helper, map[*link.Iter]int{}
	for i, iter := range r.links {
		r.held[iter] = i
	}
}

// opensWithoutCapabilities opens the iterator once on a thread whose effective set lacks the two capabilities the
// drop removes, the same test the kernel will apply after it. If the thread cannot raise them again, it stays locked
// and exits with its goroutine.
func opensWithoutCapabilities(iter *link.Iter) bool {
	opened := make(chan bool, 1)
	go func() {
		runtime.LockOSThread()
		header := capHeader{version: capabilityVersion3}
		var saved [2]capData
		if _, _, errno := syscall.RawSyscall(syscall.SYS_CAPGET, uintptr(unsafe.Pointer(&header)),
			uintptr(unsafe.Pointer(&saved[0])), 0); errno != 0 {
			runtime.UnlockOSThread()
			opened <- true
			return
		}
		lowered := saved
		lowered[1].effective &^= sensorCapabilities
		if _, _, errno := syscall.RawSyscall(syscall.SYS_CAPSET, uintptr(unsafe.Pointer(&header)),
			uintptr(unsafe.Pointer(&lowered[0])), 0); errno != 0 {
			runtime.UnlockOSThread()
			opened <- true
			return
		}
		reader, err := iter.Open()
		if err == nil {
			reader.Close()
		}
		if _, _, errno := syscall.RawSyscall(syscall.SYS_CAPSET, uintptr(unsafe.Pointer(&header)),
			uintptr(unsafe.Pointer(&saved[0])), 0); errno == 0 {
			runtime.UnlockOSThread()
		}
		opened <- err == nil
	}()
	return <-opened
}

func startIteratorHelper(links []*link.Iter) (*IteratorClient, error) {
	pair, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_SEQPACKET|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	files := []*os.File{os.NewFile(uintptr(pair[1]), "iterator helper")}
	defer func() {
		for _, file := range files {
			file.Close()
		}
	}()
	for _, iter := range links {
		fd, _, errno := syscall.Syscall(syscall.SYS_FCNTL, uintptr(iter.FD()), syscall.F_DUPFD_CLOEXEC, 0)
		if errno != 0 {
			syscall.Close(pair[0])
			return nil, errno
		}
		files = append(files, os.NewFile(fd, "iterator link"))
	}
	command := &exec.Cmd{
		Path:        "/proc/self/exe",
		Args:        []string{IteratorHelperName, strconv.Itoa(len(links))},
		Env:         []string{},
		ExtraFiles:  files,
		SysProcAttr: &syscall.SysProcAttr{AmbientCaps: []uintptr{CapBPF}},
	}
	if err := command.Start(); err != nil {
		syscall.Close(pair[0])
		return nil, err
	}
	go command.Wait()
	return NewIteratorClient(pair[0]), nil
}
