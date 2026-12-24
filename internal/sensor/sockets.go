package sensor

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"sync"

	"github.com/AuditWard/auditward-agent/internal/inventory"
	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
)

const (
	SocketsProgram       = "list_sockets"
	HostNamespaceProgram = "host_namespace"
	ScratchMap           = "scratch"
	ListenerHeaderBytes  = 48
	// MaxSocketBytes bounds one read of the iterator: about 40,000 sockets with typical paths.
	MaxSocketBytes = 4 << 20
	afInet         = 2
	afInet6        = 10
	ipprotoTCP     = 6
	ipprotoUDP     = 17
	ipprotoMPTCP   = 262
)

var (
	ErrSocketsNotStarted = errors.New("the eBPF socket iterator is not loaded")
	ErrTooManySockets    = errors.New("the eBPF socket iterator wrote more than the agent reads")
	ErrNoHostNamespace   = errors.New("the eBPF iterator found no host mount namespace")
)

// RawListener is the record the socket iterator builds, header and full path buffer.
type RawListener = socketsListener

// ListenerHeader is the fixed start of each record the iterator writes; the PathLen bytes of path follow it.
type ListenerHeader struct {
	SockInode uint64
	Pid       uint32
	MntNs     uint32
	Flags     uint32
	PathLen   uint32
	Family    uint16
	Port      uint16
	Protocol  uint16
	Pad       uint16
	Addr      [16]byte
}

// Socket is a listening TCP or bound, unconnected UDP socket and the process holding it. Executable has an empty Path
// when the owner's path was too deep or long for the program, or the owner has no executable. Deleted marks an owner
// whose file was unlinked or has no name on disk, so its path may name a file that is not the one running.
type Socket struct {
	Protocol   inventory.Protocol
	Address    netip.Addr
	Port       uint16
	PID        uint32
	Executable Executable
	Deleted    bool
}

func SocketsSpec() (*ebpf.CollectionSpec, error) {
	return loadSockets()
}

// inetEndpoint names the protocol and reads the address the programs write for an inet socket: MPTCP counts as TCP,
// and an IPv4 address fills the first four bytes. It answers false for a protocol or family they never write.
func inetEndpoint(protocol uint16, family uint16, addr [16]byte) (inventory.Protocol, netip.Addr, bool) {
	var name inventory.Protocol
	switch protocol {
	case ipprotoTCP, ipprotoMPTCP:
		name = inventory.TCP
	case ipprotoUDP:
		name = inventory.UDP
	default:
		return "", netip.Addr{}, false
	}
	switch family {
	case afInet:
		return name, netip.AddrFrom4([4]byte(addr[:4])), true
	case afInet6:
		return name, netip.AddrFrom16(addr), true
	}
	return "", netip.Addr{}, false
}

func decodeSocket(header ListenerHeader, path []int8) (Socket, error) {
	socket := Socket{
		Port:       header.Port,
		PID:        header.Pid,
		Executable: Executable{MountNS: header.MntNs},
		Deleted:    header.Flags&FlagDeleted != 0,
	}
	protocol, address, ok := inetEndpoint(header.Protocol, header.Family, header.Addr)
	if !ok {
		return Socket{}, fmt.Errorf("%w: protocol %d, address family %d", ErrBadRecord, header.Protocol, header.Family)
	}
	socket.Protocol, socket.Address = protocol, address
	if header.Flags&FlagTruncated == 0 {
		socket.Executable.Path = joinComponents(path)
	}
	return socket, nil
}

// DecodeSockets reads the iterator's output: records of a header and the path bytes it says it holds. On a short or
// bad record it answers the records before it with the error.
func DecodeSockets(data []byte) ([]Socket, error) {
	var sockets []Socket
	reader := bytes.NewReader(data)
	pathBuffer := len(RawListener{}.Path)
	for reader.Len() > 0 {
		var header ListenerHeader
		if reader.Len() < ListenerHeaderBytes {
			return sockets, fmt.Errorf("%w: %d bytes left", ErrShortRecord, reader.Len())
		}
		if err := binary.Read(reader, binary.NativeEndian, &header); err != nil {
			return sockets, err
		}
		if int(header.PathLen) >= pathBuffer {
			return sockets, fmt.Errorf("%w: %d", ErrBadRecord, header.PathLen)
		}
		if reader.Len() < int(header.PathLen) {
			return sockets, fmt.Errorf("%w: the path needs %d bytes, %d left", ErrShortRecord, header.PathLen, reader.Len())
		}
		path := make([]int8, header.PathLen)
		if err := binary.Read(reader, binary.NativeEndian, path); err != nil {
			return sockets, err
		}
		socket, err := decodeSocket(header, path)
		if err != nil {
			return sockets, err
		}
		sockets = append(sockets, socket)
	}
	return sockets, nil
}

// ReadSockets decodes at most MaxSocketBytes of the iterator's output. Past it, it answers the whole records before the
// cap with ErrTooManySockets, so a host with more sockets than that still has the first ones checked.
func ReadSockets(reader io.Reader) ([]Socket, error) {
	data, err := io.ReadAll(io.LimitReader(reader, MaxSocketBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) <= MaxSocketBytes {
		return DecodeSockets(data)
	}
	sockets, err := DecodeSockets(data[:MaxSocketBytes])
	if err != nil && !errors.Is(err, ErrShortRecord) {
		return sockets, errors.Join(ErrTooManySockets, err)
	}
	return sockets, ErrTooManySockets
}

// Sockets runs the socket iterator. It is loaded while the agent holds the eBPF capabilities and read at each check-in
// after the drop, through the iterator helper on kernels that refuse to open it without them.
type Sockets struct {
	mu      sync.Mutex
	objects *socketsObjects
	link    *link.Iter
	host    *link.Iter
}

func (s *Sockets) Start() error {
	var objects socketsObjects
	if err := loadSocketsObjects(&objects, nil); err != nil {
		return err
	}
	iter, err := link.AttachIter(link.IterOptions{Program: objects.ListSockets})
	if err != nil {
		objects.Close()
		return err
	}
	host, err := link.AttachIter(link.IterOptions{Program: objects.HostNamespace})
	if err != nil {
		iter.Close()
		objects.Close()
		return err
	}
	iterators.add(iter, host)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.objects, s.link, s.host = &objects, iter, host
	return nil
}

// HostMountNS reads the initial mount namespace, the one the host's init and kernel threads run in.
func (s *Sockets) HostMountNS() (uint32, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.host == nil {
		return 0, ErrSocketsNotStarted
	}
	reader, err := iterators.open(s.host)
	if err != nil {
		return 0, err
	}
	defer reader.Close()
	data, err := io.ReadAll(io.LimitReader(reader, 4))
	if err != nil {
		return 0, err
	}
	if len(data) != 4 {
		return 0, ErrNoHostNamespace
	}
	return binary.NativeEndian.Uint32(data), nil
}

// Listening reads the iterator through ReadSockets; with ErrTooManySockets it also answers the sockets before the cap.
func (s *Sockets) Listening() ([]Socket, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.link == nil {
		return nil, ErrSocketsNotStarted
	}
	reader, err := iterators.open(s.link)
	if err != nil {
		return nil, err
	}
	defer reader.Close()
	return ReadSockets(reader)
}

func (s *Sockets) Close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.link != nil {
		iterators.remove(s.link, s.host)
		s.link.Close()
		s.host.Close()
		s.objects.Close()
		s.link, s.host, s.objects = nil, nil, nil
	}
}
