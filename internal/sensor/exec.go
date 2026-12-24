package sensor

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/AuditWard/auditward-agent/internal/inventory"
	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"
)

const (
	SensorFailedReason = "The eBPF sensor did not start on this host. See the agent log for details."
	ExecProgram        = "handle_exec"
	ExitProgram        = "handle_exit"
	ConnectProgram     = "handle_connect"
	// FileOpenProgram, RenameProgram, SymlinkProgram and LinkProgram see writes to the credential files and folders
	// credential_file_write watches; FileWriteLimitMap keeps their repeats out of the ring buffer.
	FileOpenProgram = "handle_file_open"
	RenameProgram   = "handle_rename"
	SymlinkProgram  = "handle_symlink"
	LinkProgram     = "handle_link"
	// FileOpenKprobe, RenameKprobe, SymlinkKprobe and LinkKprobe are the same four programs as kprobes on the same
	// kernel functions, for a kernel that cannot attach fentry to them.
	FileOpenKprobe    = "handle_file_open_kprobe"
	RenameKprobe      = "handle_rename_kprobe"
	SymlinkKprobe     = "handle_symlink_kprobe"
	LinkKprobe        = "handle_link_kprobe"
	FentryAttach      = "fentry"
	KprobeAttach      = "kprobe"
	FileWriteLimitMap = "file_write_limit"
	EventsMap         = "events"
	DropsMap          = "drops"
	ConnectPortsMap   = "connect_ports"
	ConnectFlagsMap   = "connect_flags"
	// ConnectTracepoint is the tracepoint the connect program attaches to.
	ConnectTracepoint = "inet_sock_set_state"
	// connectAllowLoopback is the connect_flags bit that lets loopback destinations through.
	connectAllowLoopback uint32 = 1
	// MaxConnectPorts is how many remote ports the connect program can watch.
	MaxConnectPorts = 64
	// MaxWalk is how many steps (path components plus mount crossings) the program takes from the file to the root.
	MaxWalk = 20
	// DrainInterval is the longest a record waits in the ring buffer: the programs wake the reader only past half full.
	DrainInterval = 200 * time.Millisecond
)

type EventKind uint32

const (
	KindExec    EventKind = 1
	KindExit    EventKind = 2
	KindConnect EventKind = 3
	// KindFileWrite is an open for writing of, or a rename onto, a file the kernel's name filter keeps.
	KindFileWrite EventKind = 4
)

const (
	FlagTruncated uint32 = 1
	FlagDeleted   uint32 = 2
	// FlagRenamed marks a file write that was a rename, whose path runs from the root of the file's file system.
	FlagRenamed uint32 = 4
	// FlagLinked marks a file write that was a symbolic or hard link made with the watched name; its path also runs
	// from the root of the file's file system.
	FlagLinked uint32 = 8
)

// RawEvent is the record the exec program writes to the ring buffer, in the kernel's byte order.
type RawEvent = execEvent

// RawConnection is the record the connect program writes to the same ring buffer.
type RawConnection = execConnection

var (
	ErrShortRecord = errors.New("the ring buffer record is shorter than an event")
	ErrBadRecord   = errors.New("the ring buffer record claims more path bytes than it holds")
)

// Event is one exec, exit or outgoing TCP connection. Path is the executed file as its mount namespace sees it,
// resolved by the kernel, so symlinks are followed. Deleted marks a file unlinked before the exec or one with no name
// on disk, such as a memfd, whose Path is then "/memfd:<name>". Truncated marks a path too deep or too long for the
// program; its Path is empty. Stdio is set on an exec whose stdin or stdout is an inet socket. A connection carries the
// thread that connected and the remote address, and no Path. A file write carries the written File, as its mount
// namespace sees it, or from its file system's root when Renamed, and no Path; Truncated then marks a File too deep.
type Event struct {
	Kind      EventKind
	PID       uint32
	Thread    uint32
	UID       uint32
	ExitCode  int32
	Parents   []uint32
	Comm      string
	Path      string
	Inode     uint64
	Device    uint64
	MountNS   uint32
	Truncated bool
	Deleted   bool
	Remote    netip.AddrPort
	Stdio     *StdioSocket
	File      string
	Renamed   bool
	Linked    bool
	// ByInode marks a file write the kernel matched by device and inode; Alias is the name it was reached by, and File
	// the credential file's own path once the agent knows it.
	ByInode bool
	Alias   string
}

// StdioSocket is the TCP or UDP socket the exec program found on the new process's stdin, or else its stdout. Remote is
// the address the socket is connected to, 0.0.0.0 or :: with a RemotePort of 0 when it has none; its length is the
// socket's family. MPTCP counts as TCP.
type StdioSocket struct {
	Protocol   inventory.Protocol
	Remote     netip.Addr
	RemotePort uint16
	LocalPort  uint16
}

// Counters are the sensor's own losses: events the kernel could not queue, executables the full set dropped,
// executables a user at the per-user cap replaced, the same two for files mapped as code, and the mapped files scans
// skipped past their budgets. DeletedFiles is no loss: it is how many deleted files the last scan found still mapped.
type Counters struct {
	Dropped         uint64
	Evicted         uint64
	Capped          uint64
	EvictedFiles    uint64
	CappedFiles     uint64
	SkippedMappings uint64
	DeletedFiles    uint64
}

func ExecSpec() (*ebpf.CollectionSpec, error) {
	return loadExec()
}

func DecodeEvent(record []byte) (Event, error) {
	if len(record) < 4 {
		return Event{}, fmt.Errorf("%w: %d bytes", ErrShortRecord, len(record))
	}
	if EventKind(binary.NativeEndian.Uint32(record)) == KindConnect {
		return decodeConnection(record)
	}
	var raw RawEvent
	if len(record) < binary.Size(raw) {
		return Event{}, fmt.Errorf("%w: %d bytes", ErrShortRecord, len(record))
	}
	if err := binary.Read(bytes.NewReader(record), binary.NativeEndian, &raw); err != nil {
		return Event{}, err
	}
	if int(raw.PathLen) > len(raw.Path) {
		return Event{}, fmt.Errorf("%w: %d", ErrBadRecord, raw.PathLen)
	}
	event := Event{
		Kind:      EventKind(raw.Kind),
		PID:       raw.Pid,
		UID:       raw.Uid,
		ExitCode:  raw.ExitCode,
		Comm:      cString(raw.Comm[:]),
		Inode:     raw.Inode,
		Device:    userDevice(raw.Dev),
		MountNS:   raw.MntNs,
		Truncated: raw.Flags&FlagTruncated != 0,
		Deleted:   raw.Flags&FlagDeleted != 0,
	}
	if event.Kind == KindExec && !event.Truncated {
		event.Path = joinComponents(raw.Path[:raw.PathLen])
	}
	if event.Kind == KindFileWrite && !event.Truncated {
		event.File = joinComponents(raw.Path[:raw.PathLen])
		event.Renamed = raw.Flags&FlagRenamed != 0
		event.Linked = raw.Flags&FlagLinked != 0
	}
	if event.Kind == KindFileWrite && raw.Flags&FlagInode != 0 {
		event.ByInode, event.Alias = true, event.File
	}
	if event.Kind == KindExec {
		event.Stdio = stdioSocket(raw)
	}
	event.Parents = parentPIDs(raw.Parents)
	return event, nil
}

func decodeConnection(record []byte) (Event, error) {
	var raw RawConnection
	if len(record) < binary.Size(raw) {
		return Event{}, fmt.Errorf("%w: %d bytes", ErrShortRecord, len(record))
	}
	if err := binary.Read(bytes.NewReader(record), binary.NativeEndian, &raw); err != nil {
		return Event{}, err
	}
	address := netip.AddrFrom16(raw.Addr).Unmap()
	if raw.Family == afInet {
		address = netip.AddrFrom4([4]byte(raw.Addr[:4]))
	}
	return Event{
		Kind:    KindConnect,
		PID:     raw.Pid,
		Thread:  raw.Tid,
		UID:     raw.Uid,
		Parents: parentPIDs(raw.Parents),
		Comm:    cString(raw.Comm[:]),
		Remote:  netip.AddrPortFrom(address, raw.Port),
	}, nil
}

func parentPIDs(parents [8]uint32) []uint32 {
	var pids []uint32
	for _, pid := range parents {
		if pid == 0 {
			break
		}
		pids = append(pids, pid)
	}
	return pids
}

// stdioSocket reads the record's stdio fields; none for a family or protocol the program does not write.
func stdioSocket(raw RawEvent) *StdioSocket {
	protocol, remote, ok := inetEndpoint(raw.StdioProtocol, raw.StdioFamily, raw.StdioRemote)
	if !ok {
		return nil
	}
	return &StdioSocket{Protocol: protocol, Remote: remote, RemotePort: raw.StdioRemotePort, LocalPort: raw.StdioLocalPort}
}

// joinComponents turns the program's NUL-separated components, file first and root last, into an absolute path.
func joinComponents(chars []int8) string {
	text := make([]byte, len(chars))
	for i, c := range chars {
		text[i] = byte(c)
	}
	components := strings.FieldsFunc(string(text), func(r rune) bool { return r == 0 })
	slices.Reverse(components)
	return "/" + strings.Join(components, "/")
}

func cString(chars []int8) string {
	text := make([]byte, 0, len(chars))
	for _, c := range chars {
		if c == 0 {
			break
		}
		text = append(text, byte(c))
	}
	return string(text)
}

// userDevice converts the kernel's dev_t (12-bit major, 20-bit minor) to the encoding stat(2) returns.
func userDevice(dev uint32) uint64 {
	major, minor := uint64(dev>>20), uint64(dev&(1<<20-1))
	return (major&0xfffff000)<<32 | (major&0xfff)<<8 | (minor&0xffffff00)<<12 | minor&0xff
}

// Exec runs the exec, exit and connect programs and keeps the executables it sees. Observe, when set, gets every
// decoded event. Ports are the remote ports whose outgoing TCP connections are reported, at most MaxConnectPorts;
// without them no connection is. The kernel drops connections to loopback, private, link-local and unspecified
// addresses; only tests set AllowLoopback to let loopback through, and ConnectHook to name a tracepoint other than
// ConnectTracepoint. The connect program is optional: when the kernel refuses it, exec and exit events still run. So
// are the file write programs (open, rename, symlink and link), which load together or not at all, by fentry or else
// by kprobe; only tests set FileOpenHook to name a kernel function other than security_file_open, and
// FileWriteKprobes to run the kprobes where fentry works. Credentials keeps the kernel's table of credential files,
// which Start fills from HostCredentialFiles when it is nil.
type Exec struct {
	Log              *slog.Logger
	Now              func() time.Time
	Seen             *Executables
	Observe          func(Event)
	Ports            []uint16
	AllowLoopback    bool
	ConnectHook      string
	FileOpenHook     string
	FileWriteKprobes bool
	Credentials      *CredentialInodes
	drops            *ebpf.Memory
	fileWrites       bool
	writesAttach     string
	writesRefused    string
}

// FileWrites answers whether Start loaded the file write programs, so credential_file_write can run.
func (s *Exec) FileWrites() bool {
	return s.fileWrites
}

// FileWritesAttach answers how the file write programs run, FentryAttach or KprobeAttach, empty when they do not.
func (s *Exec) FileWritesAttach() string {
	return s.writesAttach
}

// FileWritesRefused answers the RefusalReason of the file write programs, empty when they loaded or Start never ran.
func (s *Exec) FileWritesRefused() string {
	return s.writesRefused
}

// execCore is the exec object without its connect program, so a kernel that refuses that program keeps the rest.
type execCore struct {
	execMaps
	HandleExec *ebpf.Program `ebpf:"handle_exec"`
	HandleExit *ebpf.Program `ebpf:"handle_exit"`
}

func (o *execCore) Close() {
	o.execMaps.Close()
	o.HandleExec.Close()
	o.HandleExit.Close()
}

func (s *Exec) Handle(record []byte) {
	event, err := DecodeEvent(record)
	if err != nil {
		s.Log.Debug("Dropped an eBPF event", "error", err)
		return
	}
	if event.Kind == KindFileWrite && s.Credentials != nil {
		event = s.credentialFile(event)
	}
	if s.Observe != nil {
		s.Observe(event)
	}
	if event.Kind != KindExec || event.Truncated || event.Deleted {
		return
	}
	s.Seen.RecordBy(Executable{MountNS: event.MountNS, Path: event.Path}, event.UID, s.Now())
}

func (s *Exec) Executables(now time.Time) []Executable {
	return s.Seen.Recent(now)
}

func (s *Exec) Runs(now time.Time) []Run {
	return s.Seen.Runs(now)
}

func (s *Exec) Counters() Counters {
	counters := Counters{Evicted: s.Seen.Evicted(), Capped: s.Seen.Capped()}
	if s.drops == nil {
		return counters
	}
	dropped := make([]byte, 8)
	if _, err := s.drops.ReadAt(dropped, 0); err != nil {
		s.Log.Warn("Could not read the eBPF drop counter. The check-in reports no dropped events.", "error", err)
		return counters
	}
	counters.Dropped = binary.NativeEndian.Uint64(dropped)
	return counters
}

// Start loads and attaches the programs and reads their events until ctx ends.
func (s *Exec) Start(ctx context.Context) error {
	if err := rlimit.RemoveMemlock(); err != nil {
		s.Log.Warn("Could not lift the locked memory limit for eBPF. The agent tries to load the sensor anyway.",
			"error", err)
	}
	spec, err := loadExec()
	if err != nil {
		return err
	}
	var objects execCore
	if err := spec.LoadAndAssign(&objects, nil); err != nil {
		return err
	}
	links, err := attach(objects.HandleExec, objects.HandleExit)
	if err != nil {
		objects.Close()
		return err
	}
	// The optional programs stay open beside their links, so their run counts stay readable in the agent's fdinfo.
	var optional []*ebpf.Program
	if connect, program, err := s.startConnect(spec, &objects.execMaps); err == nil {
		links = append(links, connect)
		optional = append(optional, program)
	} else {
		s.Log.Warn("Could not start the eBPF connection program. The crypto_miner rule does not see connections to "+
			"mining pool ports on this host; every other rule runs.", "error", err)
	}
	if writes, programs, attached, err := s.startFileWrites(spec, &objects.execMaps); err == nil {
		links = append(links, writes...)
		optional = append(optional, programs...)
		s.fileWrites, s.writesAttach = true, attached
		s.runCredentials(ctx)
		if attached == KprobeAttach {
			s.Log.Info("This kernel cannot attach fentry to the file write functions, so the credential_file_write " +
				"rule runs on kprobes instead.")
		}
	} else {
		s.writesRefused = RefusalReason(err)
		s.Log.Warn("Could not start the eBPF file write programs. The credential_file_write rule does not run on this "+
			"host; every other rule runs.", "error", err)
	}
	closeObjects := func() {
		closeAll(links)
		closePrograms(optional)
		objects.Close()
	}
	reader, err := ringbuf.NewReader(objects.Events)
	if err != nil {
		closeObjects()
		return err
	}
	if drops, err := objects.Drops.Memory(); err == nil {
		s.drops = drops
	} else {
		s.Log.Warn("Could not map the eBPF drop counter. The check-in reports no dropped events.", "error", err)
	}
	go func() {
		<-ctx.Done()
		if err := reader.Flush(); err != nil {
			reader.Close()
		}
	}()
	go func() {
		defer closeObjects()
		defer reader.Close()
		s.read(reader)
	}()
	return nil
}

// startConnect fills the connect program's maps, then loads it against the exec object's maps and attaches it.
func (s *Exec) startConnect(spec *ebpf.CollectionSpec, maps *execMaps) (link.Link, *ebpf.Program, error) {
	for _, port := range s.Ports {
		if err := maps.ConnectPorts.Put(port, uint8(1)); err != nil {
			return nil, nil, fmt.Errorf("watching port %d: %w", port, err)
		}
	}
	if s.AllowLoopback {
		if err := maps.ConnectFlags.Put(uint32(0), connectAllowLoopback); err != nil {
			return nil, nil, err
		}
	}
	if s.ConnectHook != "" {
		spec.Programs[ConnectProgram].AttachTo = s.ConnectHook
	}
	var program struct {
		HandleConnect *ebpf.Program `ebpf:"handle_connect"`
	}
	options := &ebpf.CollectionOptions{MapReplacements: map[string]*ebpf.Map{
		EventsMap: maps.Events, DropsMap: maps.Drops, ConnectPortsMap: maps.ConnectPorts, ConnectFlagsMap: maps.ConnectFlags,
	}}
	if err := spec.LoadAndAssign(&program, options); err != nil {
		return nil, nil, err
	}
	connect, err := link.AttachTracing(link.TracingOptions{Program: program.HandleConnect})
	if err != nil {
		program.HandleConnect.Close()
		return nil, nil, err
	}
	return connect, program.HandleConnect, nil
}

// AttachFileWrites runs fentry, and kprobe only when the kernel answers that fentry is not supported. It answers which
// one ran, or else fentry's error with the kprobe's beside it, so RefusalReason gives what fentry alone would.
func AttachFileWrites(fentry func() error, kprobe func() error) (string, error) {
	err := fentry()
	if err == nil {
		return FentryAttach, nil
	}
	if !errors.Is(err, ebpf.ErrNotSupported) {
		return "", err
	}
	kprobeErr := kprobe()
	if kprobeErr == nil {
		return KprobeAttach, nil
	}
	return "", fmt.Errorf("%w; the kprobe fallback: %w", err, kprobeErr)
}

// startFileWrites loads the file open, rename, symlink and link programs against the exec object's maps and attaches
// all of them, or none, by fentry or else by kprobe, and answers which.
func (s *Exec) startFileWrites(spec *ebpf.CollectionSpec, maps *execMaps) ([]link.Link, []*ebpf.Program, string, error) {
	if s.FileOpenHook != "" {
		spec.Programs[FileOpenProgram].AttachTo = s.FileOpenHook
		spec.Programs[FileOpenKprobe].AttachTo = s.FileOpenHook
	}
	options := &ebpf.CollectionOptions{MapReplacements: map[string]*ebpf.Map{
		EventsMap: maps.Events, DropsMap: maps.Drops, FileWriteLimitMap: maps.FileWriteLimit,
		CredentialInodesMap: maps.CredentialInodes,
	}}
	s.fillCredentials(maps.CredentialInodes)
	var links []link.Link
	var programs []*ebpf.Program
	fentry := func() (err error) {
		if s.FileWriteKprobes {
			return fmt.Errorf("fentry left out for the kprobes: %w", ebpf.ErrNotSupported)
		}
		links, programs, err = startFentryWrites(spec, options)
		return err
	}
	kprobe := func() (err error) {
		links, programs, err = startKprobeWrites(spec, options)
		return err
	}
	attached, err := AttachFileWrites(fentry, kprobe)
	if err != nil {
		return nil, nil, "", err
	}
	return links, programs, attached, nil
}

func startFentryWrites(spec *ebpf.CollectionSpec, options *ebpf.CollectionOptions) ([]link.Link, []*ebpf.Program, error) {
	var loaded struct {
		HandleFileOpen *ebpf.Program `ebpf:"handle_file_open"`
		HandleRename   *ebpf.Program `ebpf:"handle_rename"`
		HandleSymlink  *ebpf.Program `ebpf:"handle_symlink"`
		HandleLink     *ebpf.Program `ebpf:"handle_link"`
	}
	if err := spec.LoadAndAssign(&loaded, options); err != nil {
		return nil, nil, err
	}
	programs := []*ebpf.Program{loaded.HandleFileOpen, loaded.HandleRename, loaded.HandleSymlink, loaded.HandleLink}
	links, err := attach(programs...)
	if err != nil {
		closePrograms(programs)
		return nil, nil, err
	}
	return links, programs, nil
}

// startKprobeWrites attaches each kprobe program to the kernel function its section names.
func startKprobeWrites(spec *ebpf.CollectionSpec, options *ebpf.CollectionOptions) ([]link.Link, []*ebpf.Program, error) {
	var loaded struct {
		HandleFileOpen *ebpf.Program `ebpf:"handle_file_open_kprobe"`
		HandleRename   *ebpf.Program `ebpf:"handle_rename_kprobe"`
		HandleSymlink  *ebpf.Program `ebpf:"handle_symlink_kprobe"`
		HandleLink     *ebpf.Program `ebpf:"handle_link_kprobe"`
	}
	if err := spec.LoadAndAssign(&loaded, options); err != nil {
		return nil, nil, err
	}
	programs := []*ebpf.Program{loaded.HandleFileOpen, loaded.HandleRename, loaded.HandleSymlink, loaded.HandleLink}
	var links []link.Link
	for i, name := range []string{FileOpenKprobe, RenameKprobe, SymlinkKprobe, LinkKprobe} {
		l, err := link.Kprobe(spec.Programs[name].AttachTo, programs[i], nil)
		if err != nil {
			closeAll(links)
			closePrograms(programs)
			return nil, nil, fmt.Errorf("kprobe %s: %w", spec.Programs[name].AttachTo, err)
		}
		links = append(links, l)
	}
	return links, programs, nil
}

// read stops once a flush has handed over the records queued when ctx ended.
func (s *Exec) read(reader *ringbuf.Reader) {
	var record ringbuf.Record
	reader.SetDeadline(time.Now().Add(DrainInterval))
	for {
		err := reader.ReadInto(&record)
		switch {
		case err == nil:
			s.Handle(record.RawSample)
		case errors.Is(err, os.ErrDeadlineExceeded):
			reader.SetDeadline(time.Now().Add(DrainInterval))
		case errors.Is(err, ringbuf.ErrFlushed), errors.Is(err, ringbuf.ErrClosed):
			return
		default:
			s.Log.Debug("Reading the eBPF ring buffer failed", "error", err)
		}
	}
}

func attach(programs ...*ebpf.Program) ([]link.Link, error) {
	var links []link.Link
	for _, program := range programs {
		l, err := link.AttachTracing(link.TracingOptions{Program: program})
		if err != nil {
			closeAll(links)
			return nil, err
		}
		links = append(links, l)
	}
	return links, nil
}

func closeAll(links []link.Link) {
	for _, l := range links {
		l.Close()
	}
}

func closePrograms(programs []*ebpf.Program) {
	for _, program := range programs {
		program.Close()
	}
}
