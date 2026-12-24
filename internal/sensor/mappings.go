package sensor

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
)

const (
	MappingsProgram    = "list_mappings"
	MappingHeaderBytes = 32
	// MaxMappingBytes bounds List, which holds every mapping at once; a scan streams and has no byte bound.
	MaxMappingBytes = 16 << 20
	// MaxMappingsPerScan bounds the distinct files one scan keeps track of; each user but root gets
	// MaxLoadedFilesPerUID of them.
	MaxMappingsPerScan = 4 * MaxLoadedFiles
	MappingInterval    = 5 * time.Minute
)

var (
	ErrMappingsNotStarted = errors.New("the eBPF mapping iterator is not loaded")
	ErrTooManyMappings    = errors.New("the eBPF mapping iterator wrote more than List holds")
)

// RawMapping is the record the mapping iterator builds, header and full path buffer.
type RawMapping = mappingsMapping

// MappingHeader is the fixed start of each record the iterator writes; the PathLen bytes of path follow it.
type MappingHeader struct {
	Inode   uint64
	Pid     uint32
	Uid     uint32
	MntNs   uint32
	Dev     uint32
	Flags   uint32
	PathLen uint32
}

// Mapping is a file a process maps as code: its executable or a shared library. Path is empty when it was too deep or
// long for the program. Deleted marks a file unlinked since it was mapped, or one with no name on disk.
type Mapping struct {
	Executable
	PID     uint32
	UID     uint32
	Inode   uint64
	Device  uint64
	Deleted bool
}

func MappingsSpec() (*ebpf.CollectionSpec, error) {
	return loadMappings()
}

// DecodeMappings reads the iterator's output: records of a header and the path bytes it says it holds.
func DecodeMappings(data []byte) ([]Mapping, error) {
	var mappings []Mapping
	if err := EachMapping(bytes.NewReader(data), func(mapping Mapping) { mappings = append(mappings, mapping) }); err != nil {
		return nil, err
	}
	return mappings, nil
}

func shortRead(err error, what string) error {
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return fmt.Errorf("%w: the stream ended inside the %s", ErrShortRecord, what)
	}
	return err
}

// EachMapping decodes the records as they stream in and hands each to visit, so a scan holds one record at a time. It
// stops at the first broken record, after visiting every record before it.
func EachMapping(stream io.Reader, visit func(Mapping)) error {
	reader := bufio.NewReader(stream)
	pathBuffer := len(RawMapping{}.Path)
	for {
		var header MappingHeader
		if err := binary.Read(reader, binary.NativeEndian, &header); errors.Is(err, io.EOF) {
			return nil
		} else if err != nil {
			return shortRead(err, "header")
		}
		if int(header.PathLen) >= pathBuffer {
			return fmt.Errorf("%w: %d", ErrBadRecord, header.PathLen)
		}
		path := make([]int8, header.PathLen)
		if err := binary.Read(reader, binary.NativeEndian, path); err != nil {
			return shortRead(err, "path")
		}
		mapping := Mapping{
			Executable: Executable{MountNS: header.MntNs},
			PID:        header.Pid,
			UID:        header.Uid,
			Inode:      header.Inode,
			Device:     userDevice(header.Dev),
			Deleted:    header.Flags&FlagDeleted != 0,
		}
		if header.Flags&FlagTruncated == 0 {
			mapping.Path = joinComponents(path)
		}
		visit(mapping)
	}
}

// Mappings runs the mapping iterator and keeps in Loaded each file mapped in the host's own mount namespace. It is
// loaded while the agent holds the eBPF capabilities and scanned every MappingInterval after the drop, through the
// iterator helper on kernels that refuse to open it without them. Until SetHostNS names the host's namespace a scan
// keeps nothing.
type Mappings struct {
	Log     *slog.Logger
	Now     func() time.Time
	Loaded  *Executables
	mu      sync.Mutex
	objects *mappingsObjects
	link    *link.Iter
	hostNS  atomic.Uint32
	skipped atomic.Uint64
	deleted atomic.Uint64
	scanned atomic.Bool
	started atomic.Pointer[time.Time]
}

// SetHostNS names the host's mount namespace, the only one a scan keeps files from.
func (m *Mappings) SetHostNS(namespace uint32) {
	m.hostNS.Store(namespace)
	m.Loaded.SetHostNS(namespace)
}

// Counters answers the file counters: the set's evictions and caps, the files scans skipped past their budgets, and
// the deleted files the last scan found still mapped.
func (m *Mappings) Counters() Counters {
	return Counters{
		EvictedFiles:    m.Loaded.Evicted(),
		CappedFiles:     m.Loaded.Capped(),
		SkippedMappings: m.skipped.Load(),
		DeletedFiles:    m.deleted.Load(),
	}
}

// Scanned tells whether a scan has finished since the iterator loaded, which a check-in sends as mapping_iterator.
func (m *Mappings) Scanned() bool {
	return m.scanned.Load()
}

// WindowStartedAt answers when the first scan that read its whole stream read its records, the start of the
// loaded-file window whose age a check-in sends as window_seconds; zero before such a scan, and later scans never move
// it. The time keeps its monotonic reading, so a wall clock set later does not change the age.
func (m *Mappings) WindowStartedAt() time.Time {
	if started := m.started.Load(); started != nil {
		return *started
	}
	return time.Time{}
}

func (m *Mappings) Start() error {
	var objects mappingsObjects
	if err := loadMappingsObjects(&objects, nil); err != nil {
		return err
	}
	iter, err := link.AttachIter(link.IterOptions{Program: objects.ListMappings})
	if err != nil {
		objects.Close()
		return err
	}
	iterators.add(iter)
	m.mu.Lock()
	defer m.mu.Unlock()
	m.objects, m.link = &objects, iter
	return nil
}

func (m *Mappings) read() ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.link == nil {
		return nil, ErrMappingsNotStarted
	}
	reader, err := iterators.open(m.link)
	if err != nil {
		return nil, err
	}
	defer reader.Close()
	data, err := io.ReadAll(io.LimitReader(reader, MaxMappingBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > MaxMappingBytes {
		return nil, ErrTooManyMappings
	}
	return data, nil
}

// List reads every process's code mappings once.
func (m *Mappings) List() ([]Mapping, error) {
	data, err := m.read()
	if err != nil {
		return nil, err
	}
	return DecodeMappings(data)
}

// Scan reads the iterator once, keeping the files as the records stream in.
func (m *Mappings) Scan() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.link == nil {
		return ErrMappingsNotStarted
	}
	reader, err := iterators.open(m.link)
	if err != nil {
		return err
	}
	defer reader.Close()
	return m.Ingest(reader)
}

// Ingest keeps the files in one scan's stream of records. A broken record ends the scan, which keeps what it read.
func (m *Mappings) Ingest(stream io.Reader) error {
	scan := m.newScan()
	err := EachMapping(stream, scan.add)
	scan.finish(err == nil)
	return err
}

// Record keeps the mappings found by one scan, all seen at the same time.
func (m *Mappings) Record(mappings []Mapping) {
	scan := m.newScan()
	for _, mapping := range mappings {
		scan.add(mapping)
	}
	scan.finish(true)
}

// scannedFile is one file in one scan: a deleted file by its device and inode alone, any other by its path and the
// uid that maps it.
type scannedFile struct {
	path    string
	uid     uint32
	device  uint64
	inode   uint64
	deleted bool
}

// mappingScan keeps one scan within its budgets. Repeats of a file cost nothing, so a process mapping one file
// thousands of times spends one slot; mappings in other mount namespaces are dropped before they cost anything.
type mappingScan struct {
	m       *Mappings
	now     time.Time
	hostNS  uint32
	files   map[scannedFile]struct{}
	users   map[uint32]int
	deleted uint64
}

func (m *Mappings) newScan() *mappingScan {
	return &mappingScan{m: m, now: m.Now(), hostNS: m.hostNS.Load(), files: map[scannedFile]struct{}{}, users: map[uint32]int{}}
}

// add keeps a mapping in the host's namespace unless the scan or its user is out of budget, which it counts as
// skipped. A deleted file is counted, never kept: its path now names another file, whose package did not run.
func (s *mappingScan) add(mapping Mapping) {
	if s.hostNS == 0 || mapping.MountNS != s.hostNS {
		return
	}
	file := scannedFile{path: mapping.Path, uid: mapping.UID, device: mapping.Device, inode: mapping.Inode}
	if mapping.Deleted {
		file = scannedFile{device: mapping.Device, inode: mapping.Inode, deleted: true}
	} else if mapping.Path == "" {
		return
	}
	if _, ok := s.files[file]; ok {
		return
	}
	if len(s.files) >= MaxMappingsPerScan || (mapping.UID != 0 && s.users[mapping.UID] >= MaxLoadedFilesPerUID) {
		s.m.skipped.Add(1)
		return
	}
	s.files[file] = struct{}{}
	if mapping.UID != 0 {
		s.users[mapping.UID]++
	}
	if mapping.Deleted {
		s.deleted++
		return
	}
	s.m.Loaded.RecordBy(mapping.Executable, mapping.UID, s.now)
}

// finish starts the window only with a scan that read its whole stream, since a broken one may have missed files.
func (s *mappingScan) finish(whole bool) {
	s.m.deleted.Store(s.deleted)
	if whole {
		s.m.started.CompareAndSwap(nil, &s.now)
	}
	s.m.scanned.Store(true)
}

// Run scans at once and then every interval until ctx ends.
func (m *Mappings) Run(ctx context.Context, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		if err := m.Scan(); err != nil {
			m.Log.Debug("Reading the eBPF mapping iterator failed; the files read before the failure are kept", "error", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (m *Mappings) Close() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.link != nil {
		iterators.remove(m.link)
		m.link.Close()
		m.objects.Close()
		m.link, m.objects = nil, nil
	}
}
