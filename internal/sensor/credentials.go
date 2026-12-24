package sensor

import (
	"bufio"
	"context"
	"encoding/binary"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/cilium/ebpf"
)

const (
	CredentialInodesMap = "credential_inodes"
	// CredentialSlots, CredentialProbes and CredentialSlotBytes are the kernel table's shape (exec.c): a file sits at
	// the slot its hash names or one of the next CredentialProbes.
	CredentialSlots     = 1024
	CredentialProbes    = 8
	CredentialSlotBytes = 16
	credentialSlotBits  = 10
	credentialHash      = 0x9E3779B97F4A7C15
	// MaxCredentialFiles keeps the table at most half full, so a file almost always finds a slot within the probes.
	MaxCredentialFiles = 512
	// CredentialRefreshInterval is how often the table is read again without a file write event asking for it.
	CredentialRefreshInterval = time.Minute
	// FlagInode marks a file write the table matched by device and inode, whatever name it was reached by.
	FlagInode     uint32 = 16
	accountsFile         = "etc/passwd"
	accountFields        = 7
	accountHome          = 5
	rootHome             = "root"
	sudoersDir           = "etc/sudoers.d"
	sshDir               = ".ssh"
)

var (
	etcCredentialFiles = []string{"etc/shadow", "etc/gshadow", "etc/passwd", "etc/group", "etc/sudoers"}
	sshKeyNames        = []string{"authorized_keys", "authorized_keys2"}
)

// FileID is a file's device, as stat(2) encodes it, and inode.
type FileID struct {
	Device uint64
	Inode  uint64
}

// HostCredentialFiles lists the credential files credential_file_write watches under root, in the host's layout: the
// account, password and sudo files in etc, the files sudo reads from etc/sudoers.d, and in root's and every account's
// home .ssh folder the authorized keys and the id_* private keys. What is missing or out of reach is left out.
func HostCredentialFiles(root string) []string {
	var files []string
	for _, name := range etcCredentialFiles {
		files = append(files, filepath.Join(root, name))
	}
	for _, name := range dirNames(filepath.Join(root, sudoersDir)) {
		if !strings.Contains(name, ".") && !strings.HasSuffix(name, "~") {
			files = append(files, filepath.Join(root, sudoersDir, name))
		}
	}
	homes := append([]string{filepath.Join(root, rootHome)}, accountHomes(root)...)
	slices.Sort(homes)
	for _, home := range slices.Compact(homes) {
		folder := filepath.Join(home, sshDir)
		for _, name := range dirNames(folder) {
			key := slices.Contains(sshKeyNames, name) || strings.HasPrefix(name, "id_") && !strings.HasSuffix(name, ".pub")
			if key {
				files = append(files, filepath.Join(folder, name))
			}
		}
	}
	return slices.DeleteFunc(files, func(file string) bool {
		info, err := os.Lstat(file)
		return err != nil || !info.Mode().IsRegular()
	})
}

func dirNames(dir string) []string {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var names []string
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	return names
}

// accountHomes answers the home folders /etc/passwd names, under root.
func accountHomes(root string) []string {
	file, err := os.Open(filepath.Join(root, accountsFile))
	if err != nil {
		return nil
	}
	defer file.Close()
	var homes []string
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		fields := strings.Split(scanner.Text(), ":")
		if len(fields) == accountFields && strings.HasPrefix(fields[accountHome], "/") {
			homes = append(homes, filepath.Join(root, fields[accountHome]))
		}
	}
	return homes
}

// KernelDevice converts a device as stat(2) encodes it to the kernel's dev_t (12-bit major, 20-bit minor).
func KernelDevice(dev uint64) uint32 {
	major := (dev>>8)&0xfff | (dev>>32)&^0xfff
	minor := dev&0xff | (dev>>12)&^0xff
	return uint32(major<<20 | minor&(1<<20-1))
}

// CredentialSlot is the slot the kernel program looks at first for a file.
func CredentialSlot(dev uint32, inode uint64) uint32 {
	return uint32((inode ^ uint64(dev)<<32) * credentialHash >> (64 - credentialSlotBits))
}

// CredentialInodes keeps the kernel's table of credential files, so a write through any name reaches the sensor.
// Files lists them; Table is the table's memory. The agent writes it whole on each Refresh and never reads it back.
type CredentialInodes struct {
	Files   func() []string
	Table   io.WriterAt
	mu      sync.Mutex
	paths   map[FileID]string
	changed chan struct{}
	once    sync.Once
}

// Refresh reads the files again and rewrites the table, so a file replaced by a rename matches by its new inode.
func (c *CredentialInodes) Refresh() error {
	paths := map[FileID]string{}
	table := make([]byte, CredentialSlots*CredentialSlotBytes)
	for _, file := range c.Files() {
		if len(paths) == MaxCredentialFiles {
			break
		}
		var stat syscall.Stat_t
		if syscall.Stat(file, &stat) != nil || stat.Ino == 0 {
			continue
		}
		id := FileID{Device: stat.Dev, Inode: stat.Ino}
		if _, known := paths[id]; known || !placeInode(table, KernelDevice(id.Device), id.Inode) {
			continue
		}
		paths[id] = file
	}
	if _, err := c.Table.WriteAt(table, 0); err != nil {
		return err
	}
	c.mu.Lock()
	c.paths = paths
	c.mu.Unlock()
	return nil
}

func placeInode(table []byte, dev uint32, inode uint64) bool {
	slot := CredentialSlot(dev, inode)
	for i := range uint32(CredentialProbes) {
		offset := ((slot + i) % CredentialSlots) * CredentialSlotBytes
		if binary.NativeEndian.Uint64(table[offset:]) != 0 {
			continue
		}
		binary.NativeEndian.PutUint64(table[offset:], inode)
		binary.NativeEndian.PutUint32(table[offset+8:], dev)
		return true
	}
	return false
}

// Path answers the credential file with this device and inode as of the last Refresh.
func (c *CredentialInodes) Path(id FileID) (string, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	path, ok := c.paths[id]
	return path, ok
}

// Len answers how many files the table holds.
func (c *CredentialInodes) Len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.paths)
}

func (c *CredentialInodes) signal() chan struct{} {
	c.once.Do(func() { c.changed = make(chan struct{}, 1) })
	return c.changed
}

// Changed asks Run for a refresh without waiting for it.
func (c *CredentialInodes) Changed() {
	select {
	case c.signal() <- struct{}{}:
	default:
	}
}

// fillCredentials maps the kernel's credential table and fills it before the file write programs attach. Without the
// mapping the table stays empty and the programs match by name alone.
func (s *Exec) fillCredentials(table *ebpf.Map) {
	if s.Credentials == nil {
		s.Credentials = &CredentialInodes{Files: func() []string { return HostCredentialFiles("/") }}
	}
	memory, err := table.Memory()
	if err == nil {
		s.Credentials.Table = memory
		err = s.Credentials.Refresh()
	}
	if err != nil {
		s.Log.Warn("Could not fill the eBPF credential file table. credential_file_write sees writes to credential "+
			"files under their own names only.", "error", err)
		s.Credentials = nil
	}
}

func (s *Exec) runCredentials(ctx context.Context) {
	if s.Credentials != nil {
		go s.Credentials.Run(ctx, CredentialRefreshInterval)
	}
}

// credentialFile names the credential file behind a write the table matched, and asks for a refresh after every file
// write, since a rename onto a credential file gives it a new inode.
func (s *Exec) credentialFile(event Event) Event {
	s.Credentials.Changed()
	if !event.ByInode {
		return event
	}
	if path, ok := s.Credentials.Path(FileID{Device: event.Device, Inode: event.Inode}); ok {
		event.File, event.Truncated = path, false
	}
	return event
}

// Run refreshes the table on each Changed and every interval until ctx ends.
func (c *CredentialInodes) Run(ctx context.Context, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		case <-c.signal():
		}
		// Only a closed mapping fails, once the sensor stops; the names still match until then.
		_ = c.Refresh()
	}
}
