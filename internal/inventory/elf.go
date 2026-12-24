package inventory

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

const (
	// MaxELFProbes is how many files one ELF pass opens at most; the packages it does not reach are left out.
	MaxELFProbes  = 32768
	elfHeaderSize = 18
	elfTypeExec   = 2
	elfTypeShared = 3
	elfDataLittle = 1
	elfDataBig    = 2
)

var elfMagic = []byte{0x7f, 'E', 'L', 'F'}

const (
	mountInfoPath   = "proc/self/mountinfo"
	mountPointField = 4
)

// FUSE and network filesystems by mount table name; a FUSE type carries its subtype after a dot (fuse.sshfs).
var remoteMountKinds = map[string]bool{
	"fuse": true, "fuseblk": true, "nfs": true, "nfs4": true, "cifs": true, "smb3": true, "smbfs": true, "9p": true,
	"ceph": true, "glusterfs": true, "afs": true, "ncpfs": true, "lustre": true, "orangefs": true, "virtiofs": true,
}

// The same filesystems by statfs(2) magic number, for a mount that appears after the mount table was read.
var remoteFilesystems = map[int64]bool{
	0x65735546: true, // FUSE
	0x6969:     true, // NFS
	0x517b:     true, // SMB
	0xff534d42: true, // CIFS
	0xfe534d42: true, // SMB2
	0x01021997: true, // 9P
	0x00c36400: true, // Ceph
	0x5346414f: true, // AFS
	0x6b414653: true, // kAFS
	0x564c:     true, // NCP
	0x0bd00bd0: true, // Lustre
	0x20030528: true, // OrangeFS
	0x73757245: true, // Coda
}

// The folders programs and shared libraries are installed in. Files elsewhere are never opened.
var elfFolders = []string{
	"/bin/", "/sbin/", "/lib/", "/lib32/", "/lib64/", "/libx32/",
	"/usr/bin/", "/usr/sbin/", "/usr/lib/", "/usr/lib32/", "/usr/lib64/", "/usr/libx32/", "/usr/libexec/",
	"/opt/",
}

// No process maps the kernel, its modules, firmware, boot loaders or debug symbols, so their files never count.
var skippedFolders = []string{
	"/boot/", "/lib/modules/", "/usr/lib/modules/", "/lib/firmware/", "/usr/lib/firmware/", "/usr/lib/debug/",
	"/usr/lib/grub/", "/usr/lib/shim/", "/usr/lib/systemd/boot/",
}

// Extensions of the text and data files packages put in library folders, skipped without being opened.
var textExtensions = map[string]bool{
	".py": true, ".pyc": true, ".pyi": true, ".pm": true, ".pl": true, ".rb": true, ".js": true, ".h": true,
	".hpp": true, ".mo": true, ".gz": true, ".xz": true, ".zst": true, ".txt": true, ".json": true, ".html": true,
	".png": true, ".svg": true, ".xml": true, ".a": true, ".la": true, ".pc": true, ".typelib": true,
	".cmake": true, ".conf": true,
}

var (
	unclaimedPrefixes  = []string{"linux-", "kernel", "grub", "shim", "dracut", "initramfs", "plymouth"}
	unclaimedFragments = []string{"firmware", "microcode", "boot"}
)

// claimable tells whether a package may be said to own an ELF file: never a kernel, firmware, boot loader or
// microcode package, since no process maps them and a missing mapping says nothing about them.
func claimable(name string) bool {
	name = strings.ToLower(name)
	for _, prefix := range unclaimedPrefixes {
		if strings.HasPrefix(name, prefix) {
			return false
		}
	}
	for _, fragment := range unclaimedFragments {
		if strings.Contains(name, fragment) {
			return false
		}
	}
	return true
}

func candidate(listed string) bool {
	if textExtensions[path.Ext(listed)] {
		return false
	}
	for _, skipped := range skippedFolders {
		if strings.HasPrefix(listed, skipped) {
			return false
		}
	}
	for _, folder := range elfFolders {
		if strings.HasPrefix(listed, folder) {
			return true
		}
	}
	return false
}

// elfProber opens at most left files under root and tells which are ELF executables or shared objects. It stops when
// ctx ends, and never touches a path on a FUSE or network mount, whose server could make any call on it hang.
type elfProber struct {
	ctx    context.Context
	root   string
	left   int
	remote []string
}

func (p *elfProber) exhausted() bool {
	return p.left <= 0 || p.ctx.Err() != nil
}

func (p *elfProber) onRemoteMount(listed string) bool {
	for _, mountPoint := range p.remote {
		if listed == mountPoint || strings.HasPrefix(listed, strings.TrimSuffix(mountPoint, "/")+"/") {
			return true
		}
	}
	return false
}

// loadable reads the first bytes of a regular file a package lists. The type is checked on the open descriptor, so a
// path swapped for a FIFO or a device after listing is refused before any read, and the read is a plain read(2) that
// a non-blocking descriptor cannot park. A symlink is not followed, since the package lists its target too, and a
// relocatable object such as a kernel module is never mapped by a process.
func (p *elfProber) loadable(listed string) bool {
	if p.exhausted() || !candidate(listed) || p.onRemoteMount(listed) {
		return false
	}
	p.left--
	fd, err := syscall.Open(filepath.Join(p.root, listed), syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return false
	}
	defer syscall.Close(fd)
	var info syscall.Stat_t
	if err := syscall.Fstat(fd, &info); err != nil || info.Mode&syscall.S_IFMT != syscall.S_IFREG || info.Size < elfHeaderSize {
		return false
	}
	var where syscall.Statfs_t
	if err := syscall.Fstatfs(fd, &where); err != nil || remoteFilesystems[int64(where.Type)] {
		return false
	}
	header, ok := readHeader(fd)
	if !ok || !bytes.HasPrefix(header, elfMagic) {
		return false
	}
	var fileType uint16
	switch header[5] {
	case elfDataLittle:
		fileType = binary.LittleEndian.Uint16(header[16:])
	case elfDataBig:
		fileType = binary.BigEndian.Uint16(header[16:])
	}
	return fileType == elfTypeExec || fileType == elfTypeShared
}

func readHeader(fd int) ([]byte, bool) {
	header := make([]byte, elfHeaderSize)
	for read := 0; read < elfHeaderSize; {
		n, err := syscall.Read(fd, header[read:])
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		if err != nil || n <= 0 {
			return nil, false
		}
		read += n
	}
	return header, true
}

func (p *elfProber) listsELF(list []byte) bool {
	scanner := bufio.NewScanner(bytes.NewReader(list))
	scanner.Buffer(nil, len(list)+1)
	for scanner.Scan() && !p.exhausted() {
		if p.loadable(scanner.Text()) {
			return true
		}
	}
	return false
}

// ELFPackages lists the installed packages that own an ELF executable or shared object in the usual binary and
// library folders, once each and sorted, from dpkg's file lists when its status file exists and from rpm's file
// database otherwise. Each package stops at its first ELF file, the pass opens at most MaxELFProbes files, and
// kernel, firmware, boot and microcode packages are never listed.
//
// When ctx ends first, it answers the packages found so far with ctx's error. A cut list is safe to send, since a
// package left out is unknown, never "not loaded".
func (c Collector) ELFPackages(ctx context.Context) ([]Package, error) {
	prober := &elfProber{ctx: ctx, root: c.path(""), left: MaxELFProbes, remote: c.remoteMounts()}
	var packages []Package
	status, err := readBounded(c.path(dpkgStatusPath), databaseBytes)
	switch {
	case err == nil:
		packages, err = c.dpkgELF(ParseDpkgStatus(status), prober)
	case errors.Is(err, fs.ErrNotExist):
		var output []byte
		output, err = c.rpmFiles(ctx)
		packages = sortedPackages(rpmELF(output, prober))
	default:
		return nil, fmt.Errorf("reading the dpkg status file: %w", err)
	}
	if err != nil {
		return nil, err
	}
	return packages, ctx.Err()
}

// remoteMounts lists the mount points of FUSE and network filesystems from the agent's own mount table, none when it
// cannot be read. The descriptor check in loadable still refuses a mount that appears after this read.
func (c Collector) remoteMounts() []string {
	table, err := readBounded(c.path(mountInfoPath), databaseBytes)
	if err != nil {
		return nil
	}
	var mounts []string
	for _, line := range strings.Split(string(table), "\n") {
		before, after, ok := strings.Cut(line, " - ")
		fields, kind := strings.Fields(before), strings.Fields(after)
		if !ok || len(fields) < mountPointField+1 || len(kind) == 0 || !remoteKind(kind[0]) {
			continue
		}
		mounts = append(mounts, unescapeMount(fields[mountPointField]))
	}
	return mounts
}

func remoteKind(kind string) bool {
	base, _, _ := strings.Cut(kind, ".")
	return remoteMountKinds[base]
}

// unescapeMount undoes the kernel's octal escapes of space, tab, newline and backslash in a mount table path.
func unescapeMount(escaped string) string {
	var out strings.Builder
	for i := 0; i < len(escaped); i++ {
		if escaped[i] == '\\' && i+4 <= len(escaped) {
			if value, err := strconv.ParseUint(escaped[i+1:i+4], 8, 8); err == nil {
				out.WriteByte(byte(value))
				i += 3
				continue
			}
		}
		out.WriteByte(escaped[i])
	}
	return out.String()
}

func (c Collector) dpkgELF(installed []Package, prober *elfProber) ([]Package, error) {
	owners := map[dpkgName]bool{}
	err := c.eachDpkgList(func(name dpkgName, list []byte) bool {
		if claimable(name.name) && prober.listsELF(list) {
			owners[name] = true
		}
		return !prober.exhausted()
	})
	if err != nil {
		return nil, err
	}
	return installedOwners(installed, owners), nil
}

// rpmELF reads the output of rpm -qa --queryformat RpmFilesFormat, whose lines come grouped by package.
func rpmELF(output []byte, prober *elfProber) []Package {
	var found []Package
	claimed := map[string]bool{}
	for _, line := range strings.Split(string(output), "\n") {
		if prober.exhausted() {
			break
		}
		listed, fields, ok := strings.Cut(line, "\t")
		if !ok || claimed[fields] || !candidate(listed) {
			continue
		}
		packages := ParseRpmQuery([]byte(fields))
		if len(packages) == 0 || !claimable(packages[0].Name) || !prober.loadable(listed) {
			continue
		}
		claimed[fields] = true
		found = append(found, packages...)
	}
	return found
}
