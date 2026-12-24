package tests

import (
	"context"
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"syscall"
	"testing"
	"time"

	"github.com/AuditWard/auditward-agent/internal/rules"
	"github.com/AuditWard/auditward-agent/internal/sensor"
	"github.com/cilium/ebpf"
)

// slotTable stands in for the credential table's memory mapping.
type slotTable []byte

func (s slotTable) WriteAt(p []byte, off int64) (int, error) {
	return copy(s[off:], p), nil
}

func newSlotTable() slotTable {
	return make(slotTable, sensor.CredentialSlots*sensor.CredentialSlotBytes)
}

func fileID(t *testing.T, path string) sensor.FileID {
	t.Helper()
	var stat syscall.Stat_t
	if err := syscall.Stat(path, &stat); err != nil {
		t.Fatal(err)
	}
	return sensor.FileID{Device: stat.Dev, Inode: stat.Ino}
}

// probe answers whether the table holds id where the kernel program looks for it: from its hash slot, up to
// CredentialProbes slots on, stopping at an empty one.
func probe(table slotTable, id sensor.FileID) bool {
	dev := sensor.KernelDevice(id.Device)
	slot := sensor.CredentialSlot(dev, id.Inode)
	for i := range uint32(sensor.CredentialProbes) {
		offset := ((slot + i) % sensor.CredentialSlots) * sensor.CredentialSlotBytes
		inode := binary.NativeEndian.Uint64(table[offset:])
		if inode == 0 {
			return false
		}
		if inode == id.Inode && binary.NativeEndian.Uint32(table[offset+8:]) == dev {
			return true
		}
	}
	return false
}

func usedSlots(table slotTable) int {
	used := 0
	for offset := 0; offset < len(table); offset += sensor.CredentialSlotBytes {
		if binary.NativeEndian.Uint64(table[offset:]) != 0 {
			used++
		}
	}
	return used
}

func fixedFiles(files ...string) func() []string {
	return func() []string { return files }
}

func makeFiles(t *testing.T, dir string, names ...string) []string {
	t.Helper()
	var paths []string
	for _, name := range names {
		path := filepath.Join(dir, name)
		writeFile(t, path, "line\n")
		paths = append(paths, path)
	}
	return paths
}

// AC-host-credential-inode-5
func TestHostCredentialFilesNamesTheFilesTheRuleWatches(t *testing.T) {
	root := t.TempDir()
	makeFiles(t, root,
		"etc/shadow", "etc/passwd", "etc/group", "etc/sudoers", "etc/hosts",
		"etc/sudoers.d/90-deploy", "etc/sudoers.d/90-deploy.tmp", "etc/sudoers.d/old~",
		"root/.ssh/authorized_keys", "root/.ssh/id_ed25519", "root/.ssh/id_ed25519.pub", "root/.ssh/known_hosts",
		"home/alice/.ssh/authorized_keys2", "home/alice/.ssh/id_rsa", "home/alice/.ssh/config",
	)
	writeFile(t, filepath.Join(root, "etc/passwd"),
		"root:x:0:0:root:/root:/bin/bash\nalice:x:1000:1000::/home/alice:/bin/bash\n"+
			"nobody:x:65534:65534::/nonexistent:/usr/sbin/nologin\nbroken\n")

	got := sensor.HostCredentialFiles(root)

	want := []string{
		"etc/group", "etc/passwd", "etc/shadow", "etc/sudoers", "etc/sudoers.d/90-deploy",
		"home/alice/.ssh/authorized_keys2", "home/alice/.ssh/id_rsa",
		"root/.ssh/authorized_keys", "root/.ssh/id_ed25519",
	}
	for i, file := range want {
		want[i] = filepath.Join(root, file)
	}
	slices.Sort(got)
	if !slices.Equal(got, want) {
		t.Errorf("credential files\n%v\nwant (missing gshadow skipped)\n%v", got, want)
	}
	for _, file := range got {
		if !rules.CredentialFile(file) {
			t.Errorf("listed %s, which credential_file_write does not match", file)
		}
	}
}

// AC-host-credential-inode-1 AC-host-credential-inode-5
func TestTheTableHoldsEachCredentialFileWhereTheKernelProbes(t *testing.T) {
	files := makeFiles(t, t.TempDir(), "etc/shadow", "etc/gshadow", ".ssh/authorized_keys")
	table := newSlotTable()
	credentials := &sensor.CredentialInodes{Files: fixedFiles(append(files, "/nonexistent/etc/shadow")...), Table: table}

	if err := credentials.Refresh(); err != nil {
		t.Fatal(err)
	}

	for _, file := range files {
		id := fileID(t, file)
		if !probe(table, id) {
			t.Errorf("the table does not hold %s (%+v) within %d probes of its slot", file, id, sensor.CredentialProbes)
		}
		if path, ok := credentials.Path(id); !ok || path != file {
			t.Errorf("Path(%+v) = %q, %v, want %s", id, path, ok, file)
		}
	}
	if used := usedSlots(table); used != len(files) {
		t.Errorf("%d slots used, want %d", used, len(files))
	}
}

// AC-host-credential-inode-4
func TestTheTableFollowsACredentialFileReplacedByARename(t *testing.T) {
	dir := t.TempDir()
	files := makeFiles(t, dir, "etc/shadow", "etc/shadow+")
	shadow := files[0]
	table := newSlotTable()
	credentials := &sensor.CredentialInodes{Files: fixedFiles(shadow), Table: table}
	if err := credentials.Refresh(); err != nil {
		t.Fatal(err)
	}
	old := fileID(t, shadow)

	if err := os.Rename(files[1], shadow); err != nil {
		t.Fatal(err)
	}
	if err := credentials.Refresh(); err != nil {
		t.Fatal(err)
	}

	replaced := fileID(t, shadow)
	if !probe(table, replaced) {
		t.Errorf("the table does not hold the new inode %+v", replaced)
	}
	if probe(table, old) {
		t.Errorf("the table still holds the replaced inode %+v", old)
	}
	if _, ok := credentials.Path(old); ok {
		t.Errorf("Path answers the replaced inode %+v", old)
	}
	if used := usedSlots(table); used != 1 {
		t.Errorf("%d slots used, want 1", used)
	}
}

// AC-host-credential-inode-5
func TestTheTableKeepsAtMostMaxCredentialFiles(t *testing.T) {
	dir := t.TempDir()
	var names []string
	for i := range sensor.MaxCredentialFiles + 40 {
		names = append(names, fmt.Sprintf("etc/sudoers.d/%03d", i))
	}
	files := makeFiles(t, dir, names...)
	table := newSlotTable()
	credentials := &sensor.CredentialInodes{Files: fixedFiles(files...), Table: table}

	if err := credentials.Refresh(); err != nil {
		t.Fatal(err)
	}

	if used := usedSlots(table); used != sensor.MaxCredentialFiles {
		t.Errorf("%d slots used for %d files, want %d", used, len(files), sensor.MaxCredentialFiles)
	}
	if credentials.Len() != sensor.MaxCredentialFiles {
		t.Errorf("%d files kept, want %d", credentials.Len(), sensor.MaxCredentialFiles)
	}
}

// AC-host-credential-inode-1
func TestKernelDeviceUndoesTheUserEncoding(t *testing.T) {
	for user, kernel := range map[uint64]uint32{
		0x801:     8<<20 | 1,
		0x1010302: 259<<20 | 0x1002,
	} {
		if got := sensor.KernelDevice(user); got != kernel {
			t.Errorf("KernelDevice(%#x) = %#x, want %#x", user, got, kernel)
		}
	}
}

// inodeWrite is a file write record the kernel matched by device and inode, under the name it was written through.
func inodeWrite(t *testing.T, id sensor.FileID, written string, flags uint32) []byte {
	t.Helper()
	components, used := walked(written)
	return encodeEvent(t, sensor.RawEvent{
		Kind: uint32(sensor.KindFileWrite), Pid: writerPID, Uid: 0, Parents: [8]uint32{writerParent, 1},
		MntNs: hostMountNS, Flags: flags | sensor.FlagInode, Inode: id.Inode, Dev: sensor.KernelDevice(id.Device),
		Comm: comm("tee"), Path: components, PathLen: used,
	})
}

// AC-host-credential-inode-1 AC-host-credential-inode-3
func TestAWriteThroughAnotherNameNamesTheCredentialFile(t *testing.T) {
	dir := t.TempDir()
	files := makeFiles(t, dir, "etc/shadow", "notes")
	credentials := &sensor.CredentialInodes{Files: fixedFiles(files[0]), Table: newSlotTable()}
	if err := credentials.Refresh(); err != nil {
		t.Fatal(err)
	}
	var got []sensor.Event
	runner := &sensor.Exec{
		Log: quietLog(), Now: time.Now, Seen: sensor.NewExecutables(), Credentials: credentials,
		Observe: func(e sensor.Event) { got = append(got, e) },
	}

	runner.Handle(inodeWrite(t, fileID(t, files[0]), "/tmp/x/alias", 0))
	runner.Handle(inodeWrite(t, fileID(t, files[0]), "/tmp/x/copy", sensor.FlagLinked))
	runner.Handle(inodeWrite(t, fileID(t, files[1]), "/tmp/x/other", 0))

	if len(got) != 3 {
		t.Fatalf("events %+v, want three file writes", got)
	}
	want := []struct {
		file   string
		alias  string
		linked bool
	}{{files[0], "/tmp/x/alias", false}, {files[0], "/tmp/x/copy", true}, {"/tmp/x/other", "/tmp/x/other", false}}
	for i, event := range got {
		if event.File != want[i].file || event.Alias != want[i].alias || event.Linked != want[i].linked {
			t.Errorf("event %d file %q alias %q linked %v, want %+v", i, event.File, event.Alias, event.Linked, want[i])
		}
	}
}

// AC-host-credential-inode-1
func TestAWriteThroughAHardLinkFiresForTheCredentialFile(t *testing.T) {
	dir := t.TempDir()
	shadow := makeFiles(t, dir, "etc/shadow")[0]
	credentials := &sensor.CredentialInodes{Files: fixedFiles(shadow), Table: newSlotTable()}
	if err := credentials.Refresh(); err != nil {
		t.Fatal(err)
	}
	detector, hits := newTestDetector(writerProc(t))
	runner := &sensor.Exec{
		Log: quietLog(), Now: time.Now, Seen: sensor.NewExecutables(), Observe: detector.Handle, Credentials: credentials,
	}

	runner.Handle(inodeWrite(t, fileID(t, shadow), "/tmp/x/alias", 0))

	if files := credentialFiles(hits.all()); !slices.Equal(files, []string{shadow}) {
		t.Errorf("hits for %v, want one for %s", files, shadow)
	}
	if got := credentialHits(hits.all()); len(got) == 1 && got[0].Chain[0].PID != writerPID {
		t.Errorf("hit chain %+v, want the writer first", got[0].Chain)
	}
}

// AC-host-credential-inode-4
func TestAFileWriteEventReloadsTheTable(t *testing.T) {
	dir := t.TempDir()
	files := makeFiles(t, dir, "etc/shadow", "etc/shadow+")
	shadow := files[0]
	table := newSlotTable()
	credentials := &sensor.CredentialInodes{Files: fixedFiles(shadow), Table: table}
	if err := credentials.Refresh(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go credentials.Run(ctx, time.Hour)
	runner := &sensor.Exec{Log: quietLog(), Now: time.Now, Seen: sensor.NewExecutables(), Credentials: credentials}
	if err := os.Rename(files[1], shadow); err != nil {
		t.Fatal(err)
	}
	replaced := fileID(t, shadow)
	components, used := walked(shadow)

	runner.Handle(encodeEvent(t, sensor.RawEvent{
		Kind: uint32(sensor.KindFileWrite), Pid: writerPID, Flags: sensor.FlagRenamed, Path: components, PathLen: used,
	}))

	for range 50 {
		if _, ok := credentials.Path(replaced); ok {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if path, ok := credentials.Path(replaced); !ok || path != shadow || !probe(table, replaced) {
		t.Errorf("after a rename onto %s the table does not hold its new inode %+v", shadow, replaced)
	}
}

// AC-host-credential-inode-1
func TestTheCommittedObjectHoldsTheCredentialTable(t *testing.T) {
	spec, err := sensor.ExecSpec()
	if err != nil {
		t.Fatal(err)
	}

	table, ok := spec.Maps[sensor.CredentialInodesMap]
	if !ok {
		t.Fatalf("no map %s in the object", sensor.CredentialInodesMap)
	}
	if table.Type != ebpf.Array || table.MaxEntries != sensor.CredentialSlots ||
		table.ValueSize != sensor.CredentialSlotBytes || table.Flags&mmapableMap == 0 {
		t.Errorf("credential table %+v, want a memory-mapped array of %d slots of %d bytes",
			table, sensor.CredentialSlots, sensor.CredentialSlotBytes)
	}
}
