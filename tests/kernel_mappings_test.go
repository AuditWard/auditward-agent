//go:build kerneltest

package tests

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/AuditWard/auditward-agent/internal/inventory"
	"github.com/AuditWard/auditward-agent/internal/sensor"
	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"
)

const sleepBinary = "/usr/bin/sleep"

// kernelHasTaskVMA reads the running kernel's own BTF for the task_vma iterator (kernel 5.12, backported by RHEL 8).
func kernelHasTaskVMA() (bool, error) {
	spec, err := btf.LoadKernelSpec()
	if err != nil {
		return false, err
	}
	if _, err := spec.AnyTypeByName("bpf_iter__task_vma"); errors.Is(err, btf.ErrNotFound) {
		return false, nil
	} else if err != nil {
		return false, err
	}
	return true, nil
}

// loadMappings starts the mapping iterator and answers whether it runs. It may be missing only on a kernel without
// the task_vma iterator, where the start must fail as not supported.
func loadMappings(mappings *sensor.Mappings) (bool, error) {
	err := mappings.Start()
	if err == nil {
		return true, nil
	}
	present, btfErr := kernelHasTaskVMA()
	if btfErr != nil {
		return false, errors.Join(err, btfErr)
	}
	if present || !errors.Is(err, ebpf.ErrNotSupported) {
		return false, err
	}
	return false, nil
}

// startMappings answers nil on a kernel without the task_vma iterator, where the start failed as it should.
func startMappings(t *testing.T) *sensor.Mappings {
	t.Helper()
	mappings := &sensor.Mappings{Log: quietLog(), Now: time.Now, Loaded: sensor.NewLoadedFiles()}
	mappings.SetHostNS(ownMountNS(t))
	running, err := loadMappings(mappings)
	if err != nil {
		t.Fatalf("loading the mapping iterator: %v", err)
	}
	if !running {
		t.Log("this kernel has no task_vma iterator, and the mapping iterator failed to load as not supported")
		return nil
	}
	t.Cleanup(mappings.Close)
	return mappings
}

// codeFiles reads the files a process maps as code from its /proc maps, the kernel's own answer.
func codeFiles(pid int) ([]string, error) {
	maps, err := os.ReadFile(fmt.Sprintf("/proc/%d/maps", pid))
	if err != nil {
		return nil, err
	}
	var files []string
	for _, line := range strings.Split(string(maps), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 6 && strings.Contains(fields[1], "x") && strings.HasPrefix(fields[5], "/") {
			files = append(files, fields[5])
		}
	}
	slices.Sort(files)
	return slices.Compact(files), nil
}

// sleeper starts a dynamically linked program and answers it with its code files once the loader has mapped the C
// library.
func sleeper() (*exec.Cmd, []string, error) {
	command := exec.Command(sleepBinary, "60")
	if err := command.Start(); err != nil {
		return nil, nil, err
	}
	for range 100 {
		files, err := codeFiles(command.Process.Pid)
		if err == nil && slices.ContainsFunc(files, isLibc) {
			return command, files, nil
		}
		time.Sleep(20 * time.Millisecond)
	}
	stopSleeper(command)
	return nil, nil, errors.New("the sleeper never mapped the C library")
}

func stopSleeper(command *exec.Cmd) {
	_ = command.Process.Kill()
	_ = command.Wait()
}

func isLibc(path string) bool {
	return strings.Contains(path, "/libc.so") || strings.Contains(path, "/libc-")
}

// mappedFilesListed checks that a scan keeps every code file of a running dynamically linked program.
func mappedFilesListed(mappings *sensor.Mappings, mountNS uint32) error {
	command, files, err := sleeper()
	if err != nil {
		return err
	}
	defer stopSleeper(command)
	if err := mappings.Scan(); err != nil {
		return fmt.Errorf("scanning the mappings: %w", err)
	}
	loaded := mappings.Loaded.Recent(time.Now())
	for _, file := range files {
		if !slices.Contains(loaded, sensor.Executable{MountNS: mountNS, Path: file}) {
			return fmt.Errorf("%s in mount namespace %d is not in the loaded files", file, mountNS)
		}
	}
	return nil
}

// AC-host-loaded-packages-12 AC-agent-old-kernel-iterators-6
func TestKernelListsTheBinaryAndLibrariesARunningProgramMaps(t *testing.T) {
	mappings := startMappings(t)
	if mappings == nil {
		return
	}

	if err := mappedFilesListed(mappings, ownMountNS(t)); err != nil {
		t.Fatal(err)
	}
}

// AC-host-loaded-packages-12 AC-agent-old-kernel-iterators-6
func TestKernelGivesEachMappingItsProcessInodeAndDevice(t *testing.T) {
	mappings := startMappings(t)
	if mappings == nil {
		return
	}
	command, files, err := sleeper()
	if err != nil {
		t.Fatal(err)
	}
	defer stopSleeper(command)
	libc := files[slices.IndexFunc(files, isLibc)]
	var info syscall.Stat_t
	if err := syscall.Stat(libc, &info); err != nil {
		t.Fatal(err)
	}

	found, err := mappings.List()

	if err != nil {
		t.Fatal(err)
	}
	index := slices.IndexFunc(found, func(m sensor.Mapping) bool {
		return m.PID == uint32(command.Process.Pid) && m.Path == libc
	})
	if index < 0 {
		t.Fatalf("no mapping of %s by pid %d", libc, command.Process.Pid)
	}
	got := found[index]
	if got.Inode != info.Ino || got.Device != info.Dev || got.UID != uint32(os.Getuid()) || got.MountNS != ownMountNS(t) || got.Deleted {
		t.Errorf("mapping %+v, want inode %d on device %#x, uid %d", got, info.Ino, info.Dev, os.Getuid())
	}
}

// AC-host-loaded-packages-12 AC-listener-package-owner-1
func TestKernelLoadedLibraryJoinsToItsPackageOnADpkgHost(t *testing.T) {
	if _, err := os.Stat("/var/lib/dpkg/status"); errors.Is(err, fs.ErrNotExist) {
		t.Log("not a dpkg host; the join is covered by the unit tests")
		return
	}
	command, files, err := sleeper()
	if err != nil {
		t.Fatal(err)
	}
	defer stopSleeper(command)
	libc := files[slices.IndexFunc(files, isLibc)]

	owners, err := inventory.Collector{Root: "/"}.Owners(context.Background(), []string{libc})

	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(owners[libc], func(p inventory.Package) bool { return strings.HasPrefix(p.Name, "libc6") }) {
		t.Errorf("owners of %s: %+v, want libc6", libc, owners)
	}
}

func mountNSOf(pid int) (uint32, error) {
	link, err := os.Readlink(fmt.Sprintf("/proc/%d/ns/mnt", pid))
	if err != nil {
		return 0, err
	}
	inode, err := strconv.ParseUint(strings.TrimSuffix(strings.TrimPrefix(link, "mnt:["), "]"), 10, 32)
	return uint32(inode), err
}

// waitForCode starts a program and waits until the loader has mapped the C library into it.
func waitForCode(command *exec.Cmd) error {
	if err := command.Start(); err != nil {
		return err
	}
	for range 100 {
		files, err := codeFiles(command.Process.Pid)
		if err == nil && slices.ContainsFunc(files, isLibc) {
			return nil
		}
		time.Sleep(20 * time.Millisecond)
	}
	stopSleeper(command)
	return errors.New("the program never mapped the C library")
}

// sleepingInItsOwnNamespace waits until unshare has entered a new mount namespace and run the sleeper there. unshare
// maps the C library itself before either, so waitForCode alone can answer too early.
func sleepingInItsOwnNamespace(pid int, own uint32) (uint32, error) {
	sleeperFile, err := filepath.EvalSymlinks(sleepBinary)
	if err != nil {
		return 0, err
	}
	var namespace uint32
	for range 100 {
		var err error
		namespace, err = mountNSOf(pid)
		if err != nil {
			return 0, err
		}
		running, err := os.Readlink(fmt.Sprintf("/proc/%d/exe", pid))
		if err == nil && namespace != own && running == sleeperFile {
			return namespace, nil
		}
		time.Sleep(20 * time.Millisecond)
	}
	return namespace, errors.New("unshare never ran the sleeper in a mount namespace of its own")
}

// AC-host-loaded-packages-14 AC-agent-old-kernel-iterators-6
func TestKernelLeavesOutTheMappingsOfAnotherMountNamespace(t *testing.T) {
	mappings := startMappings(t)
	if mappings == nil {
		return
	}
	command := exec.Command("/usr/bin/unshare", "--mount", sleepBinary, "60")
	if err := waitForCode(command); err != nil {
		t.Fatal(err)
	}
	defer stopSleeper(command)
	other, err := sleepingInItsOwnNamespace(command.Process.Pid, ownMountNS(t))
	if err != nil {
		t.Fatalf("mount namespace %d: %v", other, err)
	}

	if err := mappings.Scan(); err != nil {
		t.Fatal(err)
	}

	for _, file := range mappings.Loaded.Recent(time.Now()) {
		if file.MountNS != ownMountNS(t) {
			t.Errorf("kept %s from mount namespace %d", file.Path, file.MountNS)
		}
	}
}

// AC-host-loaded-packages-15 AC-agent-old-kernel-iterators-6
func TestKernelCountsADeletedProgramStillRunningAndLeavesItOut(t *testing.T) {
	mappings := startMappings(t)
	if mappings == nil {
		return
	}
	original, err := os.ReadFile(sleepBinary)
	if err != nil {
		t.Fatal(err)
	}
	copied := filepath.Join(t.TempDir(), "auditward-replaced-sleep")
	if err := os.WriteFile(copied, original, 0o755); err != nil {
		t.Fatal(err)
	}
	command := exec.Command(copied, "60")
	if err := waitForCode(command); err != nil {
		t.Fatal(err)
	}
	defer stopSleeper(command)
	if err := os.Remove(copied); err != nil {
		t.Fatal(err)
	}

	if err := mappings.Scan(); err != nil {
		t.Fatal(err)
	}

	if slices.ContainsFunc(mappings.Loaded.Recent(time.Now()), func(file sensor.Executable) bool { return file.Path == copied }) {
		t.Errorf("the deleted program %s is in the loaded files", copied)
	}
	if got := mappings.Counters().DeletedFiles; got < 1 {
		t.Errorf("deleted files %d, want the running deleted program counted", got)
	}
}
