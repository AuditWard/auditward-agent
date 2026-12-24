//go:build kerneltest

// Runs only with -tags kerneltest, as root on a kernel with BTF and the BPF ring buffer, built without cgo so the
// capability drop can reach every thread:
// CGO_ENABLED=0 go -C agent test -tags kerneltest -run Kernel ./tests/
package tests

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"github.com/AuditWard/auditward-agent/internal/sensor"
	"github.com/cilium/ebpf"
)

const (
	helperEnv    = "AUDITWARD_KERNEL_HELPER"
	nobody       = 65534
	eventTimeout = 10 * time.Second
	// The ring buffer holds about 936 events, two per run, so this many runs overflow it with the reader held.
	maxOverflowRuns = 2000
	seededDrops     = 41
	// The agent starts its iterator helper with this argv[0] where the kernel refuses iterators without CAP_BPF.
	iteratorHelperName = "auditward-iterator-helper"
)

var memfdCreate = map[string]uintptr{"amd64": 319, "arm64": 279}

// TestMain runs the unprivileged capability check when the parent test starts this binary as nobody, the stdio helper
// as the agent's user, and the listener or connect helper when a socket or pool port test starts a copy of it.
func TestMain(m *testing.M) {
	if os.Getenv(listenHelperEnv) != "" {
		listenHelper()
	}
	if os.Getenv(connectHelperEnv) != "" {
		connectHelper()
	}
	if os.Getenv(stdioHelperEnv) != "" {
		if err := stdioHelper(); err != nil {
			fmt.Println(err)
			os.Exit(1)
		}
		os.Exit(0)
	}
	if os.Getenv(helperEnv) != "" {
		if err := capabilityHelper(); err != nil {
			fmt.Println(err)
			os.Exit(1)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

// recorder keeps the events the sensor decodes. Holding gate stalls the sensor's reader, so the ring buffer fills.
type recorder struct {
	gate   sync.Mutex
	mu     sync.Mutex
	events []sensor.Event
	times  []time.Time
}

func (r *recorder) observe(event sensor.Event) {
	r.gate.Lock()
	r.gate.Unlock()
	r.mu.Lock()
	defer r.mu.Unlock()
	r.events = append(r.events, event)
	r.times = append(r.times, time.Now())
}

// poll calls check on the recorded events every interval until it answers true or eventTimeout passes.
func (r *recorder) poll(interval time.Duration, check func(events []sensor.Event, times []time.Time) bool) bool {
	for range int(eventTimeout / interval) {
		r.mu.Lock()
		done := check(r.events, r.times)
		r.mu.Unlock()
		if done {
			return true
		}
		time.Sleep(interval)
	}
	return false
}

// arrival answers when the sensor decoded the first event that matches.
func (r *recorder) arrival(match func(sensor.Event) bool) (time.Time, bool) {
	var at time.Time
	ok := r.poll(10*time.Millisecond, func(events []sensor.Event, times []time.Time) bool {
		index := slices.IndexFunc(events, match)
		if index >= 0 {
			at = times[index]
		}
		return index >= 0
	})
	return at, ok
}

// matching waits until want events match, or eventTimeout passes, and answers those that do in arrival order.
func (r *recorder) matching(match func(sensor.Event) bool, want int) []sensor.Event {
	var found []sensor.Event
	r.poll(100*time.Millisecond, func(events []sensor.Event, _ []time.Time) bool {
		found = found[:0]
		for _, event := range events {
			if match(event) {
				found = append(found, event)
			}
		}
		return len(found) >= want
	})
	return found
}

func (r *recorder) find(match func(sensor.Event) bool) (sensor.Event, bool) {
	var found sensor.Event
	ok := r.poll(100*time.Millisecond, func(events []sensor.Event, _ []time.Time) bool {
		index := slices.IndexFunc(events, match)
		if index >= 0 {
			found = events[index]
		}
		return index >= 0
	})
	return found, ok
}

func startSensor(t *testing.T) (*sensor.Exec, *recorder) {
	t.Helper()
	runner, events, _ := stoppableSensor(t)
	return runner, events
}

// stoppableSensor starts the sensor and answers the function that stops it.
func stoppableSensor(t *testing.T) (*sensor.Exec, *recorder, context.CancelFunc) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	events := &recorder{}
	runner := &sensor.Exec{Log: quietLog(), Now: time.Now, Seen: sensor.NewExecutables(), Observe: events.observe}
	if err := runner.Start(ctx); err != nil {
		t.Fatalf("loading the exec program: %v", err)
	}
	return runner, events, cancel
}

func copyTrue(t *testing.T, path string) {
	t.Helper()
	original, err := os.ReadFile("/bin/true")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, original, 0o755); err != nil {
		t.Fatal(err)
	}
}

func ownMountNS(t *testing.T) uint32 {
	t.Helper()
	link, err := os.Readlink("/proc/self/ns/mnt")
	if err != nil {
		t.Fatal(err)
	}
	inode, err := strconv.ParseUint(strings.TrimSuffix(strings.TrimPrefix(link, "mnt:["), "]"), 10, 32)
	if err != nil {
		t.Fatal(err)
	}
	return uint32(inode)
}

func run(t *testing.T, path string, files ...*os.File) {
	t.Helper()
	command := exec.Command(path)
	command.ExtraFiles = files
	if err := command.Run(); err != nil {
		t.Fatalf("running %s: %v", path, err)
	}
}

// AC-ebpf-exec-sensor-6
func TestKernelLoadsTheExecProgramAndSeesANewBinary(t *testing.T) {
	runner, events := startSensor(t)
	binary := filepath.Join(t.TempDir(), "auditward-kernel-probe")
	copyTrue(t, binary)

	run(t, binary)

	if _, ok := events.find(func(e sensor.Event) bool { return e.Path == binary }); !ok {
		t.Fatalf("no exec event for %s", binary)
	}
	want := sensor.Executable{MountNS: ownMountNS(t), Path: binary}
	if !slices.Contains(runner.Executables(time.Now()), want) {
		t.Errorf("%+v is not in the executables: %v", want, runner.Executables(time.Now()))
	}
	if counters := runner.Counters(); counters.Dropped != 0 {
		t.Errorf("counters %+v, want no dropped events on an idle host", counters)
	}
}

// AC-agent-old-kernel-drops-2
func TestKernelReadsTheDropCounterTheProgramKeeps(t *testing.T) {
	runner, _ := startSensor(t)
	drops, err := newestDropsArray()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { drops.Close() })

	if err := drops.Update(uint32(0), uint64(seededDrops), ebpf.UpdateExist); err != nil {
		t.Fatalf("seeding the drop counter: %v", err)
	}

	if got := runner.Counters().Dropped; got != seededDrops {
		t.Errorf("dropped %d, want the %d the counter holds", got, seededDrops)
	}
}

// newestDropsArray opens the drop counter of the exec program loaded last, which needs root.
func newestDropsArray() (*ebpf.Map, error) {
	var newest *ebpf.Map
	id := ebpf.MapID(0)
	for {
		next, err := ebpf.MapGetNextID(id)
		if errors.Is(err, os.ErrNotExist) {
			break
		}
		if err != nil {
			return nil, err
		}
		id = next
		candidate, err := ebpf.NewMapFromID(id)
		if err != nil {
			continue
		}
		info, err := candidate.Info()
		if err != nil || info.Name != sensor.DropsMap || info.Type != ebpf.Array {
			candidate.Close()
			continue
		}
		if newest != nil {
			newest.Close()
		}
		newest = candidate
	}
	if newest == nil {
		return nil, fmt.Errorf("no %s array is loaded", sensor.DropsMap)
	}
	return newest, nil
}

// lostEventsCounted holds the sensor's reader and runs binary until the agent reads a lost event from the counter.
func lostEventsCounted(runner *sensor.Exec, events *recorder, binary string) error {
	events.gate.Lock()
	defer events.gate.Unlock()
	for range maxOverflowRuns {
		if err := exec.Command(binary).Run(); err != nil {
			return err
		}
		if runner.Counters().Dropped > 0 {
			return nil
		}
	}
	return fmt.Errorf("no lost event read after %d runs with the reader held", maxOverflowRuns)
}

// AC-ebpf-exec-sensor-8
func TestKernelResolvesTheFileThroughSymlinksAndMounts(t *testing.T) {
	_, events := startSensor(t)
	mountPoint := filepath.Join(t.TempDir(), "mnt")
	if err := os.MkdirAll(mountPoint, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mount("tmpfs", mountPoint, "tmpfs", 0, ""); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { syscall.Unmount(mountPoint, syscall.MNT_DETACH) })
	binary := filepath.Join(mountPoint, "tools", "auditward-real")
	copyTrue(t, binary)
	alias := filepath.Join(t.TempDir(), "auditward-alias")
	if err := os.Symlink(binary, alias); err != nil {
		t.Fatal(err)
	}
	var info syscall.Stat_t
	if err := syscall.Stat(binary, &info); err != nil {
		t.Fatal(err)
	}

	run(t, alias)

	got, ok := events.find(func(e sensor.Event) bool { return e.Kind == sensor.KindExec && e.Inode == info.Ino })
	if !ok {
		t.Fatalf("no exec event for inode %d", info.Ino)
	}
	if got.Path != binary || got.Device != info.Dev || got.MountNS != ownMountNS(t) || got.Deleted || got.Truncated {
		t.Errorf("event %+v, want path %s on device %#x in mount namespace %d", got, binary, info.Dev, ownMountNS(t))
	}
}

// AC-ebpf-exec-sensor-8
func TestKernelFlagsDeletedAndMemfdExecs(t *testing.T) {
	runner, events := startSensor(t)
	binary := filepath.Join(t.TempDir(), "auditward-dropper")
	copyTrue(t, binary)
	unlinked, err := os.Open(binary)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { unlinked.Close() })
	if err := os.Remove(binary); err != nil {
		t.Fatal(err)
	}
	memfd := newMemfd(t, "auditward-payload")

	run(t, "/proc/self/fd/3", unlinked)
	run(t, "/proc/self/fd/3", memfd)

	deleted, ok := events.find(func(e sensor.Event) bool { return e.Path == binary })
	if !ok || !deleted.Deleted {
		t.Errorf("deleted exec %+v (found %v), want path %s flagged deleted", deleted, ok, binary)
	}
	fromMemory, ok := events.find(func(e sensor.Event) bool { return e.Path == "/memfd:auditward-payload" })
	if !ok || !fromMemory.Deleted {
		t.Errorf("memfd exec %+v (found %v), want /memfd:auditward-payload flagged deleted", fromMemory, ok)
	}
	for _, executable := range runner.Executables(time.Now()) {
		if executable.Path == binary || strings.HasPrefix(executable.Path, "/memfd:") {
			t.Errorf("%+v is in the executables, want files not on disk left out", executable)
		}
	}
}

func newMemfd(t *testing.T, name string) *os.File {
	t.Helper()
	trap, ok := memfdCreate[runtime.GOARCH]
	if !ok {
		t.Fatalf("no memfd_create number for %s", runtime.GOARCH)
	}
	text, err := syscall.BytePtrFromString(name)
	if err != nil {
		t.Fatal(err)
	}
	fd, _, errno := syscall.Syscall(trap, uintptr(unsafe.Pointer(text)), 0, 0)
	if errno != 0 {
		t.Fatalf("memfd_create: %v", errno)
	}
	file := os.NewFile(fd, name)
	t.Cleanup(func() { file.Close() })
	original, err := os.ReadFile("/bin/true")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := file.Write(original); err != nil {
		t.Fatal(err)
	}
	return file
}

// AC-ebpf-exec-sensor-2
func TestKernelFlagsAPathTooDeepOrTooLongAsTruncated(t *testing.T) {
	runner, events := startSensor(t)
	root := t.TempDir()
	deep := filepath.Join(append([]string{root}, slices.Repeat([]string{"d"}, sensor.MaxWalk)...)...)
	deepBinary := filepath.Join(deep, "auditward-deep")
	long := filepath.Join(root, strings.Repeat("a", 250), strings.Repeat("b", 250), strings.Repeat("c", 250))
	longBinary := filepath.Join(long, "auditward-long")
	copyTrue(t, deepBinary)
	copyTrue(t, longBinary)

	for _, binary := range []string{deepBinary, longBinary} {
		var info syscall.Stat_t
		if err := syscall.Stat(binary, &info); err != nil {
			t.Fatal(err)
		}
		run(t, binary)
		got, ok := events.find(func(e sensor.Event) bool { return e.Kind == sensor.KindExec && e.Inode == info.Ino })
		if !ok || !got.Truncated || got.Path != "" {
			t.Errorf("exec of %d-byte path: %+v (found %v), want flagged truncated with no path", len(binary), got, ok)
		}
	}
	for _, executable := range runner.Executables(time.Now()) {
		if strings.HasPrefix(executable.Path, root) {
			t.Errorf("%+v is in the executables, want truncated paths left out", executable)
		}
	}
}

// AC-ebpf-exec-sensor-9 AC-host-runtime-facts-10 AC-host-loaded-packages-12 AC-agent-old-kernel-iterators-1
// AC-agent-old-kernel-iterators-2 AC-agent-old-kernel-iterators-5 AC-agent-old-kernel-iterators-6
// AC-agent-old-kernel-drops-3
func TestKernelDropsTheCapabilitiesAndKeepsReceivingEvents(t *testing.T) {
	dir, err := os.MkdirTemp("", "auditward-kernel-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	self, err := os.ReadFile(os.Args[0])
	if err != nil {
		t.Fatal(err)
	}
	helper := filepath.Join(dir, "helper.test")
	if err := os.WriteFile(helper, self, 0o755); err != nil {
		t.Fatal(err)
	}
	copyTrue(t, filepath.Join(dir, "auditward-after-drop"))
	command := exec.Command(helper)
	command.Dir = dir
	command.Env = append(os.Environ(), helperEnv+"="+dir)
	command.SysProcAttr = &syscall.SysProcAttr{
		Credential:  &syscall.Credential{Uid: nobody, Gid: nobody},
		AmbientCaps: []uintptr{sensor.CapBPF, sensor.CapPerfmon},
	}

	out, err := command.CombinedOutput()

	if err != nil {
		t.Errorf("the unprivileged helper failed: %v\n%s", err, out)
	}
}

func capabilityHelper() error {
	dir := os.Getenv(helperEnv)
	before, err := capabilitySets("/proc/self/status")
	if err != nil {
		return err
	}
	if !holdsSensorCapability(before) {
		return fmt.Errorf("the helper started without the eBPF capabilities: %v", before)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	events := &recorder{}
	warnings := &bytes.Buffer{}
	log := slog.New(slog.NewTextHandler(warnings, &slog.HandlerOptions{Level: slog.LevelWarn}))
	runner := &sensor.Exec{Log: log, Now: time.Now, Seen: sensor.NewExecutables(), Observe: events.observe}
	if err := runner.Start(ctx); err != nil {
		return fmt.Errorf("loading the exec program as nobody with CAP_BPF and CAP_PERFMON: %w", err)
	}
	sockets := &sensor.Sockets{}
	if err := sockets.Start(); err != nil {
		return fmt.Errorf("loading the socket iterator as nobody with CAP_BPF and CAP_PERFMON: %w", err)
	}
	defer sockets.Close()
	hostNS, err := sockets.HostMountNS()
	if err != nil {
		return fmt.Errorf("reading the host mount namespace: %w", err)
	}
	mappings := &sensor.Mappings{Log: quietLog(), Now: time.Now, Loaded: sensor.NewLoadedFiles()}
	mappings.SetHostNS(hostNS)
	mapping, err := loadMappings(mappings)
	if err != nil {
		return fmt.Errorf("loading the mapping iterator as nobody with CAP_BPF and CAP_PERFMON: %w", err)
	}
	defer mappings.Close()
	warnedBefore := warnings.Len()
	if err := sensor.DropCapabilities(); err != nil {
		return err
	}
	threads, err := filepath.Glob("/proc/self/task/*/status")
	if err != nil {
		return err
	}
	for _, status := range threads {
		sets, err := capabilitySets(status)
		if err != nil {
			return err
		}
		if holdsSensorCapability(sets) {
			return fmt.Errorf("thread %s still holds an eBPF capability: %v", status, sets)
		}
	}
	child, err := exec.Command("/bin/cat", "/proc/self/status").Output()
	if err != nil {
		return err
	}
	childSets, err := parseCapabilities(string(child))
	if err != nil {
		return err
	}
	if holdsSensorCapability(childSets) {
		return fmt.Errorf("a child process inherited an eBPF capability: %v", childSets)
	}
	binary := filepath.Join(dir, "auditward-after-drop")
	if err := exec.Command(binary).Run(); err != nil {
		return err
	}
	if _, ok := events.find(func(e sensor.Event) bool { return e.Path == binary }); !ok {
		return fmt.Errorf("no exec event for %s after the drop", binary)
	}
	if err := lostEventsCounted(runner, events, binary); err != nil {
		return fmt.Errorf("counting lost events after the drop: %w (log: %s)", err, warnings)
	}
	if after := warnings.String()[warnedBefore:]; after != "" {
		return fmt.Errorf("the exec sensor warned after the drop: %s", after)
	}
	if err := socketsAfterDrop(sockets, mountNamespace()); err != nil {
		return err
	}
	if mapping {
		if err := mappedFilesListed(mappings, mountNamespace()); err != nil {
			return err
		}
	}
	return iteratorHelperHoldsOnlyCapBPF()
}

// iteratorHelpers answers the children of this process that run as the agent's iterator helper.
func iteratorHelpers() ([]int, error) {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil, err
	}
	var helpers []int
	for _, entry := range entries {
		pid, err := strconv.Atoi(entry.Name())
		if err != nil {
			continue
		}
		stat, statErr := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
		command, commandErr := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid))
		if statErr != nil || commandErr != nil {
			continue
		}
		_, afterName, _ := strings.Cut(string(stat), ") ")
		fields := strings.Fields(afterName)
		argv0, _, _ := strings.Cut(string(command), "\x00")
		if len(fields) > 1 && fields[1] == strconv.Itoa(os.Getpid()) && argv0 == iteratorHelperName {
			helpers = append(helpers, pid)
		}
	}
	return helpers, nil
}

// kernelAtLeast compares the running kernel's release with major.minor.
func kernelAtLeast(major, minor int) (bool, error) {
	var name syscall.Utsname
	if err := syscall.Uname(&name); err != nil {
		return false, err
	}
	var release strings.Builder
	for _, c := range name.Release {
		if c == 0 {
			break
		}
		release.WriteByte(byte(c))
	}
	parts := strings.SplitN(release.String(), ".", 3)
	if len(parts) < 2 {
		return false, fmt.Errorf("kernel release %q", release.String())
	}
	gotMajor, err := strconv.Atoi(parts[0])
	if err != nil {
		return false, err
	}
	gotMinor, err := strconv.Atoi(strings.TrimRightFunc(parts[1], func(r rune) bool { return r < '0' || r > '9' }))
	if err != nil {
		return false, err
	}
	return gotMajor > major || gotMajor == major && gotMinor >= minor, nil
}

// iteratorHelperHoldsOnlyCapBPF checks the iterator helper, if the agent started one: at most one, none on 5.19 and
// later (which open an attached iterator without any capability), and that one holding only CAP_BPF, nothing
// inheritable or ambient, and not dumpable: the kernel then gives its /proc files to root instead of nobody (its /proc
// directory keeps its owner either way).
func iteratorHelperHoldsOnlyCapBPF() error {
	helpers, err := iteratorHelpers()
	if err != nil {
		return err
	}
	modern, err := kernelAtLeast(5, 19)
	if err != nil {
		return err
	}
	if len(helpers) > 1 || modern && len(helpers) > 0 {
		return fmt.Errorf("iterator helpers %v on a kernel from 5.19 on: %v, want at most one and none there", helpers, modern)
	}
	for _, pid := range helpers {
		sets, err := capabilitySets(fmt.Sprintf("/proc/%d/status", pid))
		if err != nil {
			return err
		}
		want := map[string]uint64{"CapPrm": 1 << sensor.CapBPF, "CapEff": 1 << sensor.CapBPF, "CapInh": 0, "CapAmb": 0}
		for name, bits := range want {
			if sets[name] != bits {
				return fmt.Errorf("the iterator helper's capability sets %v, want %v", sets, want)
			}
		}
		info, err := os.Stat(fmt.Sprintf("/proc/%d/status", pid))
		if err != nil {
			return err
		}
		if owner := info.Sys().(*syscall.Stat_t).Uid; owner != 0 {
			return fmt.Errorf("the iterator helper's /proc files belong to uid %d, want root because it is not dumpable", owner)
		}
	}
	return nil
}

func mountNamespace() uint32 {
	link, err := os.Readlink("/proc/self/ns/mnt")
	if err != nil {
		return 0
	}
	inode, err := strconv.ParseUint(strings.TrimSuffix(strings.TrimPrefix(link, "mnt:["), "]"), 10, 32)
	if err != nil {
		return 0
	}
	return uint32(inode)
}

func capabilitySets(status string) (map[string]uint64, error) {
	text, err := os.ReadFile(status)
	if err != nil {
		return nil, err
	}
	return parseCapabilities(string(text))
}

func parseCapabilities(status string) (map[string]uint64, error) {
	sets := map[string]uint64{}
	scanner := bufio.NewScanner(strings.NewReader(status))
	for scanner.Scan() {
		name, value, ok := strings.Cut(scanner.Text(), ":\t")
		if !ok || !slices.Contains([]string{"CapInh", "CapPrm", "CapEff", "CapAmb"}, name) {
			continue
		}
		bits, err := strconv.ParseUint(value, 16, 64)
		if err != nil {
			return nil, err
		}
		sets[name] = bits
	}
	if len(sets) != 4 {
		return nil, fmt.Errorf("found capability sets %v in the status file", sets)
	}
	return sets, scanner.Err()
}

func holdsSensorCapability(sets map[string]uint64) bool {
	mask := uint64(1)<<sensor.CapBPF | uint64(1)<<sensor.CapPerfmon
	for _, bits := range sets {
		if bits&mask != 0 {
			return true
		}
	}
	return false
}
