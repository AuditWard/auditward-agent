package tests

import (
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/AuditWard/auditward-agent/internal/client"
	"github.com/AuditWard/auditward-agent/internal/inventory"
)

const passLimit = 5 * time.Second

// fifoRoot is a dpkg host where one package lists a FIFO where its program should be, and another a real program.
func fifoRoot(t *testing.T) string {
	t.Helper()
	status := dpkgEntry("piped-app", "amd64", "1") + dpkgEntry("real-app", "amd64", "1")
	root := hostRoot(t, hostFiles{hostname: hostname, osRelease: ubuntu, kernel: kernel, dpkgStatus: status})
	info := filepath.Join(root, "var/lib/dpkg/info")
	writeFile(t, filepath.Join(info, "piped-app.list"), "/opt/vendor/bin/server\n")
	writeFile(t, filepath.Join(info, "real-app.list"), "/opt/real/bin/server\n")
	writeFile(t, filepath.Join(root, "opt/real/bin/server"), elfHeader(elfExecutable))
	if err := os.MkdirAll(filepath.Join(root, "opt/vendor/bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	return root
}

func mkfifo(t *testing.T, path string) {
	t.Helper()
	if err := syscall.Mkfifo(path, 0o644); err != nil {
		t.Fatal(err)
	}
}

// passWithin runs the ELF pass and fails the test if it does not return within passLimit.
func passWithin(t *testing.T, collector inventory.Collector) []inventory.Package {
	t.Helper()
	type answer struct {
		packages []inventory.Package
		err      error
	}
	done := make(chan answer, 1)
	go func() {
		packages, err := collector.ELFPackages(context.Background())
		done <- answer{packages, err}
	}()
	select {
	case got := <-done:
		if got.err != nil {
			t.Fatal(got.err)
		}
		return got.packages
	case <-time.After(passLimit):
		t.Fatalf("the ELF pass did not return within %s", passLimit)
		return nil
	}
}

// AC-host-elf-packages-9
func TestAFIFOInAListedFolderDoesNotBlockTheELFPass(t *testing.T) {
	root := fifoRoot(t)
	mkfifo(t, filepath.Join(root, "opt/vendor/bin/server"))

	got := passWithin(t, inventory.Collector{Root: root, Rpm: noRpm, RpmFiles: noRpm})

	if want := []inventory.Package{elfPackage("real-app", "amd64", "1")}; !reflect.DeepEqual(got, want) {
		t.Errorf("ELF packages %+v, want only the package with a real program", got)
	}
}

// AC-host-elf-packages-9
func TestAProgramSwappedForAFIFOAfterListingIsRefusedOnTheOpenFile(t *testing.T) {
	root := fifoRoot(t)
	program := filepath.Join(root, "opt/vendor/bin/server")
	writeFile(t, program, elfHeader(elfExecutable))
	if before := passWithin(t, inventory.Collector{Root: root, Rpm: noRpm, RpmFiles: noRpm}); len(before) != 2 {
		t.Fatalf("ELF packages %+v before the swap, want both", before)
	}
	if err := os.Remove(program); err != nil {
		t.Fatal(err)
	}
	mkfifo(t, program)

	got := passWithin(t, inventory.Collector{Root: root, Rpm: noRpm, RpmFiles: noRpm})

	if want := []inventory.Package{elfPackage("real-app", "amd64", "1")}; !reflect.DeepEqual(got, want) {
		t.Errorf("ELF packages %+v after the swap, want the FIFO refused", got)
	}
}

// AC-host-elf-packages-9
func TestFilesOnFUSEAndNetworkMountsAreNeverOpened(t *testing.T) {
	root := fifoRoot(t)
	status := dpkgEntry("piped-app", "amd64", "1") + dpkgEntry("real-app", "amd64", "1") +
		dpkgEntry("nfs-app", "amd64", "1") + dpkgEntry("cifs-app", "amd64", "1")
	writeFile(t, filepath.Join(root, "var/lib/dpkg/status"), status)
	info := filepath.Join(root, "var/lib/dpkg/info")
	writeFile(t, filepath.Join(info, "nfs-app.list"), "/opt/shared/bin/tool\n")
	writeFile(t, filepath.Join(info, "cifs-app.list"), "/usr/lib/smb share/libx.so\n")
	writeFile(t, filepath.Join(root, "opt/vendor/bin/server"), elfHeader(elfExecutable))
	writeFile(t, filepath.Join(root, "opt/shared/bin/tool"), elfHeader(elfExecutable))
	writeFile(t, filepath.Join(root, "usr/lib/smb share/libx.so"), elfHeader(elfShared))
	writeFile(t, filepath.Join(root, "proc/self/mountinfo"),
		"22 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw\n"+
			"40 22 0:50 / /opt/vendor rw,nosuid,nodev - fuse.sshfs svc@files:/srv rw,user_id=1001\n"+
			"41 22 0:51 / /opt/shared rw,relatime - nfs4 files:/export rw,vers=4.2\n"+
			"42 22 0:52 / /usr/lib/smb\\040share rw - cifs //files/share rw\n")

	got := passWithin(t, inventory.Collector{Root: root, Rpm: noRpm, RpmFiles: noRpm})

	if want := []inventory.Package{elfPackage("real-app", "amd64", "1")}; !reflect.DeepEqual(got, want) {
		t.Errorf("ELF packages %+v, want none from the FUSE, NFS or CIFS mounts", got)
	}
}

// AC-host-elf-packages-10
func TestAnELFPassPastItsDeadlineStopsAndSaysSo(t *testing.T) {
	collector := inventory.Collector{Root: elfDpkgRoot(t), Rpm: noRpm, RpmFiles: noRpm}
	ctx, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancel()

	got, err := collector.ELFPackages(ctx)

	if !errors.Is(err, context.DeadlineExceeded) || len(got) != 0 {
		t.Errorf("ELF packages %+v (error %v) past the deadline, want none and the deadline error", got, err)
	}
}

// stuckInventory is a host whose ELF pass hangs, as on a filesystem that never answers, until released.
type stuckInventory struct {
	inventory.Collector
	release  chan struct{}
	finished chan struct{}
	mu       sync.Mutex
	passes   int
}

func (s *stuckInventory) ELFPackages(ctx context.Context) ([]inventory.Package, error) {
	s.mu.Lock()
	s.passes++
	s.mu.Unlock()
	<-s.release
	defer close(s.finished)
	return s.Collector.ELFPackages(ctx)
}

func (s *stuckInventory) passCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.passes
}

// AC-host-elf-packages-10
func TestAHungELFPassNeitherStallsTheCheckInNorStartsAgain(t *testing.T) {
	root := elfDpkgRoot(t)
	stuck := &stuckInventory{Collector: inventory.Collector{Root: root, Rpm: noRpm, RpmFiles: noRpm},
		release: make(chan struct{}), finished: make(chan struct{})}
	h := enrolledHarness(t, root, 3)
	h.agent.Inventory = stuck
	budget := 3 * time.Second
	h.agent.ELFBudget = budget
	runner := &fakeSensor{hostNS: hostMountNS, mapping: true, runs: loadedOn(hostMountNS, "/usr/bin/openssl")}
	h.agent.Kernel = &fakeKernel{}
	h.agent.Sensor = runner
	h.agent.DropCapabilities = runner.drop
	h.api.on(client.CheckinPath, reply{Status: http.StatusOK, Body: checkinOK})
	h.api.on(client.InventoryPath, reply{Status: http.StatusCreated, Body: inventoryOK})
	var marks []time.Time
	h.clock.hooks[1] = func() { marks = append(marks, time.Now()) }
	h.clock.hooks[2] = func() {
		marks = append(marks, time.Now())
		close(stuck.release)
		select {
		case <-stuck.finished:
		case <-time.After(passLimit):
			t.Error("the released ELF pass did not finish")
		}
		marks = append(marks, time.Now())
	}
	marks = append(marks, time.Now())

	if err := h.run(); !errors.Is(err, context.Canceled) {
		t.Fatalf("Run returned %v", err)
	}

	marks = append(marks, time.Now())
	if len(marks) != 5 {
		t.Fatalf("%d time marks, want 5", len(marks))
	}
	if first := marks[1].Sub(marks[0]); first > budget+time.Second {
		t.Errorf("the check-in that started the pass took %s, want at most the %s budget", first, budget)
	}
	for i, took := range []time.Duration{marks[2].Sub(marks[1]), marks[4].Sub(marks[3])} {
		if took > time.Second {
			t.Errorf("check-in %d took %s while an earlier pass ran or had just finished, want no wait", i+2, took)
		}
	}
	if client.DefaultELFBudget != 30*time.Second || stuck.passCount() != 1 {
		t.Errorf("%d ELF passes with a default budget of %s, want one while the first hangs", stuck.passCount(),
			client.DefaultELFBudget)
	}
	checkins := h.api.callsTo(client.CheckinPath)
	if len(checkins) != 3 {
		t.Fatalf("%d check-ins, want 3", len(checkins))
	}
	for i, checkin := range checkins[:2] {
		if got, _ := checkinELF(t, checkin); got.UnloadedELFPackages != nil {
			t.Errorf("check-in %d sent %v while the pass hung, want no unloaded ELF packages", i, got.UnloadedELFPackages)
		}
	}
	got, _ := checkinELF(t, checkins[2])
	want := []client.UnloadedPackage{
		{"libc6", "2.39-0ubuntu8.3"}, {"libexec-tool", "1.0-1"}, {"libssl3", "3.0.13-0ubuntu3.4"}, {"opt-app", "4.2.0"},
		{"python3-yaml", "6.0.1-2build2"},
	}
	if !reflect.DeepEqual(got.UnloadedELFPackages, want) {
		t.Errorf("unloaded ELF packages %v once the pass returned, want %v", got.UnloadedELFPackages, want)
	}
}
