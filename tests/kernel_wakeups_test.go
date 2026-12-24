//go:build kerneltest

package tests

import (
	"errors"
	"os/exec"
	"path/filepath"
	"slices"
	"syscall"
	"testing"
	"time"

	"github.com/AuditWard/auditward-agent/internal/sensor"
	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"
)

const (
	steadyRate       = 200
	steadyRuns       = 5 * steadyRate
	maxDeliveryDelay = 600 * time.Millisecond
	deliveryProbes   = 6
	pollQuietWait    = 100
	pollWakeWait     = 2000
	// How many records short of half the ring the no-wakeup check stops filling.
	nearHalfRecords = 4
)

func pollRing(t *testing.T, epoll int, timeoutMS int) int {
	t.Helper()
	ready := make([]syscall.EpollEvent, 1)
	for {
		n, err := syscall.EpollWait(epoll, ready, timeoutMS)
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		if err != nil {
			t.Fatalf("epoll_wait on the ring buffer: %v", err)
		}
		return n
	}
}

// AC-agent-batched-wakeups-1
func TestKernelSubmitsWithoutWakingTheReaderUntilTheRingIsHalfFull(t *testing.T) {
	if err := rlimit.RemoveMemlock(); err != nil {
		t.Logf("lifting the locked memory limit: %v", err)
	}
	spec, err := sensor.ExecSpec()
	if err != nil {
		t.Fatal(err)
	}
	collection, err := ebpf.NewCollection(spec)
	if err != nil {
		t.Fatalf("loading the exec object: %v", err)
	}
	t.Cleanup(func() { collection.Close() })
	ring := collection.Maps[sensor.EventsMap]
	epoll, err := syscall.EpollCreate1(syscall.EPOLL_CLOEXEC)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { syscall.Close(epoll) })
	interest := syscall.EpollEvent{Events: syscall.EPOLLIN, Fd: int32(ring.FD())}
	if err := syscall.EpollCtl(epoll, syscall.EPOLL_CTL_ADD, ring.FD(), &interest); err != nil {
		t.Fatal(err)
	}
	// Only reads how full the ring is; it never consumes a record.
	watcher, err := ringbuf.NewReader(ring)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { watcher.Close() })
	for _, name := range []string{sensor.ExecProgram, sensor.ExitProgram} {
		attached, err := link.AttachTracing(link.TracingOptions{Program: collection.Programs[name]})
		if err != nil {
			t.Fatalf("attaching %s: %v", name, err)
		}
		t.Cleanup(func() { attached.Close() })
	}
	binary := filepath.Join(t.TempDir(), "auditward-quiet")
	copyTrue(t, binary)

	half := int(ring.MaxEntries()) / 2
	nearlyHalf := half - nearHalfRecords*ringRecordSize()
	maxRuns := half/(2*ringRecordSize()) + 1

	for runs := 0; watcher.AvailableBytes() < nearlyHalf; runs++ {
		if runs > maxRuns {
			t.Fatalf("%d runs queued only %d bytes, want %d", runs, watcher.AvailableBytes(), nearlyHalf)
		}
		run(t, binary)
	}
	if woken := pollRing(t, epoll, pollQuietWait); woken != 0 {
		t.Fatalf("the ring buffer woke its reader with %d of %d bytes queued, want no wakeup below half full",
			watcher.AvailableBytes(), ring.MaxEntries())
	}
	for runs := 0; watcher.AvailableBytes() <= half; runs++ {
		if runs > nearHalfRecords {
			t.Fatalf("%d more runs queued only %d bytes, want past %d", runs, watcher.AvailableBytes(), half)
		}
		run(t, binary)
	}

	if woken := pollRing(t, epoll, pollWakeWait); woken != 1 {
		t.Errorf("no wakeup with %d of %d bytes queued, past half full", watcher.AvailableBytes(), ring.MaxEntries())
	}
}

// AC-agent-batched-wakeups-2
func TestKernelDeliversAnExecWithinADrainInterval(t *testing.T) {
	_, events := startSensor(t)
	binary := filepath.Join(t.TempDir(), "auditward-prompt")
	copyTrue(t, binary)

	for i := range deliveryProbes {
		time.Sleep(time.Duration(i) * 70 * time.Millisecond)
		command := exec.Command(binary)
		if err := command.Run(); err != nil {
			t.Fatal(err)
		}
		finished := time.Now()
		pid := uint32(command.Process.Pid)
		arrived, ok := events.arrival(func(e sensor.Event) bool { return e.Kind == sensor.KindExec && e.PID == pid })
		if !ok {
			t.Fatalf("no exec event for pid %d", pid)
		}
		if delay := arrived.Sub(finished); delay > maxDeliveryDelay {
			t.Errorf("probe %d: the exec event arrived %v after the process ended, want within %v", i, delay,
				maxDeliveryDelay)
		}
	}
}

// AC-agent-batched-wakeups-4
func TestKernelKeepsEveryEventInOrderAt200ExecsASecond(t *testing.T) {
	runner, events := startSensor(t)
	binary := filepath.Join(t.TempDir(), "auditward-steady")
	copyTrue(t, binary)
	pids := make([]uint32, 0, steadyRuns)
	ticker := time.NewTicker(time.Second / steadyRate)
	defer ticker.Stop()

	for range steadyRuns {
		<-ticker.C
		command := exec.Command(binary)
		if err := command.Run(); err != nil {
			t.Fatal(err)
		}
		pids = append(pids, uint32(command.Process.Pid))
	}

	ours := func(e sensor.Event) bool { return slices.Contains(pids, e.PID) }
	seen := events.matching(ours, 2*steadyRuns)
	if len(seen) != 2*steadyRuns {
		t.Fatalf("%d events for the %d runs, want an exec and an exit for each", len(seen), steadyRuns)
	}
	var execOrder []uint32
	execAt := map[uint32]int{}
	for index, event := range seen {
		switch event.Kind {
		case sensor.KindExec:
			if event.Path != binary {
				t.Errorf("exec of pid %d has path %q, want %s", event.PID, event.Path, binary)
			}
			execOrder = append(execOrder, event.PID)
			execAt[event.PID] = index
		case sensor.KindExit:
			if at, ok := execAt[event.PID]; !ok || at > index {
				t.Errorf("the exit of pid %d arrived before its exec", event.PID)
			}
		}
	}
	if !slices.Equal(execOrder, pids) {
		t.Error("the exec events arrived in another order than the runs")
	}
	if dropped := runner.Counters().Dropped; dropped != 0 {
		t.Errorf("dropped %d events at %d execs/s, want none", dropped, steadyRate)
	}
}

// AC-agent-batched-wakeups-6
func TestKernelHandsOverQueuedEventsWhenTheSensorStops(t *testing.T) {
	_, events, stop := stoppableSensor(t)
	binary := filepath.Join(t.TempDir(), "auditward-last")
	copyTrue(t, binary)
	command := exec.Command(binary)

	if err := command.Run(); err != nil {
		t.Fatal(err)
	}
	stop()

	pid := uint32(command.Process.Pid)
	if _, ok := events.find(func(e sensor.Event) bool { return e.Kind == sensor.KindExec && e.PID == pid }); !ok {
		t.Errorf("the exec of pid %d, queued when the sensor stopped, never reached it", pid)
	}
}
