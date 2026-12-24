package tests

import (
	"errors"
	"fmt"
	"io"
	"syscall"
	"testing"
	"time"

	"github.com/AuditWard/auditward-agent/internal/sensor"
)

const (
	helperLinks   = 2
	helperTimeout = 5 * time.Second
)

// pipeIterator stands in for BPF_ITER_CREATE: a file that reads the given text once.
func pipeIterator(text string) (int, error) {
	var ends [2]int
	if err := syscall.Pipe2(ends[:], syscall.O_CLOEXEC); err != nil {
		return -1, err
	}
	defer syscall.Close(ends[1])
	if _, err := syscall.Write(ends[1], []byte(text)); err != nil {
		syscall.Close(ends[0])
		return -1, err
	}
	return ends[0], nil
}

// servedHelper runs ServeIterators on one end of a socket pair and answers a client on the other and the channel
// that gets what ServeIterators returned.
func servedHelper(t *testing.T, create func(index int) (int, error)) (*sensor.IteratorClient, chan error) {
	t.Helper()
	pair, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_SEQPACKET|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	served := make(chan error, 1)
	go func() { served <- sensor.ServeIterators(pair[1], helperLinks, create) }()
	client := sensor.NewIteratorClient(pair[0])
	t.Cleanup(func() { client.Close() })
	return client, served
}

type opened struct {
	text string
	err  error
}

// openWithin reads the iterator the client opens, failing the test instead of hanging when no answer comes.
func openWithin(t *testing.T, client *sensor.IteratorClient, index int) (string, error) {
	t.Helper()
	answer := make(chan opened, 1)
	go func() {
		reader, err := client.Open(index)
		if err != nil {
			answer <- opened{err: err}
			return
		}
		defer reader.Close()
		data, err := io.ReadAll(reader)
		answer <- opened{text: string(data), err: err}
	}()
	select {
	case got := <-answer:
		return got.text, got.err
	case <-time.After(helperTimeout):
		t.Fatalf("no answer for iterator %d within %s", index, helperTimeout)
		return "", nil
	}
}

func numbered(index int) (int, error) {
	return pipeIterator(fmt.Sprintf("iterator %d", index))
}

// AC-agent-old-kernel-iterators-3
func TestTheIteratorHelperSendsBackTheIteratorItOpens(t *testing.T) {
	client, _ := servedHelper(t, numbered)

	for _, index := range []int{1, 0, 1} {
		text, err := openWithin(t, client, index)

		if err != nil || text != fmt.Sprintf("iterator %d", index) {
			t.Errorf("iterator %d read %q (%v), want its own output", index, text, err)
		}
	}
}

// AC-agent-old-kernel-iterators-3
func TestTheIteratorHelperPassesOnTheKernelsRefusal(t *testing.T) {
	refuseFirst := true
	client, _ := servedHelper(t, func(index int) (int, error) {
		if refuseFirst {
			refuseFirst = false
			return -1, fmt.Errorf("can't create iterator: %w", syscall.EPERM)
		}
		return numbered(index)
	})

	_, refused := openWithin(t, client, 0)
	text, err := openWithin(t, client, 0)

	if !errors.Is(refused, syscall.EPERM) {
		t.Errorf("refused open: %v, want EPERM", refused)
	}
	if err != nil || text != "iterator 0" {
		t.Errorf("open after a refusal read %q (%v), want the helper still serving", text, err)
	}
}

// AC-agent-old-kernel-iterators-3
func TestTheIteratorHelperStopsOnAnIndexItDoesNotHold(t *testing.T) {
	client, served := servedHelper(t, numbered)

	_, err := openWithin(t, client, helperLinks)

	if !errors.Is(err, sensor.ErrIteratorHelperGone) {
		t.Errorf("open of index %d: %v, want the helper gone", helperLinks, err)
	}
	if stopped := <-served; !errors.Is(stopped, sensor.ErrBadIteratorRequest) {
		t.Errorf("the helper stopped with %v, want a bad request", stopped)
	}
	if _, err := openWithin(t, client, 0); !errors.Is(err, sensor.ErrIteratorHelperGone) {
		t.Errorf("open after the helper stopped: %v, want the helper gone", err)
	}
}

// AC-agent-old-kernel-iterators-3
func TestTheIteratorClientFailsAtOnceWhenTheHelperHasExited(t *testing.T) {
	pair, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_SEQPACKET|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	client := sensor.NewIteratorClient(pair[0])
	t.Cleanup(func() { client.Close() })
	syscall.Close(pair[1])

	_, err = openWithin(t, client, 0)

	if !errors.Is(err, sensor.ErrIteratorHelperGone) {
		t.Errorf("open with no helper: %v, want the helper gone", err)
	}
}

// AC-agent-old-kernel-iterators-3
func TestTheIteratorHelperStopsWhenTheAgentCloses(t *testing.T) {
	client, served := servedHelper(t, numbered)

	client.Close()

	select {
	case err := <-served:
		if err != nil {
			t.Errorf("the helper stopped with %v, want a clean stop", err)
		}
	case <-time.After(helperTimeout):
		t.Fatal("the helper kept running after the agent closed its end")
	}
}
