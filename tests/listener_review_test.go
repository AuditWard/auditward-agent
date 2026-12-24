package tests

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/AuditWard/auditward-agent/internal/rules"
	"github.com/AuditWard/auditward-agent/internal/sensor"
)

const listenerOwnerPath = "/usr/sbin/nginx"

// AC-host-new-detections-1
func TestPastTheByteCapTheSocketsReadSoFarComeBackWithTheOverflow(t *testing.T) {
	long := "/" + strings.Repeat("d/", 400) + "server"
	record := listenerRecord(t, header(afInet, protoTCP, "0.0.0.0", 4444, 900), long)
	whole := sensor.MaxSocketBytes / len(record)
	var stream bytes.Buffer
	for range whole + 2 {
		stream.Write(record)
	}

	got, err := sensor.ReadSockets(&stream)

	if !errors.Is(err, sensor.ErrTooManySockets) {
		t.Fatalf("error %v, want the overflow", err)
	}
	if len(got) != whole || got[0].Executable.Path != long || got[whole-1].Port != 4444 {
		t.Errorf("%d sockets, want the %d whole records before the cap", len(got), whole)
	}
}

// AC-host-new-detections-1
func TestUnderTheByteCapEverySocketComesBack(t *testing.T) {
	got, err := sensor.ReadSockets(bytes.NewReader(listenerRecord(t, header(afInet, protoTCP, "0.0.0.0", 22, 812), sshdPath)))

	if err != nil || !reflect.DeepEqual(got, []sensor.Socket{socket("tcp", "0.0.0.0", 22, 812, sshdPath)}) {
		t.Errorf("got %+v with error %v, want the one socket", got, err)
	}
}

// AC-host-new-detections-1
func TestPastTheSocketCapTheListenersReadSoFarStillLearnAndFire(t *testing.T) {
	w := newListenerWatch(listenerProc(t), tcpListener(500, listenerOwnerPath, 80))
	w.listening.err = sensor.ErrTooManySockets

	if err := w.detector.CheckListeners(); !errors.Is(err, sensor.ErrTooManySockets) {
		t.Fatalf("error %v, want the overflow passed on", err)
	}
	w.clock.now = ruleClock.Add(rules.ListenerLearning)
	w.open(tcpListener(500, listenerOwnerPath, 80), tcpListener(700, webServer, 4444))

	if got, want := listenerPorts(w.hits.all()), []uint16{4444}; !reflect.DeepEqual(got, want) {
		t.Errorf("hit ports %v, want %v: learning starts at the cut read and the new listener fires", got, want)
	}
}

// AC-host-new-detections-1
func TestAFailedListenerReadIsPassedOn(t *testing.T) {
	w := newListenerWatch(listenerProc(t))
	w.listening.err = errNoIterator

	if err := w.detector.CheckListeners(); !errors.Is(err, errNoIterator) {
		t.Errorf("error %v, want the failed read passed on", err)
	}
}

type lockedLog struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (l *lockedLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.Write(p)
}

func (l *lockedLog) count(text string) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return strings.Count(l.buf.String(), text)
}

type failingListeners struct {
	mu    sync.Mutex
	calls int
	err   error
}

func (f *failingListeners) listening() ([]sensor.Socket, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	return nil, f.err
}

func (f *failingListeners) fail(err error) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.err = err
	return f.calls
}

func (f *failingListeners) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

func waitForReads(t *testing.T, failing *failingListeners, reads int) {
	t.Helper()
	for range 2000 {
		if failing.count() >= reads {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatalf("%d listener reads, want at least %d", failing.count(), reads)
}

// AC-host-new-detections-1
func TestRunLogsACutOrFailedListenerReadOnceUntilItChanges(t *testing.T) {
	logs := &lockedLog{}
	failing := &failingListeners{err: sensor.ErrTooManySockets}
	detector := rules.NewDetector(fakeProc(t, nil), agentPID, time.Now, testUsers, (&hitLog{}).report)
	detector.ListenerEvery = time.Millisecond
	detector.Listening = failing.listening
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go detector.Run(ctx, slog.New(slog.NewTextHandler(logs, nil)))

	waitForReads(t, failing, 3)
	reads := failing.fail(errNoIterator)
	waitForReads(t, failing, reads+3)
	cancel()

	if got := logs.count(sensor.ErrTooManySockets.Error()); got != 1 {
		t.Errorf("overflow logged %d times, want once", got)
	}
	if got := logs.count(errNoIterator.Error()); got != 1 {
		t.Errorf("failed read logged %d times, want once", got)
	}
}
