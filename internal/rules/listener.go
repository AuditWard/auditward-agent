package rules

import (
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/AuditWard/auditward-agent/internal/inventory"
	"github.com/AuditWard/auditward-agent/internal/sensor"
)

const (
	// ListenerPollInterval is how often Run reads the socket iterator for unexpected_listener.
	ListenerPollInterval = 30 * time.Second
	// ListenerLearning is how long after the first read the rule only learns what listens, so services that start
	// after the agent at boot do not fire.
	ListenerLearning = 15 * time.Minute
	// MaxKnownListeners caps the program and port pairs the rule remembers; a new pair past it fires and is not kept.
	MaxKnownListeners = 4096
	// UnknownUser names the user of a listening process whose /proc entry the agent could not read.
	UnknownUser = "[unknown]"
	// The kernel's default ephemeral range, used when ip_local_port_range cannot be read.
	defaultEphemeralLow  = 32768
	defaultEphemeralHigh = 60999
	portRangeFile        = "sys/net/ipv4/ip_local_port_range"
	parentField          = "PPid:"
	anyEphemeralPort     = 0
)

// KnownListener is a program and a port it listened on; port 0 stands for every port of the ephemeral range.
type KnownListener struct {
	Executable string `json:"path"`
	Port       uint16 `json:"port"`
}

// ListenerBaseline is what unexpected_listener learned: when its learning period started and the pairs it has seen.
type ListenerBaseline struct {
	Since     time.Time       `json:"since"`
	Listeners []KnownListener `json:"listeners"`
}

// ListenerStore keeps the baseline across agent restarts. Load answers false when there is none to use; the store logs
// its own failures, so the rule carries on in memory whatever the disk does.
type ListenerStore interface {
	Load() (ListenerBaseline, bool)
	Save(ListenerBaseline)
	Clear()
}

// listenerWatch is what unexpected_listener knows: when it started learning and the pairs it has seen. A zero value
// has not read the listeners yet.
type listenerWatch struct {
	since     time.Time
	known     map[KnownListener]bool
	rangeRead bool
	low       uint16
	high      uint16
}

// listeningProcess is the owner of a listening socket; read says whether /proc answered, so uid is known.
type listeningProcess struct {
	executable string
	uid        uint32
	read       bool
}

// CheckListeners runs unexpected_listener on one read of the socket iterator: a TCP listener on an address other
// than loopback whose program and port were not seen since the rule started watching. A failed read changes nothing,
// and the rule turned off forgets what it learned, so turning it on starts a new learning period. A read cut at the
// iterator's byte cap still checks, and learns, the sockets before the cut. With a Baseline store, the first read of
// the agent's run starts from what the store kept, and every change is saved to it. It answers the read's error.
func (d *Detector) CheckListeners() error {
	if d.Listening == nil {
		return nil
	}
	if !d.Switches.On(UnexpectedListener) {
		d.forgetListeners()
		return nil
	}
	sockets, err := d.Listening()
	if err != nil && !errors.Is(err, sensor.ErrTooManySockets) {
		return err
	}
	now := d.Now()
	changed := false
	if d.watch.known == nil {
		changed = d.startWatch(now)
	}
	learning := now.Sub(d.watch.since) < ListenerLearning
	for _, socket := range sockets {
		if socket.Protocol != inventory.TCP || socket.Address.Unmap().IsLoopback() {
			continue
		}
		owner, ok := d.listeningProcess(socket)
		if !ok {
			continue
		}
		key := KnownListener{Executable: owner.executable, Port: socket.Port}
		if d.ephemeral(socket.Port) {
			key.Port = anyEphemeralPort
		}
		if d.watch.known[key] {
			continue
		}
		if len(d.watch.known) < MaxKnownListeners {
			d.watch.known[key] = true
			changed = true
		}
		if !learning && !d.quietListener(owner, socket) {
			d.reportListener(socket, owner)
		}
	}
	if changed && d.Baseline != nil {
		d.Baseline.Save(d.watch.baseline())
	}
	return err
}

// startWatch starts the rule's watch, from the stored baseline at the agent's first read and otherwise from a new
// learning period. A start time later than the clock starts learning again from now. It answers whether the watch
// differs from what the store holds.
func (d *Detector) startWatch(now time.Time) bool {
	d.watch.known, d.watch.since = map[KnownListener]bool{}, now
	if d.Baseline == nil || d.baselineRead {
		return true
	}
	d.baselineRead = true
	baseline, ok := d.Baseline.Load()
	if !ok {
		return true
	}
	for _, listener := range baseline.Listeners {
		if len(d.watch.known) < MaxKnownListeners {
			d.watch.known[listener] = true
		}
	}
	if baseline.Since.After(now) {
		return true
	}
	d.watch.since = baseline.Since
	return false
}

// forgetListeners drops what the rule learned, on disk too, so turning it on again, before or after a restart,
// starts a new learning period. The file is removed once, not at every read while the rule is off.
func (d *Detector) forgetListeners() {
	if d.Baseline != nil && (d.watch.known != nil || !d.baselineRead) {
		d.Baseline.Clear()
	}
	d.baselineRead = true
	d.watch = listenerWatch{}
}

func (w *listenerWatch) baseline() ListenerBaseline {
	baseline := ListenerBaseline{Since: w.since, Listeners: make([]KnownListener, 0, len(w.known))}
	for listener := range w.known {
		baseline.Listeners = append(baseline.Listeners, listener)
	}
	return baseline
}

// listeningProcess names a socket's owner by the iterator's path, else by /proc; one neither names is skipped.
func (d *Detector) listeningProcess(socket sensor.Socket) (listeningProcess, bool) {
	known, read := d.process(socket.PID)
	executable := socket.Executable.Path
	if executable == "" {
		if !read {
			return listeningProcess{}, false
		}
		executable = known.executable
	}
	if !read {
		known.uid, read = statusUID(filepath.Join(d.Proc, strconv.FormatUint(uint64(socket.PID), 10), "status"))
	}
	return listeningProcess{executable: executable, uid: known.uid, read: read}, true
}

// quietListener answers whether an excluded root service or a per-project exception covers a listener. Both need a
// file that still exists in the host's mount namespace.
func (d *Detector) quietListener(owner listeningProcess, socket sensor.Socket) bool {
	if socket.Deleted || !d.inHostNS(socket.Executable.MountNS) {
		return false
	}
	if owner.read && ExcludedParent(owner.executable, owner.uid) {
		return true
	}
	return d.Switches.Excepted(UnexpectedListener, owner.executable, func() string { return "" })
}

func (d *Detector) reportListener(socket sensor.Socket, owner listeningProcess) {
	user := UnknownUser
	if owner.read {
		user = d.user(owner.uid)
	}
	chain := []Step{{PID: socket.PID, Executable: capText(owner.executable, MaxExecutable), User: user}}
	for parent := d.parentPID(socket.PID); parent != 0 && len(chain) < MaxChain; parent = d.parentPID(parent) {
		ancestor, ok := d.process(parent)
		if !ok {
			break
		}
		chain = append(chain, Step{PID: parent, Executable: capText(ancestor.executable, MaxExecutable), User: d.user(ancestor.uid)})
	}
	listen := &Remote{IP: socket.Address.Unmap().String(), Port: socket.Port}
	d.report(UnexpectedListener, chain, d.commandLine(socket.PID), nil, listen)
}

// parentPID reads a process's parent from /proc, 0 when it cannot.
func (d *Detector) parentPID(pid uint32) uint32 {
	parent, _ := statusField(filepath.Join(d.Proc, strconv.FormatUint(uint64(pid), 10), "status"), parentField)
	return parent
}

// ephemeral answers whether a port is in the kernel's ephemeral range, read once per learning period.
func (d *Detector) ephemeral(port uint16) bool {
	if !d.watch.rangeRead {
		d.watch.low, d.watch.high = portRange(filepath.Join(d.Proc, portRangeFile))
		d.watch.rangeRead = true
	}
	return port >= d.watch.low && port <= d.watch.high
}

func portRange(path string) (uint16, uint16) {
	data, err := os.ReadFile(path)
	if err != nil {
		return defaultEphemeralLow, defaultEphemeralHigh
	}
	fields := strings.Fields(string(data))
	if len(fields) != 2 {
		return defaultEphemeralLow, defaultEphemeralHigh
	}
	low, lowErr := strconv.ParseUint(fields[0], 10, 16)
	high, highErr := strconv.ParseUint(fields[1], 10, 16)
	if lowErr != nil || highErr != nil || low > high {
		return defaultEphemeralLow, defaultEphemeralHigh
	}
	return uint16(low), uint16(high)
}
