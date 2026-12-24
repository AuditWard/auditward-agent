package rules

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/AuditWard/auditward-agent/internal/redact"
	"github.com/AuditWard/auditward-agent/internal/sensor"
)

const (
	MaxProcesses = 1 << 16
	// MaxCommandLineRead is how much of /proc/<pid>/cmdline is read; redaction looks at 4,000 characters of it.
	MaxCommandLineRead = 4096
	maxCachedUsers     = 4096
	// QueueSize is how many events wait for the rules; Observe drops and counts the ones past it.
	QueueSize       = 4096
	dropLogInterval = time.Minute
	// TruncatedMarker follows an executable taken from the process's own first argument.
	TruncatedMarker   = " (path too deep)"
	TooDeepExecutable = "[path too deep]"
	uidField          = "Uid:"
)

type process struct {
	executable string
	uid        uint32
	mountNS    uint32
	deleted    bool
}

// Detector runs the rules on each sensor event. It keeps a table of the live processes it saw exec, so a hit can
// name its ancestors, and reads /proc for those it did not see. Listening, when set, answers the host's listening
// sockets for network_service_shell; without it that rule only sees reverse shells. HostMountNS answers the host's
// mount namespace, where that rule's excluded parents must run; without it no parent is excluded. Switches names the
// rules the server turned off; without it every rule runs. PoolDestination answers whether a connection to an address
// can reach a mining pool; without it only public addresses can. ListenerEvery is how often Run reads the listeners for
// unexpected_listener. Baseline, when set, keeps what that rule learned across restarts; without it the rule learns
// again after each start.
type Detector struct {
	Proc            string
	Self            uint32
	Now             func() time.Time
	User            func(uid uint32) string
	Report          func(Hit)
	Listening       func() ([]sensor.Socket, error)
	HostMountNS     func() (uint32, error)
	Switches        *Switches
	PoolDestination func(netip.Addr) bool
	ListenerEvery   time.Duration
	Baseline        ListenerStore
	mu              sync.Mutex
	table           map[uint32]process
	queue           chan sensor.Event
	dropped         atomic.Uint64
	buffer          [MaxCommandLineRead]byte
	listeners       *listenerSet
	listenersAt     time.Time
	listenersRead   bool
	hostNS          uint32
	watch           listenerWatch
	baselineRead    bool
}

func NewDetector(proc string, self uint32, now func() time.Time, user func(uint32) string, report func(Hit)) *Detector {
	return &Detector{
		Proc: proc, Self: self, Now: now, User: user, Report: report, table: map[uint32]process{},
		queue: make(chan sensor.Event, QueueSize), ListenerEvery: ListenerPollInterval,
	}
}

// Observe takes every decoded event; sensor.Exec calls it from its ring buffer reader. It only queues the event, so
// a slow /proc read in the rules never holds up the reader; an event past a full queue is dropped and counted.
func (d *Detector) Observe(event sensor.Event) {
	select {
	case d.queue <- event:
	default:
		d.dropped.Add(1)
	}
}

// Dropped counts the events Observe dropped because the queue was full.
func (d *Detector) Dropped() uint64 {
	return d.dropped.Load()
}

// Run handles the queued events in order, exits included, until the context ends, reads the listeners every
// ListenerEvery, and logs new drops at most once a minute. A failed or cut listener read is logged when its error
// differs from the last read's, so a lasting failure is logged once.
func (d *Detector) Run(ctx context.Context, log *slog.Logger) {
	ticker := time.NewTicker(dropLogInterval)
	defer ticker.Stop()
	listenerTicker := time.NewTicker(d.ListenerEvery)
	defer listenerTicker.Stop()
	logged := uint64(0)
	lastListenerErr := ""
	for {
		select {
		case <-ctx.Done():
			return
		case event := <-d.queue:
			d.Handle(event)
		case <-listenerTicker.C:
			lastListenerErr = logListenerRead(log, d.CheckListeners(), lastListenerErr)
		case <-ticker.C:
			if dropped := d.Dropped(); dropped > logged {
				log.Warn("The detection rules fell behind, so the agent skipped some process events", "skipped", dropped-logged)
				logged = dropped
			}
		}
	}
}

// logListenerRead logs a listener read's error unless the last read failed the same way, and answers its text.
func logListenerRead(log *slog.Logger, err error, last string) string {
	if err == nil {
		return ""
	}
	if err.Error() == last {
		return last
	}
	if errors.Is(err, sensor.ErrTooManySockets) {
		log.Warn("The host has more sockets than the agent reads, so unexpected_listener checks only the first ones",
			"error", err)
	} else {
		log.Warn("Reading the listening sockets failed, so unexpected_listener checked nothing", "error", err)
	}
	return err.Error()
}

// Handle runs the rules on one event. Only one goroutine may call it, or CheckListeners, since they reuse one read
// buffer and the cached listeners.
func (d *Detector) Handle(event sensor.Event) {
	switch event.Kind {
	case sensor.KindExit:
		d.mu.Lock()
		delete(d.table, event.PID)
		d.mu.Unlock()
	case sensor.KindExec:
		if event.Truncated {
			event.Path = d.deepPath(event)
			if event.Path == "" {
				return
			}
		}
		d.remember(event)
		d.runRules(event)
	case sensor.KindConnect:
		d.connect(event)
	case sensor.KindFileWrite:
		d.fileWrite(event)
	}
}

// deepPath names an executable whose path was too deep or too long for the program. It reads /proc/<pid>/exe; when
// the agent may not (another user's process) or the process is gone, it takes the program's first argument with a
// marker, but only when that names a temp folder, since a process chooses its own first argument. A deleted file
// counts whatever its path, so it is reported as TooDeepExecutable when nothing names it.
func (d *Detector) deepPath(event sensor.Event) string {
	pid := strconv.FormatUint(uint64(event.PID), 10)
	if executable, err := os.Readlink(filepath.Join(d.Proc, pid, "exe")); err == nil && executable != "" {
		return strings.TrimSuffix(executable, deletedSuffix)
	}
	if args := d.commandLine(event.PID); len(args) > 0 && FromTemp(args[0], false) {
		return args[0] + TruncatedMarker
	}
	if event.Deleted {
		return TooDeepExecutable
	}
	return ""
}

func (d *Detector) remember(event sensor.Event) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if _, known := d.table[event.PID]; known || len(d.table) < MaxProcesses {
		d.table[event.PID] = process{executable: event.Path, uid: event.UID, mountNS: event.MountNS, deleted: event.Deleted}
	}
}

// runRules reads the command line once for every exec but the agent's own children, since the miner flags and the
// busybox shell match need it, and reports a hit for each rule that matches. A rule turned off is not evaluated, so
// its reads are skipped too.
func (d *Detector) runRules(event sensor.Event) {
	if d.Self != 0 && len(event.Parents) > 0 && event.Parents[0] == d.Self {
		return
	}
	tempOn, minerOn, serviceOn := d.Switches.On(ExecFromTemp), d.Switches.On(CryptoMiner), d.Switches.On(NetworkServiceShell)
	if !tempOn && !minerOn && !serviceOn {
		return
	}
	args := d.commandLine(event.PID)
	fromTemp := tempOn && FromTemp(event.Path, event.Deleted) && !d.excepted(ExecFromTemp, event)
	miner := minerOn && (MinerExecutable(event.Path) || MinerArguments(args))
	service, remote := false, (*Remote)(nil)
	if serviceOn && ShellOrInterpreter(event.Path, args) && !d.excepted(NetworkServiceShell, event) {
		service, remote = d.serviceShell(event)
	}
	if !fromTemp && !miner && !service {
		return
	}
	chain, underInstaller := d.chain(event, fromTemp)
	if fromTemp && !underInstaller {
		d.report(ExecFromTemp, chain, args, nil, nil)
	}
	if miner {
		d.report(CryptoMiner, chain, args, nil, nil)
	}
	if service {
		d.report(NetworkServiceShell, chain, args, remote, nil)
	}
}

// excepted answers whether a per-project exception covers a rule's match on an exec, before the rule reads anything
// more. Only a file that still exists and runs in the host's mount namespace matches, the parent included, since a
// container's root owns the container's own paths.
func (d *Detector) excepted(rule string, event sensor.Event) bool {
	if event.Deleted || !d.inHostNS(event.MountNS) {
		return false
	}
	return d.Switches.Excepted(rule, event.Path, func() string {
		if len(event.Parents) == 0 {
			return ""
		}
		parent, ok := d.process(event.Parents[0])
		if !ok || parent.deleted || !d.inHostNS(parent.mountNS) {
			return ""
		}
		return parent.executable
	})
}

func (d *Detector) inHostNS(namespace uint32) bool {
	host := d.hostMountNS()
	return host != 0 && namespace == host
}

// chain names the detected process and its known ancestors and, when asked, answers whether one of them is a package
// manager.
func (d *Detector) chain(event sensor.Event, checkInstallers bool) ([]Step, bool) {
	chain := []Step{{PID: event.PID, Executable: capText(event.Path, MaxExecutable), User: d.user(event.UID)}}
	underInstaller := false
	for _, pid := range event.Parents {
		if len(chain) == MaxChain {
			break
		}
		ancestor, ok := d.process(pid)
		if !ok {
			break
		}
		underInstaller = underInstaller || checkInstallers && Installer(ancestor.executable, ancestor.uid, d.commandLine(pid))
		chain = append(chain, Step{PID: pid, Executable: capText(ancestor.executable, MaxExecutable), User: d.user(ancestor.uid)})
	}
	return chain, underInstaller
}

func (d *Detector) report(rule string, chain []Step, args []string, remote *Remote, listen *Remote) {
	hit := d.hit(rule, chain, args)
	hit.Remote, hit.Listen = remote, listen
	d.Report(hit)
}

func (d *Detector) hit(rule string, chain []Step, args []string) Hit {
	return Hit{
		Rule:        rule,
		ObservedAt:  d.Now().UTC().Truncate(time.Microsecond),
		Count:       1,
		Chain:       chain,
		CommandLine: redact.Arguments(args),
	}
}

func (d *Detector) user(uid uint32) string {
	return capText(d.User(uid), MaxUser)
}

// process answers an ancestor from the table, else from /proc: its executable, or its name in brackets when the
// agent may not read the executable link (another user's process, without CAP_SYS_PTRACE).
func (d *Detector) process(pid uint32) (process, bool) {
	d.mu.Lock()
	known, ok := d.table[pid]
	d.mu.Unlock()
	if ok {
		return known, true
	}
	dir := filepath.Join(d.Proc, strconv.FormatUint(uint64(pid), 10))
	uid, ok := statusUID(filepath.Join(dir, "status"))
	if !ok {
		return process{}, false
	}
	if executable, err := os.Readlink(filepath.Join(dir, "exe")); err == nil && executable != "" {
		return process{executable: executable, uid: uid, mountNS: mountNamespace(filepath.Join(dir, "ns", "mnt"))}, true
	}
	name, err := os.ReadFile(filepath.Join(dir, "comm"))
	if err != nil {
		return process{}, false
	}
	return process{executable: "[" + strings.TrimSpace(string(name)) + "]", uid: uid}, true
}

func statusUID(path string) (uint32, bool) {
	return statusField(path, uidField)
}

// statusField reads the first number of a /proc/<pid>/status line, such as the real uid or the parent's pid.
func statusField(path string, name string) (uint32, bool) {
	file, err := os.Open(path)
	if err != nil {
		return 0, false
	}
	defer file.Close()
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) >= 2 && fields[0] == name {
			value, err := strconv.ParseUint(fields[1], 10, 32)
			if err != nil {
				return 0, false
			}
			return uint32(value), true
		}
	}
	return 0, false
}

// commandLine reads at most MaxCommandLineRead bytes of a process's arguments into the detector's buffer; none when
// it has exited.
func (d *Detector) commandLine(pid uint32) []string {
	file, err := os.Open(filepath.Join(d.Proc, strconv.FormatUint(uint64(pid), 10), "cmdline"))
	if err != nil {
		return nil
	}
	defer file.Close()
	read, err := io.ReadFull(file, d.buffer[:])
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
		return nil
	}
	raw := bytes.TrimRight(d.buffer[:read], "\x00")
	if len(raw) == 0 {
		return nil
	}
	return strings.Split(string(raw), "\x00")
}

// capText cuts text to at most limit bytes without splitting a character.
func capText(text string, limit int) string {
	text = strings.ToValidUTF8(text, "�")
	if len(text) <= limit {
		return text
	}
	end := 0
	for index := range text {
		if index > limit {
			break
		}
		end = index
	}
	return text[:end]
}

// SystemUsers names a uid from the host's account database (/etc/passwd in a build without cgo), and falls back to
// the number. Names are cached for the agent's life.
func SystemUsers() func(uint32) string {
	var mu sync.Mutex
	names := map[uint32]string{}
	return func(uid uint32) string {
		mu.Lock()
		defer mu.Unlock()
		if name, ok := names[uid]; ok {
			return name
		}
		id := strconv.FormatUint(uint64(uid), 10)
		name := id
		if account, err := user.LookupId(id); err == nil && account.Username != "" {
			name = account.Username
		}
		if len(names) < maxCachedUsers {
			names[uid] = name
		}
		return name
	}
}
