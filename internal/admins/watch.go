package admins

import (
	"cmp"
	"log/slog"
	"path"
	"slices"
	"sync"
	"time"

	"github.com/AuditWard/auditward-agent/internal/rules"
	"github.com/AuditWard/auditward-agent/internal/sensor"
)

const (
	// Window is how long a use of admin rights counts.
	Window = 90 * 24 * time.Hour
	// MaxPause is how long the agent may be off before the watched time starts over.
	MaxPause = 48 * time.Hour
	// MaxUses is how many accounts the history holds; past it the longest unused go first.
	MaxUses = 1024
	// MaxRunning is how many running sudo processes and programs they started the watch follows at once. So many are
	// left over from lost exit events, so the watch forgets them all and goes on.
	MaxRunning = 4096
	day        = 24 * time.Hour
)

var (
	tools = []string{"sudo", "sudo.ws", "sudo-rs", "su", "su-rs", "doas", "pkexec"}
	// PAM runs these as root while it still checks the password, so they say nothing about the answer.
	passwordHelpers = []string{"unix_chkpwd", "unix_update"}
)

// Facts is what a check-in says about the host's admins. Used and WatchedSeconds are nil without the sensor, and when
// another account shares uid 0, since nothing tells its programs from root's. Directory says that an account from
// outside the host's own files is among them, so there may be more.
type Facts struct {
	Accounts       int    `json:"accounts"`
	Used           *int   `json:"used,omitempty"`
	WatchedSeconds *int64 `json:"watched_seconds,omitempty"`
	Directory      bool   `json:"directory,omitempty"`
}

// Use is the last day (UTC) an account started a program as root, and the last day it opened a root shell while it was
// in no admin group. Name is empty for an account the host's own files don't list.
type Use struct {
	UID   uint32    `json:"uid"`
	Name  string    `json:"name,omitempty"`
	Last  time.Time `json:"last"`
	Shell time.Time `json:"shell,omitzero"`
}

// History is what the watch keeps across restarts: when the watching began, when it last ran, and the uses.
type History struct {
	Since time.Time `json:"since"`
	Seen  time.Time `json:"seen"`
	Uses  []Use     `json:"uses"`
}

// goOn moves the history to now. The watched time starts over when the agent was off for too long or the clock was set.
func (h *History) goOn(now time.Time) {
	if pause := now.Sub(h.Seen); pause < 0 || pause > MaxPause || h.Since.After(now) {
		h.Since = now
	}
	h.Seen = now
}

// Store keeps the history; client.AdminFile keeps it in the state directory.
type Store interface {
	Load() (History, bool)
	Save(history History)
}

// process is a running sudo or its kin with the account that ran it, or a program one of them started.
type process struct {
	uid  uint32
	tool bool
}

// Watch notes which accounts use admin rights. Observe takes the exec sensor's events on its goroutine, and Facts
// answers a check-in on another.
type Watch struct {
	Root        string
	HostMountNS func() (uint32, error)
	Now         func() time.Time
	Store       Store
	Log         *slog.Logger

	mu      sync.Mutex
	history History
	running map[uint32]process
	unsaved bool
	saving  sync.Mutex
}

// Start reads the stored history and goes on from it.
func (w *Watch) Start() {
	stored, _ := w.Store.Load()
	stored.goOn(w.now())
	w.mu.Lock()
	defer w.mu.Unlock()
	w.history, w.running = stored, map[uint32]process{}
}

// now is the wall clock alone: Go's own steady clock would hide that the time was set or the host slept.
func (w *Watch) now() time.Time {
	return w.Now().Round(0)
}

func (w *Watch) Observe(event sensor.Event) {
	if event.Kind != sensor.KindExec && event.Kind != sensor.KindExit {
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if event.Kind == sensor.KindExit {
		delete(w.running, event.PID)
		return
	}
	starter, started := w.starter(event)
	if !started && (event.Truncated || event.UID == 0) {
		return
	}
	name := path.Base(event.Path)
	tool := slices.Contains(tools, name)
	if !tool && !started {
		return
	}
	if host, err := w.HostMountNS(); err != nil || host != event.MountNS {
		return
	}
	if started && event.UID == 0 && slices.Contains(passwordHelpers, name) {
		return
	}
	if len(w.running) >= MaxRunning {
		clear(w.running)
	}
	w.running[event.PID] = process{uid: cmp.Or(event.UID, starter.uid), tool: tool}
	if started && event.UID == 0 {
		w.use(starter.uid, rules.IsShell(name) && rules.IsShell(event.Comm))
	}
}

// starter answers the sudo that started the event's program: the process itself where the tool becomes the program,
// its parent, or its grandparent when sudo put a process of its own between them to hold the terminal.
func (w *Watch) starter(event sensor.Event) (process, bool) {
	for _, pid := range slices.Concat([]uint32{event.PID}, event.Parents[:min(2, len(event.Parents))]) {
		if found, ok := w.running[pid]; ok {
			return found, found.tool
		}
	}
	return process{}, false
}

// use notes the day, and saves it at once when it is the account's first of its kind today, since what an admin does
// next may be a reboot.
func (w *Watch) use(uid uint32, shell bool) {
	today := w.now().UTC().Truncate(day)
	at := slices.IndexFunc(w.history.Uses, func(u Use) bool { return u.UID == uid })
	if at >= 0 && w.history.Uses[at].Last.Equal(today) && (!shell || w.history.Uses[at].Shell.Equal(today)) {
		return
	}
	listed, err := readAccounts(w.Root)
	if err != nil || !listed.person(uid) {
		return
	}
	used := Use{UID: uid, Name: listed.byUID[uid].name}
	if at >= 0 && w.history.Uses[at].Name == used.Name {
		used = w.history.Uses[at]
	}
	known := used
	used.Last = today
	if shell && !listed.admins[uid] {
		used.Shell = today
	}
	if used == known {
		return
	}
	w.history.Uses = append(slices.DeleteFunc(w.history.Uses, func(u Use) bool { return u.UID == uid }), used)
	slices.SortStableFunc(w.history.Uses, func(a, b Use) int { return b.Last.Compare(a.Last) })
	w.history.Uses = w.history.Uses[:min(len(w.history.Uses), MaxUses)]
	w.unsaved = true
	go w.Save()
}

// Save writes what the history gained since the last save, after any save under way. The agent calls it once more when
// it stops.
func (w *Watch) Save() {
	w.saving.Lock()
	defer w.saving.Unlock()
	w.mu.Lock()
	history, unsaved := w.history, w.unsaved
	history.Uses = slices.Clone(history.Uses)
	w.unsaved = false
	w.mu.Unlock()
	if unsaved {
		w.Store.Save(history)
	}
}

// Facts counts the admins, nil when the account files can't be read. Without the sensor, or without knowing the host's
// mount namespace, nothing was watched, so the history stays as it is and only the number of accounts is known.
func (w *Watch) Facts(sensing bool) *Facts {
	listed, err := readAccounts(w.Root)
	if err != nil {
		w.Log.Debug("Could not read the host's accounts", "error", err)
		return nil
	}
	if _, err := w.HostMountNS(); !sensing || err != nil {
		return &Facts{Accounts: len(listed.admins) + listed.extraRoots}
	}
	now := w.now()
	w.mu.Lock()
	w.history.goOn(now)
	w.unsaved = true
	w.history.Uses = slices.DeleteFunc(w.history.Uses, func(u Use) bool {
		return now.Sub(u.Last) >= Window || listed.byUID[u.UID].name != u.Name
	})
	uses, watched := slices.Clone(w.history.Uses), int64(min(now.Sub(w.history.Since), Window)/time.Second)
	w.mu.Unlock()
	w.Save()
	facts, used := Facts{}, 0
	for _, use := range uses {
		// A day still to come was noted while the clock was wrong.
		if use.Last.After(now) || !listed.person(use.UID) {
			continue
		}
		shell := !use.Shell.IsZero() && now.Sub(use.Shell) < Window
		if shell {
			listed.admins[use.UID] = true
		}
		if listed.admins[use.UID] {
			used++
		}
		facts.Directory = facts.Directory || (shell && use.Name == "")
	}
	facts.Accounts = len(listed.admins) + listed.extraRoots
	if listed.extraRoots == 0 {
		facts.Used, facts.WatchedSeconds = &used, &watched
	}
	return &facts
}
