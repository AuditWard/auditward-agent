package sensor

import (
	"cmp"
	"container/heap"
	"slices"
	"sync"
	"time"
)

const (
	ExecWindow     = 7 * 24 * time.Hour
	MaxExecutables = 4096
	// MaxExecutablesPerUID is how many entries one user in one mount namespace may own, so no user can flush the
	// others' entries. Only root in the host's mount namespace is exempt.
	MaxExecutablesPerUID = 1024
	MaxLoadedFiles       = 8192
	MaxLoadedFilesPerUID = 2048
)

// Executable is a binary as one mount namespace sees it: the same path in two containers is two executables.
type Executable struct {
	MountNS uint32
	Path    string
}

// Run is an executable and the last time it was run.
type Run struct {
	Executable
	LastSeen time.Time
}

// owner is a user as one mount namespace sees it: root in a container is not the host's root.
type owner struct {
	mountNS uint32
	uid     uint32
}

// seenExecutable belongs to the user who ran it last, or to root once root has run it; index is its place in the
// set's heap, userIndex in its user's, or -1 when no user heap holds it.
type seenExecutable struct {
	Executable
	at        time.Time
	uid       uint32
	index     int
	userIndex int
}

// byAge is a min-heap on the last run time, so the executable run longest ago is always at the root. slot names the
// index field this heap keeps up to date.
type byAge struct {
	items []*seenExecutable
	slot  func(*seenExecutable) *int
}

func (h *byAge) Len() int           { return len(h.items) }
func (h *byAge) Less(i, j int) bool { return h.items[i].at.Before(h.items[j].at) }
func (h *byAge) Swap(i, j int) {
	h.items[i], h.items[j] = h.items[j], h.items[i]
	*h.slot(h.items[i]), *h.slot(h.items[j]) = i, j
}

func (h *byAge) Push(x any) {
	item := x.(*seenExecutable)
	*h.slot(item) = len(h.items)
	h.items = append(h.items, item)
}

func (h *byAge) Pop() any {
	old := h.items
	item := old[len(old)-1]
	old[len(old)-1] = nil
	h.items = old[:len(old)-1]
	return item
}

func setSlot(item *seenExecutable) *int  { return &item.index }
func userSlot(item *seenExecutable) *int { return &item.userIndex }

// Executables is the set of files seen in the last ExecWindow, safe for the sensor's readers and the check-in to use
// at once. When it holds limit files it drops the one seen longest ago, in O(log n), and counts each drop. A user who
// owns perUser entries in one mount namespace replaces their own oldest instead, counted as capped; root in the host's
// mount namespace has no such cap, and until that namespace is known no root does.
type Executables struct {
	mu      sync.Mutex
	seen    map[Executable]*seenExecutable
	ages    *byAge
	users   map[owner]*byAge
	limit   int
	perUser int
	hostNS  uint32
	evicted uint64
	capped  uint64
}

func newSet(limit int, perUser int) *Executables {
	return &Executables{
		seen:    map[Executable]*seenExecutable{},
		ages:    &byAge{slot: setSlot},
		users:   map[owner]*byAge{},
		limit:   limit,
		perUser: perUser,
	}
}

// NewExecutables holds the executables run in the last ExecWindow.
func NewExecutables() *Executables {
	return newSet(MaxExecutables, MaxExecutablesPerUID)
}

// NewLoadedFiles holds the files mapped as code in the last ExecWindow.
func NewLoadedFiles() *Executables {
	return newSet(MaxLoadedFiles, MaxLoadedFilesPerUID)
}

// SetHostNS names the host's mount namespace, the only one whose root no per-user cap holds.
func (e *Executables) SetHostNS(namespace uint32) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.hostNS = namespace
}

// Record keeps an executable run by root.
func (e *Executables) Record(executable Executable, at time.Time) {
	e.RecordBy(executable, 0, at)
}

func (item *seenExecutable) owner() owner {
	return owner{mountNS: item.MountNS, uid: item.uid}
}

func (e *Executables) exempt(user owner) bool {
	return user.uid == 0 && e.hostNS != 0 && user.mountNS == e.hostNS
}

func (e *Executables) RecordBy(executable Executable, uid uint32, at time.Time) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if known, ok := e.seen[executable]; ok {
		if at.After(known.at) {
			known.at = at
			heap.Fix(e.ages, known.index)
			if known.userIndex >= 0 {
				heap.Fix(e.users[known.owner()], known.userIndex)
			}
		}
		if known.uid != uid && known.uid != 0 {
			e.refile(known, uid)
		}
		return
	}
	runner := owner{mountNS: executable.MountNS, uid: uid}
	switch user := e.users[runner]; {
	case user != nil && user.Len() >= e.perUser && !e.exempt(runner):
		e.forget(heap.Pop(user).(*seenExecutable), false)
		e.capped++
	case e.ages.Len() >= e.limit:
		e.forget(heap.Pop(e.ages).(*seenExecutable), true)
		e.evicted++
	}
	item := &seenExecutable{Executable: executable, at: at, uid: uid}
	heap.Push(e.ages, item)
	e.file(item)
	e.seen[executable] = item
}

// file puts the item in its user's heap; the host root's entries are held only by the set's cap.
func (e *Executables) file(item *seenExecutable) {
	user := item.owner()
	if e.exempt(user) {
		item.userIndex = -1
		return
	}
	if e.users[user] == nil {
		e.users[user] = &byAge{slot: userSlot}
	}
	heap.Push(e.users[user], item)
}

// refile moves an entry to another user who ran it, so the user who ran it first cannot flush a run by someone else.
// An entry root ran stays root's. A new owner at the cap gives up their own oldest entry, counted as capped.
func (e *Executables) refile(item *seenExecutable, uid uint32) {
	e.unfile(item)
	item.uid = uid
	if user := e.users[item.owner()]; user != nil && user.Len() >= e.perUser {
		e.forget(heap.Pop(user).(*seenExecutable), false)
		e.capped++
	}
	e.file(item)
}

// forget removes an item already popped from one heap from the other heap and the map.
func (e *Executables) forget(item *seenExecutable, poppedFromSet bool) {
	delete(e.seen, item.Executable)
	if !poppedFromSet {
		heap.Remove(e.ages, item.index)
		e.dropEmptyUser(item.owner())
		return
	}
	e.unfile(item)
}

func (e *Executables) unfile(item *seenExecutable) {
	if item.userIndex < 0 {
		return
	}
	heap.Remove(e.users[item.owner()], item.userIndex)
	item.userIndex = -1
	e.dropEmptyUser(item.owner())
}

func (e *Executables) dropEmptyUser(user owner) {
	if items := e.users[user]; items != nil && items.Len() == 0 {
		delete(e.users, user)
	}
}

// Runs drops the executables last run before the window and returns the rest with their last run time, sorted by
// path.
func (e *Executables) Runs(now time.Time) []Run {
	e.mu.Lock()
	defer e.mu.Unlock()
	for e.ages.Len() > 0 && now.Sub(e.ages.items[0].at) > ExecWindow {
		e.forget(heap.Pop(e.ages).(*seenExecutable), true)
	}
	runs := make([]Run, 0, e.ages.Len())
	for _, item := range e.ages.items {
		runs = append(runs, Run{Executable: item.Executable, LastSeen: item.at})
	}
	slices.SortFunc(runs, func(a, b Run) int {
		return cmp.Or(cmp.Compare(a.Path, b.Path), cmp.Compare(a.MountNS, b.MountNS))
	})
	return runs
}

// Recent is Runs without the run times.
func (e *Executables) Recent(now time.Time) []Executable {
	runs := e.Runs(now)
	recent := make([]Executable, 0, len(runs))
	for _, run := range runs {
		recent = append(recent, run.Executable)
	}
	return recent
}

// Evicted counts the executables dropped because the set was full, not because they aged out.
func (e *Executables) Evicted() uint64 {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.evicted
}

// Capped counts the executables a user at the per-user cap replaced.
func (e *Executables) Capped() uint64 {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.capped
}
