package rules

import (
	"slices"
	"sync"
	"time"
)

const (
	MergeWindow = 10 * time.Minute
	MaxWindows  = 1000
)

type mergeKey struct {
	rule       string
	executable string
	parent     string
	remote     string
	file       string
}

type window struct {
	opened time.Time
	count  int
	last   Hit
}

// Merger turns the same rule, executable, parent, remote IP address and written file within a window into one hit with
// a count, whatever the remote port, so a scan of one host's ports is one hit. The first hit of a window goes out at
// once; the others are only counted until the window closes.
type Merger struct {
	Window time.Duration
	Max    int
	mu     sync.Mutex
	open   map[mergeKey]*window
}

func NewMerger() *Merger {
	return &Merger{Window: MergeWindow, Max: MaxWindows, open: map[mergeKey]*window{}}
}

func keyOf(hit Hit) mergeKey {
	key := mergeKey{rule: hit.Rule}
	if len(hit.Chain) > 0 {
		key.executable = hit.Chain[0].Executable
	}
	if len(hit.Chain) > 1 {
		key.parent = hit.Chain[1].Executable
	}
	if hit.Remote != nil {
		key.remote = hit.Remote.IP
	}
	key.file = hit.File
	return key
}

// Add answers the hits to queue now: none when the hit only counted toward an open window, else the hit itself,
// after the closed window's own hit when its key had one waiting. A hit past the open window cap is queued unmerged.
func (m *Merger) Add(hit Hit) []Hit {
	m.mu.Lock()
	defer m.mu.Unlock()
	key := keyOf(hit)
	var queued []Hit
	if open, ok := m.open[key]; ok {
		if hit.ObservedAt.Sub(open.opened) < m.Window {
			open.count += hit.Count
			open.last = hit
			return nil
		}
		delete(m.open, key)
		queued = append(queued, open.merged()...)
	}
	if len(m.open) < m.Max {
		m.open[key] = &window{opened: hit.ObservedAt}
	}
	return append(queued, hit)
}

func (w *window) merged() []Hit {
	if w.count == 0 {
		return nil
	}
	hit := w.last
	hit.Count = w.count
	return []Hit{hit}
}

// Drop closes the windows of the rules keep turns down without answering their hits.
func (m *Merger) Drop(keep func(rule string) bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for key := range m.open {
		if !keep(key.rule) {
			delete(m.open, key)
		}
	}
}

// Flush closes the windows that have lasted the window length and answers one hit for each that counted further hits,
// carrying their count and the last one's chain and command line, oldest first.
func (m *Merger) Flush(now time.Time) []Hit {
	m.mu.Lock()
	defer m.mu.Unlock()
	var closed []Hit
	for key, open := range m.open {
		if now.Sub(open.opened) < m.Window {
			continue
		}
		delete(m.open, key)
		closed = append(closed, open.merged()...)
	}
	slices.SortFunc(closed, func(a, b Hit) int { return a.ObservedAt.Compare(b.ObservedAt) })
	return closed
}
