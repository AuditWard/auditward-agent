package client

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"slices"
	"strings"
	"syscall"

	"github.com/AuditWard/auditward-agent/internal/rules"
)

const (
	// ListenerBaselineFile holds what unexpected_listener learned, in the state directory.
	ListenerBaselineFile = "listener-baseline"
	// MaxListenerFileBytes caps the baseline file; pairs that do not fit are left out, longest paths first.
	MaxListenerFileBytes = 1 << 20
	listenerFileVersion  = 1
)

type listenerFileContent struct {
	Version int `json:"version"`
	rules.ListenerBaseline
}

// ListenerFile keeps unexpected_listener's baseline in a file. Each save replaces the file whole, so a crash leaves
// the old or the new baseline. A file that is missing, damaged or not the agent's own gives no baseline, and the rule
// learns again.
type ListenerFile struct {
	Path string
	Log  *slog.Logger
}

func (f *ListenerFile) Load() (rules.ListenerBaseline, bool) {
	baseline, err := f.load()
	if errors.Is(err, fs.ErrNotExist) {
		return rules.ListenerBaseline{}, false
	}
	if err != nil {
		f.Log.Warn("The unexpected_listener baseline on disk is not usable, so the rule learns the host's listeners again",
			"file", f.Path, "error", err)
		return rules.ListenerBaseline{}, false
	}
	return baseline, true
}

// load takes the file whole or not at all.
func (f *ListenerFile) load() (rules.ListenerBaseline, error) {
	data, err := readStateFile(f.Path, MaxListenerFileBytes)
	if err != nil {
		return rules.ListenerBaseline{}, err
	}
	var content listenerFileContent
	if err := json.Unmarshal(data, &content); err != nil {
		return rules.ListenerBaseline{}, err
	}
	switch {
	case content.Version != listenerFileVersion:
		return rules.ListenerBaseline{}, fmt.Errorf("unknown version %d", content.Version)
	case content.Since.IsZero():
		return rules.ListenerBaseline{}, errors.New("no start time")
	case len(content.Listeners) > rules.MaxKnownListeners:
		return rules.ListenerBaseline{}, fmt.Errorf("more than %d listeners", rules.MaxKnownListeners)
	}
	for _, listener := range content.Listeners {
		if listener.Executable == "" {
			return rules.ListenerBaseline{}, errors.New("a listener without a path")
		}
	}
	return content.ListenerBaseline, nil
}

// readStateFile reads a file of the agent's own without following a link, up to limit bytes.
func readStateFile(path string, limit int) ([]byte, error) {
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if err := checkStateFile(info, os.Geteuid()); err != nil {
		return nil, err
	}
	data, err := io.ReadAll(io.LimitReader(file, int64(limit)+1))
	if err != nil {
		return nil, err
	}
	if len(data) > limit {
		return nil, fmt.Errorf("the file is larger than %d bytes", limit)
	}
	return data, nil
}

// checkStateFile refuses a file the agent's user does not hold alone: not a regular file, owned by another user, or
// writable by group or others.
func checkStateFile(info fs.FileInfo, euid int) error {
	if !info.Mode().IsRegular() {
		return errors.New("not a regular file")
	}
	if stat, ok := info.Sys().(*syscall.Stat_t); !ok || int(stat.Uid) != euid {
		return fmt.Errorf("not owned by the agent's user (uid %d)", euid)
	}
	if info.Mode().Perm()&othersWrite != 0 {
		return fmt.Errorf("writable by group or others (mode %o)", info.Mode().Perm())
	}
	return nil
}

// Save writes at most rules.MaxKnownListeners pairs, shortest paths first, as many as fit MaxListenerFileBytes.
func (f *ListenerFile) Save(baseline rules.ListenerBaseline) {
	data, err := encodeBaseline(baseline)
	if err == nil {
		err = replaceFile(f.Path, data)
	}
	if err != nil {
		f.Log.Warn("Could not save the unexpected_listener baseline, so after a restart the rule learns the host's "+
			"listeners again", "file", f.Path, "error", err)
	}
}

func encodeBaseline(baseline rules.ListenerBaseline) ([]byte, error) {
	listeners := slices.Clone(baseline.Listeners)
	slices.SortFunc(listeners, func(a, b rules.KnownListener) int {
		return cmp.Or(cmp.Compare(len(a.Executable), len(b.Executable)), strings.Compare(a.Executable, b.Executable),
			cmp.Compare(a.Port, b.Port))
	})
	listeners = listeners[:min(len(listeners), rules.MaxKnownListeners)]
	content := listenerFileContent{
		Version:          listenerFileVersion,
		ListenerBaseline: rules.ListenerBaseline{Since: baseline.Since, Listeners: []rules.KnownListener{}},
	}
	empty, err := json.Marshal(content)
	if err != nil {
		return nil, err
	}
	size, kept := len(empty), 0
	for _, listener := range listeners {
		entry, err := json.Marshal(listener)
		if err != nil {
			return nil, err
		}
		extra := len(entry)
		if kept > 0 {
			extra++
		}
		if size+extra > MaxListenerFileBytes {
			break
		}
		size, kept = size+extra, kept+1
	}
	content.Listeners = listeners[:kept]
	return json.Marshal(content)
}

// Clear removes the file; a file already gone is not an error.
func (f *ListenerFile) Clear() {
	if err := os.Remove(f.Path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		f.Log.Warn("Could not remove the unexpected_listener baseline", "file", f.Path, "error", err)
	}
}
