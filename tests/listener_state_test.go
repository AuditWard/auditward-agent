package tests

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/AuditWard/auditward-agent/internal/client"
	"github.com/AuditWard/auditward-agent/internal/rules"
	"github.com/AuditWard/auditward-agent/internal/sensor"
)

const warnLevel = "level=WARN"

func baselinePath(dir string) string {
	return filepath.Join(dir, client.ListenerBaselineFile)
}

func baselineStore(path string, logs *lockedLog) *client.ListenerFile {
	return &client.ListenerFile{Path: path, Log: slog.New(slog.NewTextHandler(logs, nil))}
}

// storedWatch is a listener watch that keeps its baseline in dir, starting its clock at start.
func storedWatch(t *testing.T, dir string, start time.Time, logs *lockedLog, sockets ...sensor.Socket) *listenerWatch {
	t.Helper()
	w := newListenerWatch(listenerProc(t), sockets...)
	w.clock.now = start
	w.detector.Baseline = baselineStore(baselinePath(dir), logs)
	return w
}

func loadBaseline(t *testing.T, dir string) rules.ListenerBaseline {
	t.Helper()
	baseline, ok := baselineStore(baselinePath(dir), &lockedLog{}).Load()
	if !ok {
		t.Fatalf("no usable baseline in %s", dir)
	}
	return baseline
}

func baselineJSON(t *testing.T, since time.Time, listeners ...rules.KnownListener) string {
	t.Helper()
	data, err := json.Marshal(map[string]any{"version": 1, "since": since, "listeners": listeners})
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func writeBaseline(t *testing.T, path string, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func knownListeners(baseline rules.ListenerBaseline) map[rules.KnownListener]bool {
	known := map[rules.KnownListener]bool{}
	for _, listener := range baseline.Listeners {
		known[listener] = true
	}
	return known
}

// AC-host-listener-state-1
func TestAKnownListenerStaysQuietAfterARestartAndANewOneFiresAtOnce(t *testing.T) {
	dir := t.TempDir()
	logs := &lockedLog{}
	nginx := tcpListener(500, listenerOwnerPath, 80)
	first := storedWatch(t, dir, ruleClock, logs, nginx)
	first.detector.CheckListeners()
	first.clock.now = ruleClock.Add(rules.ListenerLearning)
	first.detector.CheckListeners()

	restarted := storedWatch(t, dir, ruleClock.Add(time.Hour), logs, nginx)
	restarted.detector.CheckListeners()
	if got := listenerHits(restarted.hits.all()); len(got) != 0 {
		t.Fatalf("hits %+v after a restart for a listener learned before it, want none", got)
	}
	restarted.open(tcpListener(700, webServer, 4444))

	if got, want := listenerPorts(restarted.hits.all()), []uint16{4444}; !reflect.DeepEqual(got, want) {
		t.Errorf("hit ports %v after the restart, want %v at once, with no new learning period", got, want)
	}
	if got := logs.count(warnLevel); got != 0 {
		t.Errorf("%d warnings for a missing and then a valid baseline, want none", got)
	}
}

// AC-host-listener-state-1
func TestWithoutAStoreTheRuleLearnsAgainAfterARestart(t *testing.T) {
	first := learned(listenerProc(t), tcpListener(500, listenerOwnerPath, 80))
	restarted := newListenerWatch(listenerProc(t), first.listening.sockets...)
	restarted.detector.CheckListeners()
	restarted.open(tcpListener(700, webServer, 4444))

	if got := listenerHits(restarted.hits.all()); len(got) != 0 {
		t.Errorf("hits %+v from a detector without a store, want none while it learns", got)
	}
}

// AC-host-listener-state-2
func TestTheBaselineIsA0600FileReplacedWholeInTheStateDirectory(t *testing.T) {
	dir := t.TempDir()
	w := storedWatch(t, dir, ruleClock, &lockedLog{}, tcpListener(500, listenerOwnerPath, 80))
	w.detector.CheckListeners()
	w.clock.now = ruleClock.Add(rules.ListenerLearning)
	w.open(tcpListener(700, webServer, 4444))

	info, err := os.Lstat(baselinePath(dir))
	if err != nil {
		t.Fatal(err)
	}
	if !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 {
		t.Errorf("baseline mode %v, want a regular file with mode 0600", info.Mode())
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != client.ListenerBaselineFile {
		t.Errorf("state directory holds %v, want only %s and no temporary file", entries, client.ListenerBaselineFile)
	}
	baseline := loadBaseline(t, dir)
	want := map[rules.KnownListener]bool{
		{Executable: listenerOwnerPath, Port: 80}: true,
		{Executable: webServer, Port: 4444}:       true,
	}
	if got := knownListeners(baseline); !reflect.DeepEqual(got, want) || !baseline.Since.Equal(ruleClock) {
		t.Errorf("baseline %v since %s, want %v since %s", got, baseline.Since, want, ruleClock)
	}
}

// AC-host-listener-state-2
func TestASymlinkAtTheBaselinePathIsReplacedNotWrittenThrough(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(t.TempDir(), "target")
	writeBaseline(t, target, "untouched")
	if err := os.Symlink(target, baselinePath(dir)); err != nil {
		t.Fatal(err)
	}
	logs := &lockedLog{}
	w := storedWatch(t, dir, ruleClock, logs, tcpListener(500, listenerOwnerPath, 80))
	w.detector.CheckListeners()

	if data, err := os.ReadFile(target); err != nil || string(data) != "untouched" {
		t.Errorf("link target holds %q (%v), want it untouched", data, err)
	}
	info, err := os.Lstat(baselinePath(dir))
	if err != nil || info.Mode()&fs.ModeSymlink != 0 || info.Mode().Perm() != 0o600 {
		t.Errorf("baseline path %v (%v), want a 0600 regular file in place of the link", info.Mode(), err)
	}
}

// AC-host-listener-state-2
func TestTheBaselineFileKeepsAtMost4096PairsIn1MBShortestPathsFirst(t *testing.T) {
	if client.MaxListenerFileBytes != 1<<20 || rules.MaxKnownListeners != 4096 {
		t.Fatalf("bounds %d bytes and %d pairs, want 1 MB and 4,096", client.MaxListenerFileBytes, rules.MaxKnownListeners)
	}
	dir := t.TempDir()
	store := baselineStore(baselinePath(dir), &lockedLog{})
	baseline := rules.ListenerBaseline{Since: ruleClock}
	for index := range rules.MaxKnownListeners + 100 {
		path := fmt.Sprintf("/opt/%04d/", index) + strings.Repeat("x", 3000)
		baseline.Listeners = append(baseline.Listeners, rules.KnownListener{Executable: path, Port: 8080})
	}
	short := rules.KnownListener{Executable: "/usr/bin/app", Port: 9000}
	baseline.Listeners = append(baseline.Listeners, short)
	store.Save(baseline)

	info, err := os.Stat(baselinePath(dir))
	if err != nil {
		t.Fatal(err)
	}
	if info.Size() > client.MaxListenerFileBytes {
		t.Errorf("baseline file of %d bytes, want at most %d", info.Size(), client.MaxListenerFileBytes)
	}
	loaded := loadBaseline(t, dir)
	if len(loaded.Listeners) == 0 || len(loaded.Listeners) > rules.MaxKnownListeners || !knownListeners(loaded)[short] {
		t.Errorf("%d pairs loaded, want between 1 and %d with the short path kept", len(loaded.Listeners),
			rules.MaxKnownListeners)
	}

	many := rules.ListenerBaseline{Since: ruleClock}
	for index := range rules.MaxKnownListeners + 100 {
		many.Listeners = append(many.Listeners, rules.KnownListener{Executable: fmt.Sprintf("/b/%d", index), Port: 80})
	}
	store.Save(many)
	if got := len(loadBaseline(t, dir).Listeners); got != rules.MaxKnownListeners {
		t.Errorf("%d short pairs loaded, want %d", got, rules.MaxKnownListeners)
	}
}

// AC-host-listener-state-2
func TestAFailedSaveIsLoggedAndTheRuleKeepsWorkingInMemory(t *testing.T) {
	logs := &lockedLog{}
	missing := filepath.Join(t.TempDir(), "missing")
	w := newListenerWatch(listenerProc(t), tcpListener(500, listenerOwnerPath, 80))
	w.detector.Baseline = baselineStore(baselinePath(missing), logs)
	w.detector.CheckListeners()
	w.clock.now = ruleClock.Add(rules.ListenerLearning)
	w.open(tcpListener(700, webServer, 4444))

	if got, want := listenerPorts(w.hits.all()), []uint16{4444}; !reflect.DeepEqual(got, want) {
		t.Errorf("hit ports %v, want %v from the in-memory baseline", got, want)
	}
	if logs.count(warnLevel) == 0 || logs.count(rules.UnexpectedListener) == 0 {
		t.Errorf("logs %q, want a warning naming unexpected_listener", logs.buf.String())
	}
}

// AC-host-listener-state-3
func TestABadBaselineFileStartsAFreshLearningPeriodWithAWarning(t *testing.T) {
	learnedLongAgo := func(t *testing.T) string {
		return baselineJSON(t, ruleClock.Add(-24*time.Hour), rules.KnownListener{Executable: listenerOwnerPath, Port: 80})
	}
	tooMany := func(t *testing.T) string {
		var listeners []rules.KnownListener
		for index := range rules.MaxKnownListeners + 1 {
			listeners = append(listeners, rules.KnownListener{Executable: fmt.Sprintf("/b/%d", index), Port: 80})
		}
		return baselineJSON(t, ruleClock.Add(-24*time.Hour), listeners...)
	}
	cases := map[string]struct {
		content func(t *testing.T) string
		prepare func(t *testing.T, path string)
	}{
		"not json": {content: func(*testing.T) string { return "{{{ not json" }},
		"cut short": {content: func(t *testing.T) string {
			full := learnedLongAgo(t)
			return full[:len(full)/2]
		}},
		"over 1 MB": {content: func(t *testing.T) string {
			return learnedLongAgo(t) + strings.Repeat(" ", int(client.MaxListenerFileBytes))
		}},
		"too many pairs": {content: tooMany},
		"unknown version": {content: func(t *testing.T) string {
			return strings.Replace(learnedLongAgo(t), `"version":1`, `"version":2`, 1)
		}},
		"empty path": {content: func(t *testing.T) string {
			return baselineJSON(t, ruleClock.Add(-24*time.Hour), rules.KnownListener{Executable: "", Port: 80})
		}},
		"no start time": {content: func(*testing.T) string {
			return `{"version":1,"listeners":[{"path":"/usr/sbin/nginx","port":80}]}`
		}},
		"port out of range": {content: func(*testing.T) string {
			return `{"version":1,"since":"2026-03-01T10:00:00Z","listeners":[{"path":"/usr/sbin/nginx","port":70000}]}`
		}},
		"group writable": {content: learnedLongAgo, prepare: func(t *testing.T, path string) {
			if err := os.Chmod(path, 0o620); err != nil {
				t.Fatal(err)
			}
		}},
		"a symbolic link": {content: learnedLongAgo, prepare: func(t *testing.T, path string) {
			target := filepath.Join(t.TempDir(), "elsewhere")
			if err := os.Rename(path, target); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(target, path); err != nil {
				t.Fatal(err)
			}
		}},
	}
	if os.Geteuid() == 0 {
		cases["another user's file"] = struct {
			content func(t *testing.T) string
			prepare func(t *testing.T, path string)
		}{content: learnedLongAgo, prepare: func(t *testing.T, path string) {
			if err := os.Chown(path, 65534, 65534); err != nil {
				t.Fatal(err)
			}
		}}
	}
	for name, bad := range cases {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			path := baselinePath(dir)
			writeBaseline(t, path, bad.content(t))
			if bad.prepare != nil {
				bad.prepare(t, path)
			}
			logs := &lockedLog{}
			w := storedWatch(t, dir, ruleClock, logs, tcpListener(700, webServer, 4444))
			w.detector.CheckListeners()
			w.open(tcpListener(500, listenerOwnerPath, 80))

			if got := listenerHits(w.hits.all()); len(got) != 0 {
				t.Errorf("hits %+v, want none while a fresh learning period runs", got)
			}
			if logs.count(warnLevel) != 1 || logs.count(rules.UnexpectedListener) == 0 {
				t.Errorf("logs %q, want one warning naming unexpected_listener", logs.buf.String())
			}
			baseline := loadBaseline(t, dir)
			info, err := os.Lstat(path)
			if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 || !baseline.Since.Equal(ruleClock) {
				t.Errorf("baseline since %s mode %v (%v), want a fresh 0600 file since %s", baseline.Since, info.Mode(),
					err, ruleClock)
			}
		})
	}
}

// AC-host-listener-state-3
func TestAMissingBaselineFileLearnsQuietly(t *testing.T) {
	logs := &lockedLog{}
	dir := t.TempDir()
	if _, ok := baselineStore(baselinePath(dir), logs).Load(); ok {
		t.Fatal("a missing baseline file loaded, want none")
	}
	if logs.buf.Len() != 0 {
		t.Errorf("logs %q for a missing baseline file, want none", logs.buf.String())
	}
}

// AC-host-listener-state-4
func TestARestartDuringLearningKeepsTheFirstStartTime(t *testing.T) {
	dir := t.TempDir()
	logs := &lockedLog{}
	first := storedWatch(t, dir, ruleClock, logs, tcpListener(500, listenerOwnerPath, 80))
	first.detector.CheckListeners()

	restarted := storedWatch(t, dir, ruleClock.Add(10*time.Minute), logs, first.listening.sockets...)
	restarted.open(tcpListener(700, webServer, 4444))
	restarted.clock.now = ruleClock.Add(rules.ListenerLearning)
	restarted.open(tcpListener(700, webServer, 4445))

	if got, want := listenerPorts(restarted.hits.all()), []uint16{4445}; !reflect.DeepEqual(got, want) {
		t.Errorf("hit ports %v, want %v: learning ends 15 minutes after the first read", got, want)
	}
}

// AC-host-listener-state-4
func TestAStartTimeLaterThanTheClockLearnsAgainFromNow(t *testing.T) {
	dir := t.TempDir()
	writeBaseline(t, baselinePath(dir), baselineJSON(t, ruleClock.Add(time.Hour)))
	w := storedWatch(t, dir, ruleClock, &lockedLog{}, tcpListener(500, listenerOwnerPath, 80))
	w.detector.CheckListeners()
	w.clock.now = ruleClock.Add(rules.ListenerLearning)
	w.open(tcpListener(700, webServer, 4444))

	if got, want := listenerPorts(w.hits.all()), []uint16{4444}; !reflect.DeepEqual(got, want) {
		t.Errorf("hit ports %v, want %v: a future start time learns from now", got, want)
	}
	if since := loadBaseline(t, dir).Since; !since.Equal(ruleClock) {
		t.Errorf("baseline since %s, want %s", since, ruleClock)
	}
}

// AC-host-listener-state-5
func TestTurningTheRuleOffRemovesTheBaselineSoItLearnsAgain(t *testing.T) {
	dir := t.TempDir()
	logs := &lockedLog{}
	first := storedWatch(t, dir, ruleClock, logs, tcpListener(500, listenerOwnerPath, 80))
	first.detector.CheckListeners()
	first.clock.now = ruleClock.Add(rules.ListenerLearning)
	first.detector.CheckListeners()
	switches := &rules.Switches{}
	switches.Set([]string{rules.UnexpectedListener})
	first.detector.Switches = switches
	first.detector.CheckListeners()

	if _, err := os.Lstat(baselinePath(dir)); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("baseline file after the rule was turned off: %v, want it removed", err)
	}
	restarted := storedWatch(t, dir, ruleClock.Add(time.Hour), logs, first.listening.sockets...)
	restarted.detector.CheckListeners()
	restarted.open(tcpListener(700, webServer, 4444))
	if got := listenerHits(restarted.hits.all()); len(got) != 0 {
		t.Errorf("hits %+v after turning the rule on, want none while it learns again", got)
	}
}

// AC-host-listener-state-5
func TestARuleOffAtStartRemovesABaselineLeftFromBefore(t *testing.T) {
	dir := t.TempDir()
	writeBaseline(t, baselinePath(dir), baselineJSON(t, ruleClock.Add(-24*time.Hour),
		rules.KnownListener{Executable: listenerOwnerPath, Port: 80}))
	w := storedWatch(t, dir, ruleClock, &lockedLog{}, tcpListener(500, listenerOwnerPath, 80))
	switches := &rules.Switches{}
	switches.Set([]string{rules.UnexpectedListener})
	w.detector.Switches = switches
	w.detector.CheckListeners()

	if _, err := os.Lstat(baselinePath(dir)); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("baseline file with the rule off at start: %v, want it removed", err)
	}
	switches.Set(nil)
	w.open(tcpListener(700, webServer, 4444))
	if got := listenerHits(w.hits.all()); len(got) != 0 {
		t.Errorf("hits %+v right after turning the rule on, want none while it learns", got)
	}
}
