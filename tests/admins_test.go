package tests

import (
	"encoding/json"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/AuditWard/auditward-agent/internal/admins"
	"github.com/AuditWard/auditward-agent/internal/client"
	"github.com/AuditWard/auditward-agent/internal/sensor"
)

const (
	aliceUID   = 1000
	bobUID     = 1001
	deployUID  = 1002
	zabbixUID  = 996
	ldapUID    = 70001
	day        = 24 * time.Hour
	sudoPath   = "/usr/bin/sudo"
	bashPath   = "/usr/bin/bash"
	truePath   = "/usr/bin/true"
	passwdFile = `root:x:0:0:root:/root:/bin/bash
daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin
zabbix:x:996:996::/var/lib/zabbix:/bin/bash
nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin
alice:x:1000:1000:Alice:/home/alice:/bin/bash
bob:x:1001:27:Bob:/home/bob:/usr/bin/zsh
deploy:x:1002:1002::/home/deploy:/bin/sh
backup2:x:1003:1003::/home/backup2:/usr/sbin/nologin
not a line
+::::::
`
	groupFile = `root:x:0:
sudo:x:27:alice,backup2,zabbix,gone
wheel:x:10:alice
docker:x:998:deploy
`
)

type adminWatch struct {
	*admins.Watch
	clock *testClock
	root  string
	pid   uint32
}

type testClock struct{ now time.Time }

func writeAccounts(t *testing.T, root, passwd, group string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(root, "etc"), 0o755); err != nil {
		t.Fatal(err)
	}
	for name, content := range map[string]string{"passwd": passwd, "group": group} {
		if err := os.WriteFile(filepath.Join(root, "etc", name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func adminStore(dir string, logs *lockedLog) *client.AdminFile {
	return &client.AdminFile{Path: filepath.Join(dir, client.AdminHistoryFile), Log: slog.New(slog.NewTextHandler(logs, nil))}
}

// watchAdmins starts a watch at start over root's account files, with its history in dir.
func watchAdmins(t *testing.T, root, dir string, start time.Time, logs *lockedLog) *adminWatch {
	t.Helper()
	clock := &testClock{now: start}
	watch := &admins.Watch{
		Root: root, Now: func() time.Time { return clock.now }, Store: adminStore(dir, logs), Log: quietLog(),
		HostMountNS: func() (uint32, error) { return hostMountNS, nil },
	}
	watch.Start()
	t.Cleanup(watch.Save)
	return &adminWatch{Watch: watch, clock: clock, root: root, pid: 5000}
}

func newAdminWatch(t *testing.T) *adminWatch {
	t.Helper()
	root := t.TempDir()
	writeAccounts(t, root, passwdFile, groupFile)
	return watchAdmins(t, root, t.TempDir(), sensorStart, &lockedLog{})
}

func (w *adminWatch) exec(pid, uid uint32, path, comm string, parents ...uint32) {
	w.Observe(sensor.Event{
		Kind: sensor.KindExec, PID: pid, UID: uid, Path: path, Comm: comm, Parents: append(parents, 1), MountNS: hostMountNS,
	})
}

// tool runs path as uid and answers its pid, with pid+1 and up free for what it starts.
func (w *adminWatch) tool(uid uint32, path string) uint32 {
	w.pid += 10
	w.exec(w.pid, uid, path, filepath.Base(path), 4000)
	return w.pid
}

// sudo runs a program as root for uid, as sudo does without a terminal.
func (w *adminWatch) sudo(uid uint32, path, comm string) uint32 {
	pid := w.tool(uid, sudoPath)
	w.exec(pid+1, 0, path, comm, pid, 4000)
	return pid + 1
}

func (w *adminWatch) counts(t *testing.T) (accounts, used int) {
	t.Helper()
	facts := w.Facts(true)
	if facts == nil || facts.Used == nil {
		t.Fatalf("facts %+v, want both numbers", facts)
	}
	return facts.Accounts, *facts.Used
}

func (w *adminWatch) want(t *testing.T, accounts, used int) {
	t.Helper()
	if gotAccounts, gotUsed := w.counts(t); gotAccounts != accounts || gotUsed != used {
		t.Errorf("%d admin accounts and %d used, want %d and %d", gotAccounts, gotUsed, accounts, used)
	}
}

// AC-server-admins-1
func TestAccountsWithAdminRightsCountOnce(t *testing.T) {
	cases := map[string]struct {
		passwd, group string
		want          int
	}{
		"extra and main group, one account in two groups": {passwdFile, groupFile, 2},
		"another account with uid 0":                      {passwdFile + "toor:x:0:0::/root:/bin/sh\n", groupFile, 3},
		"a uid 0 account without a login shell":           {passwdFile + "toor:x:0:0::/root:/sbin/nologin\n", groupFile, 2},
		"an empty shell is /bin/sh":                       {"eve:x:1005:27::/home/eve:\n", "sudo:x:27:\n", 1},
		"google-sudoers":                                  {passwdFile, "google-sudoers:x:1100:deploy\n", 1},
		"root alone":                                      {"root:x:0:0:root:/root:/bin/bash\n", "wheel:x:10:root\n", 0},
		"two names for one uid":                           {"a:x:1005:5::/:/bin/sh\nb:x:1005:5::/:/bin/sh\n", "wheel:x:10:a,b\n", 1},
	}
	for name, test := range cases {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			writeAccounts(t, root, test.passwd, test.group)
			w := watchAdmins(t, root, t.TempDir(), sensorStart, &lockedLog{})
			if got := w.Facts(true).Accounts; got != test.want {
				t.Errorf("%d admin accounts, want %d", got, test.want)
			}
		})
	}
}

// AC-server-admins-2
func TestStartingAProgramAsRootUsesAdminRights(t *testing.T) {
	cases := map[string]func(w *adminWatch){
		"sudo without a terminal": func(w *adminWatch) { w.sudo(aliceUID, truePath, "true") },
		"sudo on a terminal starts it one process further down": func(w *adminWatch) {
			pid := w.tool(aliceUID, sudoPath)
			w.exec(pid+2, 0, truePath, "true", pid+1, pid, 4000)
		},
		"doas becomes the program": func(w *adminWatch) {
			pid := w.tool(aliceUID, "/usr/bin/doas")
			w.exec(pid, 0, truePath, "true", 4000)
		},
		"pkexec becomes the program": func(w *adminWatch) {
			pid := w.tool(aliceUID, "/usr/bin/pkexec")
			w.exec(pid, 0, truePath, "true", 4000)
		},
		"su with root's password": func(w *adminWatch) {
			pid := w.tool(aliceUID, "/usr/bin/su")
			w.exec(pid+1, 0, bashPath, "bash", pid, 4000)
		},
		"the password check does not hide the program after it": func(w *adminWatch) {
			pid := w.tool(aliceUID, sudoPath)
			w.exec(pid+1, 0, "/usr/sbin/unix_chkpwd", "unix_chkpwd", pid, 4000)
			w.exec(pid+2, 0, truePath, "true", pid, 4000)
		},
	}
	for name, run := range cases {
		t.Run(name, func(t *testing.T) {
			w := newAdminWatch(t)
			run(w)
			w.want(t, 2, 1)
			w.sudo(bobUID, truePath, "true")
			w.sudo(bobUID, truePath, "true")
			w.want(t, 2, 2)
		})
	}
}

// AC-server-admins-2
func TestWhatStartsNoRootProgramForAnAccountIsNoUse(t *testing.T) {
	cases := map[string]func(w *adminWatch){
		"a wrong password": func(w *adminWatch) {
			pid := w.tool(aliceUID, sudoPath)
			w.exec(pid+1, 0, "/usr/sbin/unix_chkpwd", "unix_chkpwd", pid, 4000)
			w.Observe(sensor.Event{Kind: sensor.KindExit, PID: pid})
			w.exec(pid+2, 0, "/usr/sbin/cron", "cron", pid, 1)
		},
		"a program as another user": func(w *adminWatch) {
			pid := w.tool(aliceUID, sudoPath)
			w.exec(pid+1, 65534, truePath, "true", pid, 4000)
		},
		"root's own sudo": func(w *adminWatch) { w.sudo(0, truePath, "true") },
		"a container": func(w *adminWatch) {
			w.Observe(sensor.Event{Kind: sensor.KindExec, PID: 50, UID: aliceUID, Path: sudoPath, MountNS: hostMountNS + 1})
			w.Observe(sensor.Event{Kind: sensor.KindExec, PID: 51, Path: bashPath, Comm: "bash", Parents: []uint32{50, 1}, MountNS: hostMountNS + 1})
		},
		"a service account":                func(w *adminWatch) { w.sudo(zabbixUID, bashPath, "bash") },
		"an account without a login shell": func(w *adminWatch) { w.sudo(1003, bashPath, "bash") },
		"a path too deep to read": func(w *adminWatch) {
			w.Observe(sensor.Event{Kind: sensor.KindExec, PID: 50, UID: aliceUID, Truncated: true, MountNS: hostMountNS})
			w.exec(51, 0, truePath, "true", 50)
		},
	}
	for name, run := range cases {
		t.Run(name, func(t *testing.T) {
			w := newAdminWatch(t)
			run(w)
			w.want(t, 2, 0)
		})
	}
}

// AC-server-admins-3
func TestARootShellMakesAnAccountOutsideTheGroupsAnAdmin(t *testing.T) {
	cases := map[string]func(w *adminWatch){
		"sudo -i":    func(w *adminWatch) { w.sudo(deployUID, bashPath, "bash") },
		"sudo sh -c": func(w *adminWatch) { w.sudo(deployUID, "/usr/bin/dash", "sh") },
		"sudo su then a shell": func(w *adminWatch) {
			su := w.sudo(deployUID, "/usr/bin/su", "su")
			w.exec(su+1, 0, bashPath, "bash", su, su-1, 4000)
		},
	}
	for name, run := range cases {
		t.Run(name, func(t *testing.T) {
			w := newAdminWatch(t)
			run(w)
			w.want(t, 3, 1)
		})
	}
}

// AC-server-admins-3
func TestOneCommandAsRootMakesNoAdmin(t *testing.T) {
	cases := map[string]func(w *adminWatch){
		"a command":                       func(w *adminWatch) { w.sudo(deployUID, "/usr/bin/systemctl", "systemctl") },
		"a script, which runs in a shell": func(w *adminWatch) { w.sudo(deployUID, bashPath, "deploy.sh") },
		"a shell the command starts": func(w *adminWatch) {
			make := w.sudo(deployUID, "/usr/bin/make", "make")
			w.exec(make+1, 0, "/usr/bin/dash", "sh", make, make-1, 4000)
			w.exec(make+3, 0, "/usr/bin/dash", "sh", make+2, make, make-1, 4000)
		},
	}
	for name, run := range cases {
		t.Run(name, func(t *testing.T) {
			w := newAdminWatch(t)
			run(w)
			w.want(t, 2, 0)
		})
	}
}

// AC-server-admins-4
func TestAUseCountsFor90Days(t *testing.T) {
	w := newAdminWatch(t)
	w.sudo(aliceUID, truePath, "true")
	w.sudo(deployUID, bashPath, "bash")
	for range 88 {
		w.clock.now = w.clock.now.Add(day)
		w.Facts(true)
	}
	w.want(t, 3, 2)
	w.clock.now = w.clock.now.Add(2 * day)
	w.want(t, 2, 0)
}

// AC-server-admins-4
func TestARestartKeepsTheUsesAndTheStart(t *testing.T) {
	root, dir := t.TempDir(), t.TempDir()
	writeAccounts(t, root, passwdFile, groupFile)
	first := watchAdmins(t, root, dir, sensorStart, &lockedLog{})
	first.sudo(aliceUID, truePath, "true")
	first.want(t, 2, 1)
	first.Save()

	second := watchAdmins(t, root, dir, sensorStart.Add(day), &lockedLog{})
	second.want(t, 2, 1)
	if got := second.Facts(true).WatchedSeconds; got == nil || *got != int64(day/time.Second) {
		t.Errorf("watched %v seconds, want a day", got)
	}

	late := watchAdmins(t, root, dir, sensorStart.Add(4*day), &lockedLog{})
	late.want(t, 2, 1)
	if got := late.Facts(true).WatchedSeconds; got == nil || *got != 0 {
		t.Errorf("watched %v seconds after three days off, want 0", got)
	}
}

// AC-server-admins-4
func TestAUseIsSavedBeforeTheNextCheckIn(t *testing.T) {
	root, dir := t.TempDir(), t.TempDir()
	writeAccounts(t, root, passwdFile, groupFile)
	watchAdmins(t, root, dir, sensorStart, &lockedLog{}).sudo(aliceUID, "/usr/sbin/reboot", "reboot")

	deadline := time.Now().Add(5 * time.Second)
	for {
		if saved, ok := adminStore(dir, &lockedLog{}).Load(); ok && len(saved.Uses) == 1 && saved.Uses[0].UID == aliceUID {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("the use was not on disk after 5 seconds")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// AC-server-admins-4
func TestTheWatchedTimeStopsAt90Days(t *testing.T) {
	w := newAdminWatch(t)
	for range 100 {
		w.clock.now = w.clock.now.Add(day)
		w.Facts(true)
	}
	if got := *w.Facts(true).WatchedSeconds; got != int64(90*day/time.Second) {
		t.Errorf("watched %d seconds, want 90 days", got)
	}
}

// AC-server-admins-5
func TestADeletedOrReplacedAccountTakesItsUsesWithIt(t *testing.T) {
	for name, listed := range map[string]string{
		"deleted":              strings.Replace(passwdFile, "alice:x:1000:1000:Alice:/home/alice:/bin/bash\n", "", 1),
		"the uid went to carl": strings.Replace(passwdFile, "alice:x:1000", "carl:x:1000", 1),
	} {
		t.Run(name, func(t *testing.T) {
			w := newAdminWatch(t)
			w.sudo(aliceUID, bashPath, "bash")
			w.want(t, 2, 1)
			writeAccounts(t, w.root, listed, groupFile)
			w.want(t, 1, 0)
			if w.Facts(true).Directory {
				t.Error("an account that was deleted reads as one from a directory")
			}
		})
	}
}

// AC-server-admins-6
func TestARootShellFromADirectoryAccountSaysSo(t *testing.T) {
	w := newAdminWatch(t)
	w.sudo(ldapUID, truePath, "true")
	if w.Facts(true).Directory {
		t.Error("one command already says that accounts come from outside")
	}
	w.want(t, 2, 0)
	w.sudo(ldapUID, bashPath, "bash")
	w.want(t, 3, 1)
	if !w.Facts(true).Directory {
		t.Error("the facts do not say that accounts come from outside")
	}
}

// AC-server-admins-7
func TestTheCheckInHoldsNumbersOnly(t *testing.T) {
	w := newAdminWatch(t)
	w.sudo(aliceUID, bashPath, "bash")
	w.clock.now = w.clock.now.Add(time.Hour)
	for sensing, want := range map[bool]string{
		true:  `{"accounts":2,"used":1,"watched_seconds":3600}`,
		false: `{"accounts":2}`,
	} {
		checkin := client.FitCheckin(client.Checkin{}, client.RuntimeFacts{Admins: w.Facts(sensing)})
		got, err := json.Marshal(checkin.Runtime["admins"])
		if err != nil || string(got) != want {
			t.Errorf("sensing %t sends %s (%v), want %s", sensing, got, err, want)
		}
	}
	if fitted := client.FitCheckin(client.Checkin{}, client.RuntimeFacts{}).Runtime; fitted["admins"] != nil {
		t.Errorf("a check-in without facts sends %v", fitted["admins"])
	}
}

// AC-server-admins-7
func TestUnreadableAccountFilesSendNothing(t *testing.T) {
	if facts := watchAdmins(t, t.TempDir(), t.TempDir(), sensorStart, &lockedLog{}).Facts(true); facts != nil {
		t.Errorf("facts %+v without account files, want none", facts)
	}
}

// AC-server-admins-8
func TestAnUnusableHistoryStartsOver(t *testing.T) {
	root := t.TempDir()
	writeAccounts(t, root, passwdFile, groupFile)
	since := sensorStart.Add(-time.Hour).Format(time.RFC3339)
	valid := `{"version":1,"since":"` + since + `","seen":"` + since + `","uses":[]}`
	cases := map[string]func(t *testing.T, path string){
		"damaged": func(t *testing.T, path string) { writeBaseline(t, path, "{") },
		"another version": func(t *testing.T, path string) {
			writeBaseline(t, path, strings.Replace(valid, `1,"since"`, `2,"since"`, 1))
		},
		"no start": func(t *testing.T, path string) { writeBaseline(t, path, `{"version":1,"uses":[]}`) },
		"too large": func(t *testing.T, path string) {
			writeBaseline(t, path, valid+strings.Repeat(" ", client.MaxAdminHistoryBytes))
		},
		"writable by others": func(t *testing.T, path string) {
			writeBaseline(t, path, valid)
			if err := os.Chmod(path, 0o666); err != nil {
				t.Fatal(err)
			}
		},
		"a link": func(t *testing.T, path string) {
			writeBaseline(t, path+".real", valid)
			if err := os.Symlink(path+".real", path); err != nil {
				t.Fatal(err)
			}
		},
	}
	for name, write := range cases {
		t.Run(name, func(t *testing.T) {
			dir, logs := t.TempDir(), &lockedLog{}
			write(t, filepath.Join(dir, client.AdminHistoryFile))
			w := watchAdmins(t, root, dir, sensorStart, logs)
			if got := *w.Facts(true).WatchedSeconds; got != 0 || logs.count(warnLevel) != 1 {
				t.Errorf("watched %d seconds with %d warnings, want a new start and one", got, logs.count(warnLevel))
			}
		})
	}
	t.Run("usable", func(t *testing.T) {
		dir, logs := t.TempDir(), &lockedLog{}
		writeBaseline(t, filepath.Join(dir, client.AdminHistoryFile), valid)
		w := watchAdmins(t, root, dir, sensorStart, logs)
		if got := *w.Facts(true).WatchedSeconds; got != 3600 || logs.count(warnLevel) != 0 {
			t.Errorf("watched %d seconds with %d warnings, want an hour and none", got, logs.count(warnLevel))
		}
	})
}

type countingStore struct{ saved []admins.History }

func (s *countingStore) Load() (admins.History, bool) { return admins.History{}, false }
func (s *countingStore) Save(history admins.History)  { s.saved = append(s.saved, history) }

// AC-server-admins-4
func TestStoppingSavesAUseOnce(t *testing.T) {
	root, store := t.TempDir(), &countingStore{}
	writeAccounts(t, root, passwdFile, groupFile)
	watch := &admins.Watch{
		Root: root, Now: func() time.Time { return sensorStart }, Store: store, Log: quietLog(),
		HostMountNS: func() (uint32, error) { return hostMountNS, nil },
	}
	watch.Start()
	watch.Save()
	(&adminWatch{Watch: watch, pid: 5000}).sudo(aliceUID, truePath, "true")
	watch.Save()
	watch.Save()
	if len(store.saved) != 1 || len(store.saved[0].Uses) != 1 {
		t.Errorf("saved %+v, want the one use once", store.saved)
	}
}

// AC-server-admins-2
func TestLostExitsDoNotStopTheCounting(t *testing.T) {
	w := newAdminWatch(t)
	for range 2 * admins.MaxRunning {
		w.tool(deployUID, sudoPath)
	}
	w.sudo(aliceUID, truePath, "true")
	w.want(t, 2, 1)
}

// AC-server-admins-3
func TestAProgramThatBecomesAnotherIsStillNoShell(t *testing.T) {
	w := newAdminWatch(t)
	script := w.sudo(deployUID, "/usr/bin/env", "deploy.sh")
	w.exec(script, 0, bashPath, "bash", script-1, 4000)
	w.exec(script+1, 0, "/usr/bin/dash", "sh", script, script-1, 4000)
	w.want(t, 2, 0)
}

// AC-server-admins-2
func TestUbuntusClassicSudoIsSudo(t *testing.T) {
	w := newAdminWatch(t)
	pid := w.tool(aliceUID, "/usr/bin/sudo.ws")
	w.exec(pid+1, 0, truePath, "true", pid, 4000)
	w.want(t, 2, 1)
}

// AC-server-admins-5
func TestAnAccountThatLostItsRightsIsNoAdmin(t *testing.T) {
	cases := map[string]struct{ passwd, group string }{
		"left the group":    {passwdFile, strings.Replace(groupFile, ":alice", ":", 2)},
		"lost its shell":    {strings.Replace(passwdFile, "/home/alice:/bin/bash", "/home/alice:/usr/sbin/nologin", 1), groupFile},
		"outside, no shell": {strings.Replace(passwdFile, "/home/deploy:/bin/sh", "/home/deploy:/usr/sbin/nologin", 1), groupFile},
	}
	for name, test := range cases {
		t.Run(name, func(t *testing.T) {
			w := newAdminWatch(t)
			uid, left := uint32(aliceUID), 1
			if name == "outside, no shell" {
				uid, left = deployUID, 2
			}
			w.sudo(uid, bashPath, "bash")
			w.sudo(uid, bashPath, "bash")
			writeAccounts(t, w.root, test.passwd, test.group)
			w.want(t, left, 0)
		})
	}
}

// AC-server-admins-7
func TestASecondRootAccountLeavesOutWhoUsedTheirs(t *testing.T) {
	root := t.TempDir()
	writeAccounts(t, root, passwdFile+"toor:x:0:0::/root:/bin/sh\n", groupFile)
	w := watchAdmins(t, root, t.TempDir(), sensorStart, &lockedLog{})
	w.sudo(aliceUID, truePath, "true")
	if facts := w.Facts(true); facts.Accounts != 3 || facts.Used != nil || facts.WatchedSeconds != nil {
		t.Errorf("facts %+v, want 3 accounts and nothing on their use", facts)
	}
}

// AC-server-admins-4
func TestAClockThatJumpsStartsTheWatchedTimeOver(t *testing.T) {
	root, dir := t.TempDir(), t.TempDir()
	writeAccounts(t, root, passwdFile, groupFile)
	first := watchAdmins(t, root, dir, sensorStart, &lockedLog{})
	first.sudo(aliceUID, truePath, "true")
	first.clock.now = sensorStart.Add(day)
	first.want(t, 2, 1)

	wrong := watchAdmins(t, root, dir, time.Date(1970, 1, 1, 0, 1, 0, 0, time.UTC), &lockedLog{})
	wrong.want(t, 2, 0)
	wrong.clock.now = sensorStart.Add(day + time.Hour)
	wrong.want(t, 2, 1)
	if got := *wrong.Facts(true).WatchedSeconds; got != 0 {
		t.Errorf("watched %d seconds right after the clock was set, want 0", got)
	}
}

type slowStore struct {
	countingStore
	started, finish chan struct{}
}

func (s *slowStore) Save(history admins.History) {
	if len(s.saved) == 0 {
		close(s.started)
		<-s.finish
	}
	s.countingStore.Save(history)
}

// AC-server-admins-4
func TestALaterSaveWaitsForTheOneUnderWay(t *testing.T) {
	root := t.TempDir()
	writeAccounts(t, root, passwdFile, groupFile)
	store := &slowStore{started: make(chan struct{}), finish: make(chan struct{})}
	watch := &admins.Watch{
		Root: root, Now: func() time.Time { return sensorStart }, Store: store, Log: quietLog(),
		HostMountNS: func() (uint32, error) { return hostMountNS, nil },
	}
	watch.Start()
	w := &adminWatch{Watch: watch, pid: 5000}
	w.sudo(aliceUID, truePath, "true")
	<-store.started
	w.sudo(bobUID, truePath, "true")
	last := make(chan struct{})
	go func() {
		defer close(last)
		watch.Save()
	}()
	select {
	case <-last:
		t.Error("the later save did not wait")
	case <-time.After(50 * time.Millisecond):
	}
	close(store.finish)
	<-last
	watch.Save()
	if len(store.saved) != 2 || len(store.saved[1].Uses) != 2 {
		t.Errorf("saved %+v, want alice first and then both", store.saved)
	}
}
