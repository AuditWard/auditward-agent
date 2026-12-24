package tests

import (
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/AuditWard/auditward-agent/internal/rules"
	"github.com/AuditWard/auditward-agent/internal/sensor"
	"github.com/cilium/ebpf"
)

const (
	keysFile     = "/home/deploy/.ssh/authorized_keys"
	shadowFile   = "/etc/shadow"
	teePath      = "/usr/bin/tee"
	writerPID    = 900
	writerParent = 650
	keySecret    = "s3cr3tkeyvalue"
)

func fileWrite(pid uint32, uid uint32, file string, parents ...uint32) sensor.Event {
	return sensor.Event{Kind: sensor.KindFileWrite, PID: pid, UID: uid, File: file, Parents: parents, Comm: "tee"}
}

func credentialHits(hits []rules.Hit) []rules.Hit {
	var found []rules.Hit
	for _, hit := range hits {
		if hit.Rule == rules.CredentialFileWrite {
			found = append(found, hit)
		}
	}
	return found
}

func credentialFiles(hits []rules.Hit) []string {
	var files []string
	for _, hit := range credentialHits(hits) {
		files = append(files, hit.File)
	}
	return files
}

func writerProc(t *testing.T) string {
	return fakeProc(t, map[uint32]procEntry{
		writerPID:    {uid: "1000", cmdline: procArgs(teePath, "-a", keysFile, "--token", keySecret)},
		writerParent: {uid: "1000", exe: shellPath},
		1:            {uid: "0", exe: "/usr/lib/systemd/systemd"},
	})
}

// AC-host-credential-write-1
func TestCredentialFileMatchesShadowSudoersAndSSHKeys(t *testing.T) {
	matched := []string{
		"/etc/shadow", "/etc/gshadow", "/etc/sudoers", "/etc/sudoers.d/90-deploy", keysFile,
		"/root/.ssh/authorized_keys", "/home/deploy/.ssh/authorized_keys2", "/root/.ssh/id_ed25519",
		"/var/lib/git/.ssh/id_rsa", "/alice/.ssh/authorized_keys",
	}
	for _, file := range matched {
		if !rules.CredentialFile(file) {
			t.Errorf("CredentialFile(%q) = false, want true", file)
		}
	}
	missed := []string{
		"/etc/shadow+", "/etc/shadow-", "/etc/passwd-", "/etc/sudoers.tmp", "/etc/sudoers.d/90-deploy.tmp",
		"/etc/sudoers.d/90-deploy~", "/home/deploy/.ssh/known_hosts", "/root/.ssh/id_rsa.pub", "/root/.ssh/config",
		"/tmp/sudoers.d/x", "/tmp/sudoers.d", "/home/deploy/ssh/authorized_keys", "/home/deploy/.sshx", "",
	}
	for _, file := range missed {
		if rules.CredentialFile(file) {
			t.Errorf("CredentialFile(%q) = true, want false", file)
		}
	}
	if rules.CredentialFileWrite != "credential_file_write" || !slices.Contains(rules.Names, rules.CredentialFileWrite) {
		t.Errorf("rule names %v, want credential_file_write among them", rules.Names)
	}
}

// AC-host-credential-write-1
func TestCredentialFileMatchesTheAccountFilesBindMountsAndCredentialFolders(t *testing.T) {
	matched := []string{
		"/etc/passwd", "/etc/group", "/host/etc/shadow", "/var/lib/docker/overlay2/abc/merged/etc/gshadow",
		"/tmp/etc/sudoers", "/host/etc/sudoers.d/90-deploy", "/home/deploy/.ssh", "/.ssh", "/etc/sudoers.d",
		"/host/etc/sudoers.d",
	}
	for _, file := range matched {
		if !rules.CredentialFile(file) {
			t.Errorf("CredentialFile(%q) = false, want true", file)
		}
	}
	for _, file := range []string{"/etc/group-", "/etc/passwd.lock", "/srv/etcx/shadow", "/shadow", "/etc"} {
		if rules.CredentialFile(file) {
			t.Errorf("CredentialFile(%q) = true, want false", file)
		}
	}
}

// AC-host-credential-write-2
func TestAPackageManagerOutsideTheHostMountNamespaceIsNotExcluded(t *testing.T) {
	proc := fakeProc(t, map[uint32]procEntry{
		940: {uid: "0", exe: "/usr/bin/dpkg"},
		941: {uid: "0", exe: "/usr/bin/dpkg"},
		942: {uid: "0", exe: "/usr/sbin/useradd"},
		943: {uid: "0", exe: "/usr/bin/dpkg", mountNS: shellHostNSLink},
		944: {uid: "0", exe: "/usr/sbin/useradd", mountNS: shellHostNSLink},
	})
	detector, hits := newTestDetector(proc)
	detector.HostMountNS = shellHostMountNS
	inContainer := func(event sensor.Event) sensor.Event {
		event.MountNS = shellContainerNS
		return event
	}
	detector.Handle(inContainer(procExec(940, 0, "/usr/bin/dpkg", 1)))
	detector.Handle(inContainer(procExec(941, 0, "/usr/bin/dpkg", 1)))
	detector.Handle(hostExec(942, 0, "/usr/sbin/useradd", 941, 1))
	detector.Handle(hostExec(943, 0, "/usr/bin/dpkg", 1))
	detector.Handle(hostExec(944, 0, "/usr/sbin/useradd", 943, 1))

	detector.Handle(fileWrite(940, 0, "/etc/passwd", 1))
	detector.Handle(fileWrite(942, 0, shadowFile, 941, 1))
	detector.Handle(fileWrite(943, 0, "/etc/group", 1))
	detector.Handle(fileWrite(944, 0, shadowFile, 943, 1))

	if got := hitPIDs(hits.all(), rules.CredentialFileWrite); !reflect.DeepEqual(got, []uint32{940, 942}) {
		t.Errorf("hits for pids %v, want the container's dpkg and the useradd under it", got)
	}
}

// AC-host-credential-write-1
func TestALinkRecordDecodesWithItsLinkFlag(t *testing.T) {
	components, used := walked("/root/.ssh")
	raw := sensor.RawEvent{
		Kind: uint32(sensor.KindFileWrite), Pid: execPID, Uid: execUID, Parents: [8]uint32{812, 1}, MntNs: hostMountNS,
		Flags: sensor.FlagLinked, Comm: comm("ln"), Path: components, PathLen: used,
	}

	got, err := sensor.DecodeEvent(encodeEvent(t, raw))

	if err != nil {
		t.Fatal(err)
	}
	want := sensor.Event{
		Kind: sensor.KindFileWrite, PID: execPID, UID: execUID, Parents: []uint32{812, 1}, Comm: "ln",
		MountNS: hostMountNS, File: "/root/.ssh", Linked: true,
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("decoded %+v, want %+v", got, want)
	}
}

// AC-host-credential-write-1
func TestTheCommittedObjectHoldsTheLinkProgramsAndTheWriteLimit(t *testing.T) {
	spec, err := sensor.ExecSpec()
	if err != nil {
		t.Fatal(err)
	}

	for name, section := range map[string]string{
		sensor.SymlinkProgram: "fentry/security_inode_symlink",
		sensor.LinkProgram:    "fentry/security_inode_link",
	} {
		program, ok := spec.Programs[name]
		if !ok {
			t.Fatalf("no program %s in the object", name)
		}
		if program.Type != ebpf.Tracing || program.SectionName != section {
			t.Errorf("%s is %v in %q, want a tracing program in %q", name, program.Type, program.SectionName, section)
		}
	}
	limit, ok := spec.Maps[sensor.FileWriteLimitMap]
	if !ok || limit.Type != ebpf.LRUHash {
		t.Errorf("write limit map %+v, want an LRU hash", limit)
	}
}

// AC-host-credential-write-1
func TestAWriteToACredentialFileFiresWithTheWriterChainAndFile(t *testing.T) {
	detector, hits := newTestDetector(writerProc(t))
	detector.Handle(procExec(writerPID, 1000, teePath, writerParent, 1))

	detector.Handle(fileWrite(writerPID, 1000, keysFile, writerParent, 1))

	got := credentialHits(hits.all())
	if len(got) != 1 {
		t.Fatalf("hits %+v, want one credential_file_write hit", hits.all())
	}
	want := rules.Hit{
		Rule:       rules.CredentialFileWrite,
		ObservedAt: ruleClock,
		Count:      1,
		Chain: []rules.Step{
			{PID: writerPID, Executable: teePath, User: "deploy"},
			{PID: writerParent, Executable: shellPath, User: "deploy"},
			{PID: 1, Executable: "/usr/lib/systemd/systemd", User: "root"},
		},
		File:        keysFile,
		CommandLine: teePath + " -a " + keysFile + " --token [redacted]",
	}
	if !reflect.DeepEqual(got[0], want) {
		t.Errorf("hit %+v\nwant %+v", got[0], want)
	}
}

// AC-host-credential-write-1
func TestAWriterTheAgentNeverSawRunIsNamedFromProcOrItsCommand(t *testing.T) {
	proc := fakeProc(t, map[uint32]procEntry{
		writerPID: {uid: "0", exe: "/usr/sbin/useradd"},
		1:         {uid: "0", exe: "/usr/lib/systemd/systemd"},
	})
	detector, hits := newTestDetector(proc)

	detector.Handle(fileWrite(writerPID, 0, shadowFile, 1))
	detector.Handle(fileWrite(901, 0, "/etc/gshadow", 1))

	got := credentialHits(hits.all())
	if len(got) != 2 {
		t.Fatalf("hits %+v, want two", hits.all())
	}
	if got[0].Chain[0] != (rules.Step{PID: writerPID, Executable: "/usr/sbin/useradd", User: "root"}) || got[0].File != shadowFile {
		t.Errorf("first hit %+v, want useradd from /proc writing %s", got[0], shadowFile)
	}
	if got[1].Chain[0].Executable != "[tee]" || got[1].File != "/etc/gshadow" {
		t.Errorf("second hit %+v, want the command name in brackets writing /etc/gshadow", got[1])
	}
}

// AC-host-credential-write-1
func TestTheHitSendsTheFileAndOnlyCredentialHitsCarryOne(t *testing.T) {
	detector, hits := newTestDetector(writerProc(t))
	detector.Handle(fileWrite(writerPID, 1000, keysFile, writerParent, 1))

	got := credentialHits(hits.all())
	if len(got) != 1 {
		t.Fatalf("hits %+v, want one", hits.all())
	}
	data, err := json.Marshal(got[0])
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), `"file":"`+keysFile+`"`) {
		t.Errorf("hit JSON %s, want the file", data)
	}
	other, err := json.Marshal(rules.Hit{Rule: rules.ExecFromTemp})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(other), `"file"`) {
		t.Errorf("hit JSON %s carries a file for another rule", other)
	}
}

// AC-host-credential-write-1
func TestWritesToDifferentFilesDoNotMerge(t *testing.T) {
	merger := rules.NewMerger()
	first := rules.Hit{Rule: rules.CredentialFileWrite, ObservedAt: ruleClock, Count: 1, Chain: []rules.Step{{Executable: teePath}}, File: shadowFile}
	second := first
	second.File = "/etc/gshadow"
	again := first

	queued := slices.Concat(merger.Add(first), merger.Add(second), merger.Add(again))

	if files := credentialFiles(queued); !reflect.DeepEqual(files, []string{shadowFile, "/etc/gshadow"}) {
		t.Errorf("queued files %v, want one hit per file", files)
	}
}

// AC-host-credential-write-1
func TestAFileWriteRecordDecodesWithItsFileAndRenameFlag(t *testing.T) {
	components, used := walked(shadowFile)
	raw := sensor.RawEvent{
		Kind: uint32(sensor.KindFileWrite), Pid: execPID, Uid: execUID, Parents: [8]uint32{812, 1}, MntNs: hostMountNS,
		Flags: sensor.FlagRenamed, Comm: comm("useradd"), Path: components, PathLen: used,
	}

	got, err := sensor.DecodeEvent(encodeEvent(t, raw))

	if err != nil {
		t.Fatal(err)
	}
	want := sensor.Event{
		Kind: sensor.KindFileWrite, PID: execPID, UID: execUID, Parents: []uint32{812, 1}, Comm: "useradd",
		MountNS: hostMountNS, File: shadowFile, Renamed: true,
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("decoded %+v, want %+v", got, want)
	}
}

// AC-host-credential-write-1
func TestTheCommittedObjectHoldsTheFileWritePrograms(t *testing.T) {
	spec, err := sensor.ExecSpec()
	if err != nil {
		t.Fatal(err)
	}

	for name, section := range map[string]string{
		sensor.FileOpenProgram: "fentry/security_file_open",
		sensor.RenameProgram:   "fentry/security_inode_rename",
	} {
		program, ok := spec.Programs[name]
		if !ok {
			t.Fatalf("no program %s in the object", name)
		}
		if program.Type != ebpf.Tracing || program.SectionName != section || program.License != "GPL" {
			t.Errorf("%s is %v in %q with license %q, want a GPL tracing program in %q", name, program.Type,
				program.SectionName, program.License, section)
		}
	}
}

// AC-host-credential-write-2
func TestOtherFilesTruncatedPathsAndTheAgentMakeNoCredentialHit(t *testing.T) {
	detector, hits := newTestDetector(writerProc(t))

	detector.Handle(fileWrite(writerPID, 1000, "/home/deploy/.ssh/known_hosts", writerParent))
	detector.Handle(fileWrite(writerPID, 1000, "/etc/shadow+", writerParent))
	detector.Handle(fileWrite(writerPID, 1000, "/etc/sudoers.d/x.tmp", writerParent))
	truncated := fileWrite(writerPID, 1000, "", writerParent)
	truncated.Truncated = true
	detector.Handle(truncated)
	detector.Handle(fileWrite(agentPID, 0, shadowFile, 1))
	detector.Handle(fileWrite(902, 0, shadowFile, agentPID, 1))

	if got := credentialHits(hits.all()); len(got) != 0 {
		t.Errorf("hits %+v, want none", got)
	}
}

// AC-host-credential-write-2
func TestRootPackageManagersAndTheirChildrenAreExcluded(t *testing.T) {
	proc := fakeProc(t, map[uint32]procEntry{
		910: {uid: "0", exe: "/usr/bin/dpkg"},
		911: {uid: "0", cmdline: procArgs("/usr/bin/python3", "/usr/bin/dnf", "install", "x")},
		920: {uid: "1000", exe: "/usr/bin/dpkg"},
	})
	detector, hits := newTestDetector(proc)
	detector.HostMountNS = shellHostMountNS
	detector.Handle(hostExec(910, 0, "/usr/bin/dpkg", 1))
	detector.Handle(hostExec(911, 0, "/usr/bin/python3", 1))
	detector.Handle(hostExec(912, 0, "/usr/sbin/useradd", 910, 1))
	detector.Handle(hostExec(920, 1000, "/usr/bin/dpkg", 1))

	detector.Handle(fileWrite(910, 0, "/etc/sudoers", 1))
	detector.Handle(fileWrite(911, 0, shadowFile, 1))
	detector.Handle(fileWrite(912, 0, shadowFile, 910, 1))
	detector.Handle(fileWrite(920, 1000, keysFile, 1))

	if got := hitPIDs(hits.all(), rules.CredentialFileWrite); !reflect.DeepEqual(got, []uint32{920}) {
		t.Errorf("hits for pids %v, want only the dpkg run by a user", got)
	}
}

// AC-host-credential-write-3
func TestAnExceptionForTheWriterSkipsItOnlyInTheHostMountNamespace(t *testing.T) {
	detector, hits, _ := exceptedDetector(writerProc(t), rules.Exception{Rule: rules.CredentialFileWrite, Path: teePath})
	detector.Handle(hostExec(writerPID, 1000, teePath, writerParent))
	container := procExec(930, 0, teePath, 1)
	container.MountNS = shellHostNS + 1
	detector.Handle(container)
	detector.Handle(hostExec(931, 0, "/usr/bin/cp", 1))

	detector.Handle(fileWrite(writerPID, 1000, keysFile, writerParent))
	detector.Handle(fileWrite(930, 0, shadowFile, 1))
	detector.Handle(fileWrite(931, 0, shadowFile, 1))

	if got := hitPIDs(hits.all(), rules.CredentialFileWrite); !reflect.DeepEqual(got, []uint32{930, 931}) {
		t.Errorf("hits for pids %v, want the container's tee and cp", got)
	}
	if changed, ignored := (&rules.Switches{}).Except([]rules.Exception{
		{Rule: rules.CredentialFileWrite, Path: teePath},
		{Rule: rules.CredentialFileWrite, Parent: shellPath, Path: teePath},
	}); !changed || ignored != 1 {
		t.Errorf("Except answered %v and %d ignored, want the entry with a parent ignored", changed, ignored)
	}
}

// AC-host-credential-write-3
func TestTheRuleTurnedOffSendsNothing(t *testing.T) {
	detector, hits := newTestDetector(writerProc(t))
	switches := &rules.Switches{}
	switches.Set([]string{rules.CredentialFileWrite})
	detector.Switches = switches

	detector.Handle(fileWrite(writerPID, 1000, keysFile, writerParent))

	if got := credentialHits(hits.all()); len(got) != 0 {
		t.Errorf("hits %+v with the rule off", got)
	}
	switches.Set(nil)
	detector.Handle(fileWrite(writerPID, 1000, keysFile, writerParent))
	if got := credentialHits(hits.all()); len(got) != 1 {
		t.Errorf("hits %+v with the rule back on, want one", got)
	}
}
