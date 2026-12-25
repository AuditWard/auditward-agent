package tests

import (
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

const (
	postRemoveScript = "../packaging/scripts/postremove.sh"
	preRemoveScript  = "../packaging/scripts/preremove.sh"
	configDir        = "/etc/auditward-agent"
	stateDir         = "/var/lib/auditward-agent"
	credentialPath   = stateDir + "/credential"
	enabledLink      = "/etc/systemd/system/multi-user.target.wants/auditward-agent.service"
	uninstallFlag    = "--uninstall"
	removeInApp      = "remove it there too"
	aptPurge         = "sudo apt purge auditward-agent"
	dnfRemove        = "sudo dnf remove auditward-agent"
	exitUsage        = 2
	exitPackaged     = 3
)

// newStubs writes one stub per name that logs its call and then runs the given shell line. It returns their folder
// and a reader of the log.
func newStubs(t *testing.T, stubs map[string]string) (string, func() []string) {
	t.Helper()
	dir := t.TempDir()
	log := filepath.Join(t.TempDir(), "calls")
	for name, body := range stubs {
		script := "#!/bin/sh\nprintf '%s\\n' \"" + name + " $*\" >>'" + log + "'\n" + body + "\n"
		if err := os.WriteFile(filepath.Join(dir, name), []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return dir, func() []string {
		data, err := os.ReadFile(log)
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		if err != nil {
			t.Fatal(err)
		}
		return strings.Split(strings.TrimSpace(string(data)), "\n")
	}
}

// noPackages answers as a server where neither package manager knows the agent and the agent's user exists.
func noPackages() map[string]string {
	return map[string]string{
		"dpkg-query": "exit 1",
		"rpm":        "exit 1",
		"id":         "echo 0",
		"getent":     "exit 2",
		"curl":       "exit 7",
	}
}

func writeAgentFiles(t *testing.T, root string) {
	t.Helper()
	for _, path := range []string{binPath, installedUnit, tokenPath, envPath, credentialPath, "/etc/hosts", "/var/lib/other/file"} {
		full := filepath.Join(root, path)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		writeFile(t, full, path)
	}
	link := filepath.Join(root, enabledLink)
	if err := os.MkdirAll(filepath.Dir(link), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(installedUnit, link); err != nil {
		t.Fatal(err)
	}
}

func exists(t *testing.T, path string) bool {
	t.Helper()
	_, err := os.Lstat(path)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		t.Fatal(err)
	}
	return err == nil
}

func assertAgentFiles(t *testing.T, run installRun, want bool) {
	t.Helper()
	for _, path := range []string{binPath, installedUnit, enabledLink, configDir, stateDir} {
		if got := exists(t, filepath.Join(run.root, path)); got != want {
			t.Errorf("%s exists: %v, want %v\n%s", path, got, want, run.output)
		}
	}
	for _, path := range []string{"/etc/hosts", "/var/lib/other/file"} {
		if !exists(t, filepath.Join(run.root, path)) {
			t.Errorf("%s is gone, and it is not the agent's", path)
		}
	}
}

// dryUninstall runs the uninstall under a fake root: files there are really removed, commands that need root printed.
func dryUninstall(t *testing.T, root string, stubs map[string]string, args ...string) (installRun, []string) {
	t.Helper()
	dir, calls := newStubs(t, stubs)
	env := map[string]string{"PATH": dir + ":" + os.Getenv("PATH")}
	cmd := installCommand(t, root, env, "/bin/sh", append([]string{installScript}, args...)...)
	out, err := cmd.CombinedOutput()
	return installRun{root: root, output: string(out), status: exitStatus(t, err)}, calls()
}

// stubbedUninstall runs the script as a real run, not a dry one. Its PATH holds the stubs alone, so it can reach no
// command that changes this machine.
func stubbedUninstall(t *testing.T, stubs map[string]string, args ...string) (installRun, []string) {
	t.Helper()
	dir, calls := newStubs(t, stubs)
	cmd := exec.Command("/bin/sh", append([]string{installScript}, args...)...)
	cmd.Env = []string{"PATH=" + dir, "AUDITWARD_ROOT=/elsewhere"}
	out, err := cmd.CombinedOutput()
	return installRun{output: string(out), status: exitStatus(t, err)}, calls()
}

func realStubs() map[string]string {
	stubs := noPackages()
	for _, name := range []string{"systemctl", "rm", "userdel", "groupdel"} {
		stubs[name] = "exit 0"
	}
	return stubs
}

func changes(calls []string) []string {
	return slices.DeleteFunc(slices.Clone(calls), func(call string) bool {
		name, _, _ := strings.Cut(call, " ")
		return !slices.Contains([]string{"rm", "userdel", "groupdel", "curl"}, name)
	})
}

// AC-agent-uninstall-1
func TestUninstallRemovesWhatTheScriptInstalled(t *testing.T) {
	root := t.TempDir()
	writeAgentFiles(t, root)

	run, calls := dryUninstall(t, root, noPackages(), uninstallFlag)

	if run.status != 0 {
		t.Fatalf("exited %d\n%s", run.status, run.output)
	}
	assertAgentFiles(t, run, false)
	want := []string{
		"systemctl stop auditward-agent.service",
		"systemctl disable auditward-agent.service",
		"systemctl daemon-reload",
		"userdel " + agentUser,
	}
	if got := runLines(run.output); !slices.Equal(got, want) {
		t.Errorf("commands %q, want %q", got, want)
	}
	lines := strings.Split(strings.TrimSpace(run.output), "\n")
	if last := lines[len(lines)-1]; !strings.Contains(last, removeInApp) {
		t.Errorf("the last line does not say the host is still in AuditWard: %q", last)
	}
	if lineIndex(calls, "curl") >= 0 {
		t.Errorf("the uninstall used the network: %q", calls)
	}
}

// AC-agent-uninstall-1
func TestUninstallTouchesOnlyFixedPathsOutsideADryRun(t *testing.T) {
	stubs := realStubs()
	stubs["getent"] = "exit 0"

	run, calls := stubbedUninstall(t, stubs, uninstallFlag)

	if run.status != 0 {
		t.Fatalf("exited %d\n%s", run.status, run.output)
	}
	want := []string{
		"rm -f -- " + enabledLink + " " + installedUnit + " " + binPath,
		"rm -rf -- " + configDir + " " + stateDir,
		"userdel " + agentUser,
		"groupdel " + agentUser,
	}
	if got := changes(calls); !slices.Equal(got, want) {
		t.Errorf("changed %q, want %q", got, want)
	}
	stop, removal := lineIndex(calls, "systemctl stop"), lineIndex(calls, "rm ")
	if stop < 0 || stop > removal {
		t.Errorf("the service is not stopped before its files go: %q", calls)
	}
}

// AC-agent-uninstall-2
func TestUninstallFinishesWhenPartsAreMissing(t *testing.T) {
	stubs := noPackages()
	stubs["id"] = "exit 1"
	for _, missing := range []string{binPath, installedUnit, configDir, stateDir, "/etc", "/var"} {
		t.Run(missing, func(t *testing.T) {
			root := t.TempDir()
			writeAgentFiles(t, root)
			if err := os.RemoveAll(filepath.Join(root, missing)); err != nil {
				t.Fatal(err)
			}

			for range 2 {
				run, _ := dryUninstall(t, root, stubs, uninstallFlag)

				if run.status != 0 || !strings.Contains(run.output, removeInApp) {
					t.Fatalf("exited %d\n%s", run.status, run.output)
				}
				for _, path := range []string{binPath, installedUnit, enabledLink, configDir, stateDir} {
					if exists(t, filepath.Join(root, path)) {
						t.Errorf("%s is still there", path)
					}
				}
				if lineIndex(runLines(run.output), "userdel") >= 0 {
					t.Errorf("removes a user that does not exist:\n%s", run.output)
				}
			}
		})
	}
}

// AC-agent-uninstall-2
func TestUninstallGoesOnWithoutAServiceToStop(t *testing.T) {
	cases := map[string]string{
		"unknown unit":       `case "$1" in stop) exit 5 ;; disable) exit 1 ;; esac`,
		"systemd not in use": `case "$1" in is-system-running) echo offline ;; esac; exit 1`,
		"no systemctl":       "",
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			stubs := realStubs()
			stubs["systemctl"] = body
			if body == "" {
				delete(stubs, "systemctl")
			}

			run, calls := stubbedUninstall(t, stubs, uninstallFlag)

			if run.status != 0 {
				t.Fatalf("exited %d\n%s", run.status, run.output)
			}
			if lineIndex(calls, "rm -rf -- "+configDir) < 0 || lineIndex(calls, "userdel") < 0 {
				t.Errorf("left parts behind: %q", calls)
			}
		})
	}
}

// AC-agent-uninstall-2
func TestInstallWorksAgainAfterAnUninstall(t *testing.T) {
	key := newReleaseKey(t)
	rel := newRelease(t, key)
	env := installEnv(t, serveRelease(t, rel), key)
	first := runInstall(t, env, "")
	if first.status != 0 {
		t.Fatalf("install.sh exited %d\n%s", first.status, first.output)
	}
	if removal, _ := dryUninstall(t, first.root, noPackages(), uninstallFlag); removal.status != 0 || exists(t, filepath.Join(first.root, configDir)) {
		t.Fatalf("the uninstall exited %d\n%s", removal.status, removal.output)
	}

	out, err := installCommand(t, first.root, env, "/bin/sh", installScript).CombinedOutput()

	again := installRun{root: first.root, output: string(out), status: exitStatus(t, err)}
	if again.status != 0 {
		t.Fatalf("installing again exited %d\n%s", again.status, again.output)
	}
	if binary, _ := readInstalled(t, again, binPath); binary != rel.binary {
		t.Errorf("binary %q", binary)
	}
	if token, mode := readInstalled(t, again, tokenPath); token != testToken+"\n" || mode != 0o600 {
		t.Errorf("token file mode %o, holds the token: %v", mode, token == testToken+"\n")
	}
}

// AC-agent-uninstall-3
func TestUninstallRemovesLinksAndNotWhatTheyPointTo(t *testing.T) {
	root, outside := t.TempDir(), t.TempDir()
	writeAgentFiles(t, root)
	kept := filepath.Join(outside, "kept")
	writeFile(t, kept, "kept")
	if err := os.RemoveAll(filepath.Join(root, configDir)); err != nil {
		t.Fatal(err)
	}
	for _, link := range []string{configDir, stateDir + "/link"} {
		if err := os.Symlink(outside, filepath.Join(root, link)); err != nil {
			t.Fatal(err)
		}
	}

	run, _ := dryUninstall(t, root, noPackages(), uninstallFlag)

	if run.status != 0 {
		t.Fatalf("exited %d\n%s", run.status, run.output)
	}
	assertAgentFiles(t, run, false)
	if !exists(t, kept) {
		t.Error("the uninstall followed a link out of the agent's folders")
	}
}

// AC-agent-uninstall-4
func TestUninstallRemovesNothingWhenItCannotFinish(t *testing.T) {
	cases := []struct {
		name, stub, body, message string
	}{
		{"not root", "id", "echo 1000", "as root"},
		{"service still running", "systemctl", `case "$1" in stop) exit 1 ;; esac`, "did not stop"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			stubs := realStubs()
			stubs[tc.stub] = tc.body

			run, calls := stubbedUninstall(t, stubs, uninstallFlag)

			if run.status != 1 || !strings.Contains(run.output, tc.message) {
				t.Errorf("exited %d, want 1 and %q\n%s", run.status, tc.message, run.output)
			}
			if got := changes(calls); len(got) != 0 {
				t.Errorf("changed %q", got)
			}
		})
	}
}

// AC-agent-uninstall-4
func TestADryRunOfTheUninstallNeedsAFakeRoot(t *testing.T) {
	stubs := realStubs()
	dir, calls := newStubs(t, stubs)
	cmd := exec.Command("/bin/sh", installScript, uninstallFlag)
	cmd.Env = []string{"PATH=" + dir, "AUDITWARD_DRY_RUN=1"}

	out, err := cmd.CombinedOutput()

	if status := exitStatus(t, err); status != 1 || !strings.Contains(string(out), "AUDITWARD_ROOT") {
		t.Errorf("exited %d, want 1\n%s", status, out)
	}
	if got := changes(calls()); len(got) != 0 {
		t.Errorf("changed %q", got)
	}
}

// AC-agent-uninstall-4
func TestTheScriptRefusesUnknownArguments(t *testing.T) {
	for _, args := range [][]string{{testToken}, {""}, {"--remove"}, {uninstallFlag, "/srv"}, {uninstallFlag, uninstallFlag}} {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			root := t.TempDir()
			writeAgentFiles(t, root)

			run, _ := dryUninstall(t, root, noPackages(), args...)

			if run.status != exitUsage || !strings.Contains(run.output, uninstallFlag) {
				t.Errorf("exited %d, want %d and the usage\n%s", run.status, exitUsage, run.output)
			}
			assertNoSecrets(t, run.output)
			assertAgentFiles(t, run, true)
		})
	}
}

// AC-agent-uninstall-5
func TestUninstallLeavesAPackagedAgentToItsPackageManager(t *testing.T) {
	cases := []struct {
		name, stub, body, command string
	}{
		{"deb", "dpkg-query", "printf installed", aptPurge},
		{"half-installed deb", "dpkg-query", "printf half-configured", aptPurge},
		{"rpm", "rpm", "exit 0", dnfRemove},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			writeAgentFiles(t, root)
			stubs := noPackages()
			stubs[tc.stub] = tc.body

			run, _ := dryUninstall(t, root, stubs, uninstallFlag)

			if run.status != exitPackaged || !strings.Contains(run.output, tc.command) {
				t.Errorf("exited %d, want %d and %q\n%s", run.status, exitPackaged, tc.command, run.output)
			}
			if lines := runLines(run.output); len(lines) != 0 {
				t.Errorf("ran %q", lines)
			}
			assertAgentFiles(t, run, true)
		})
	}
}

// AC-agent-uninstall-5
func TestUninstallWorksAfterADebWasRemovedButNotPurged(t *testing.T) {
	for _, state := range []string{"config-files", "not-installed"} {
		t.Run(state, func(t *testing.T) {
			root := t.TempDir()
			writeAgentFiles(t, root)
			stubs := noPackages()
			stubs["dpkg-query"] = "printf " + state

			run, _ := dryUninstall(t, root, stubs, uninstallFlag)

			if run.status != 0 {
				t.Fatalf("exited %d\n%s", run.status, run.output)
			}
			assertAgentFiles(t, run, false)
		})
	}
}

// runPackageScript runs a copy of a package script whose fixed paths point into root.
func runPackageScript(t *testing.T, script, root, arg string) {
	t.Helper()
	data, err := os.ReadFile(script)
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	for _, path := range []string{configDir, stateDir, binPath} {
		text = strings.ReplaceAll(text, path, filepath.Join(root, path))
	}
	copied := filepath.Join(t.TempDir(), "script.sh")
	writeFile(t, copied, text)
	dir, _ := newStubs(t, map[string]string{"systemctl": "exit 0"})
	cmd := exec.Command("/bin/sh", copied, arg)
	cmd.Env = []string{"PATH=" + dir + ":" + os.Getenv("PATH")}
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%s %s: %v\n%s", script, arg, err, out)
	}
}

// AC-agent-uninstall-6
func TestOnlyAPurgeRemovesThePackagedAgentsCredential(t *testing.T) {
	cases := []struct {
		name, script, arg string
		scriptInstall     bool
		kept              bool
	}{
		{"deb purge", postRemoveScript, "purge", false, false},
		{"deb purge beside a script install", postRemoveScript, "purge", true, true},
		{"deb remove", postRemoveScript, "remove", false, true},
		{"deb upgrade", postRemoveScript, "upgrade", false, true},
		{"deb failed upgrade", postRemoveScript, "failed-upgrade", false, true},
		{"deb aborted install", postRemoveScript, "abort-install", false, true},
		{"rpm removal", postRemoveScript, "0", false, true},
		{"rpm upgrade", postRemoveScript, "1", false, true},
		{"deb upgrade, before", preRemoveScript, "upgrade", false, true},
		{"deb remove, before", preRemoveScript, "remove", false, true},
		{"rpm upgrade, before", preRemoveScript, "1", false, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			writeAgentFiles(t, root)
			if !tc.scriptInstall {
				if err := os.Remove(filepath.Join(root, binPath)); err != nil {
					t.Fatal(err)
				}
			}

			runPackageScript(t, tc.script, root, tc.arg)

			for _, path := range []string{tokenPath, credentialPath, configDir, stateDir} {
				if got := exists(t, filepath.Join(root, path)); got != tc.kept {
					t.Errorf("%s exists: %v, want %v", path, got, tc.kept)
				}
			}
		})
	}
}
