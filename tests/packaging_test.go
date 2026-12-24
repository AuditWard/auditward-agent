package tests

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"github.com/AuditWard/auditward-agent/internal/client"
)

const (
	unitPath       = "../packaging/auditward-agent.service"
	installScript  = "../packaging/install.sh"
	agentUser      = "auditward-agent"
	binPath        = "/usr/local/bin/auditward-agent"
	tokenPath      = "/etc/auditward-agent/enrollment-token"
	envPath        = "/etc/auditward-agent/environment"
	installedUnit  = "/etc/systemd/system/auditward-agent.service"
	fakeBinary     = "#!/bin/sh\necho test agent\n"
	releaseVersion = "1.4.2"
	// CAP_BPF loads programs and maps; CAP_PERFMON lets tracing programs read kernel memory (kernel 5.8 and later).
	sensorCapabilities = "CAP_BPF CAP_PERFMON"
)

func unitDirectives(t *testing.T) map[string][]string {
	t.Helper()
	file, err := os.Open(unitPath)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	directives := map[string][]string{}
	section := ""
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		switch {
		case line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";"):
		case strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]"):
			section = strings.Trim(line, "[]")
		default:
			key, value, ok := strings.Cut(line, "=")
			if !ok {
				t.Fatalf("unit line %q is not key=value", line)
			}
			name := section + "." + strings.TrimSpace(key)
			directives[name] = append(directives[name], strings.TrimSpace(value))
		}
	}
	if err := scanner.Err(); err != nil {
		t.Fatal(err)
	}
	return directives
}

// AC-agent-install-unit-4
func TestTheUnitRunsUnprivilegedAndStopsRestartingOnStatusThree(t *testing.T) {
	unit := unitDirectives(t)
	want := map[string]string{
		"Service.User":                     agentUser,
		"Service.Group":                    agentUser,
		"Service.ExecStart":                binPath,
		"Service.CapabilityBoundingSet":    sensorCapabilities,
		"Service.AmbientCapabilities":      sensorCapabilities,
		"Service.NoNewPrivileges":          "yes",
		"Service.ProtectSystem":            "strict",
		"Service.ProtectHome":              "yes",
		"Service.StateDirectory":           "auditward-agent",
		"Service.StateDirectoryMode":       "0700",
		"Service.EnvironmentFile":          "-" + envPath,
		"Service.Restart":                  "on-failure",
		"Service.RestartPreventExitStatus": strconv.Itoa(client.ExitRefused),
	}
	for name, value := range want {
		got := unit[name]
		if len(got) != 1 || got[0] != value {
			t.Errorf("%s = %q, want exactly %q", name, got, value)
		}
	}
	if client.ExitRefused != 3 {
		t.Errorf("the refused exit status is %d, want 3", client.ExitRefused)
	}
	if client.DefaultStateDir != "/var/lib/"+unit["Service.StateDirectory"][0] {
		t.Errorf("the agent keeps its state in %s, not in the unit's state directory", client.DefaultStateDir)
	}
	if client.DefaultTokenFile != tokenPath {
		t.Errorf("the agent reads its token from %s, not where install.sh writes it", client.DefaultTokenFile)
	}
}

// AC-ebpf-exec-sensor-5
func TestTheUnitLetsTheAgentLoadEBPFAndNothingMore(t *testing.T) {
	unit := unitDirectives(t)

	if got := unit["Service.SystemCallFilter"]; !slices.Equal(got, []string{"@system-service", "bpf"}) {
		t.Errorf("SystemCallFilter=%q, want @system-service and bpf", got)
	}
	if got := unit["Service.LimitMEMLOCK"]; !slices.Equal(got, []string{"infinity"}) {
		t.Errorf("LimitMEMLOCK=%q, want infinity", got)
	}
	for _, name := range []string{"Service.CapabilityBoundingSet", "Service.AmbientCapabilities"} {
		if got := unit[name]; !slices.Equal(got, []string{sensorCapabilities}) {
			t.Errorf("%s=%q, want only %s", name, got, sensorCapabilities)
		}
	}
	if got := unit["Service.User"]; !slices.Equal(got, []string{agentUser}) {
		t.Errorf("User=%q, want %s", got, agentUser)
	}
}

func goTool() string {
	return filepath.Join(runtime.GOROOT(), "bin", "go")
}

func writeCA(t *testing.T, srv *httptest.Server) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "ca.pem")
	data := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

// AC-agent-install-unit-5
func TestTheAgentProcessExitsThreeWhenItsCredentialIsRefused(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "auditward-agent")
	build := exec.Command(goTool(), "build", "-o", bin, "./cmd/auditward-agent")
	build.Dir = ".."
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("building the agent: %v\n%s", err, out)
	}
	var mu sync.Mutex
	var paths []string
	api := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		paths = append(paths, r.URL.Path)
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = io.WriteString(w, unknownCred)
	}))
	t.Cleanup(api.Close)
	state := filepath.Join(t.TempDir(), "state")
	if err := client.PrepareStateDir(state); err != nil {
		t.Fatal(err)
	}
	if err := client.SaveCredential(state, testCredential); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	agent := exec.CommandContext(ctx, bin, "-api", api.URL, "-state-dir", state,
		"-token-file", filepath.Join(t.TempDir(), "missing-token"))
	agent.Env = []string{"PATH=/usr/bin:/bin", "HOME=" + t.TempDir(), "SSL_CERT_FILE=" + writeCA(t, api)}

	out, err := agent.CombinedOutput()

	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 3 {
		t.Fatalf("the agent ended with %v, want exit status 3\n%s", err, out)
	}
	mu.Lock()
	defer mu.Unlock()
	// The sensor sees every exec on the host, so a test binary run from /tmp can make a hit that the detections
	// sender posts beside the check-in, which the agent may do before its first check-in answers.
	checkins := 0
	for _, path := range paths {
		switch path {
		case client.CheckinPath:
			checkins++
		case client.DetectionsPath:
		default:
			t.Errorf("the agent called %s, want only the check-in and detection hits", path)
		}
	}
	if checkins != 1 {
		t.Errorf("the agent called %v, want one check-in", paths)
	}
	assertNoSecrets(t, string(out))
}

func gpg(t *testing.T, home string, args ...string) []byte {
	t.Helper()
	full := append([]string{"--homedir", home, "--batch", "--yes", "--pinentry-mode", "loopback", "--passphrase", ""}, args...)
	cmd := exec.Command("gpg", full...)
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + home}
	var stderr strings.Builder
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("gpg %v: %v\n%s", args, err, stderr.String())
	}
	return out
}

type releaseKey struct {
	home   string
	public string
}

// The GnuPG home is kept short, because gpg-agent's socket path has a length limit.
func newReleaseKey(t *testing.T) releaseKey {
	t.Helper()
	home, err := os.MkdirTemp("", "awgpg")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(home, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = exec.Command("gpgconf", "--homedir", home, "--kill", "gpg-agent").Run()
		_ = os.RemoveAll(home)
	})
	gpg(t, home, "--quick-gen-key", "Release test <release@example.test>", "ed25519", "sign", "never")
	return releaseKey{home: home, public: base64.StdEncoding.EncodeToString(gpg(t, home, "--export"))}
}

func (k releaseKey) sign(t *testing.T, path string) {
	t.Helper()
	gpg(t, k.home, "--detach-sign", "--output", path+".sig", path)
}

type release struct {
	dir    string
	binary string
	unit   []byte
}

func binaryName() string {
	return "auditward-agent-linux-" + runtime.GOARCH
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func newRelease(t *testing.T, key releaseKey) release {
	t.Helper()
	return newReleaseAt(t, key, releaseVersion)
}

func newReleaseAt(t *testing.T, key releaseKey, version string) release {
	t.Helper()
	unit, err := os.ReadFile(unitPath)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, binaryName()), fakeBinary)
	writeFile(t, filepath.Join(dir, "auditward-agent.service"), string(unit))
	other := "auditward-agent-linux-riscv64"
	sums := fmt.Sprintf("version %s\n%s  %s\n%s  %s\n%s  %s\n", version,
		sha256Hex([]byte("another architecture")), other,
		sha256Hex([]byte(fakeBinary)), binaryName(),
		sha256Hex(unit), "auditward-agent.service")
	writeFile(t, filepath.Join(dir, "SHA256SUMS"), sums)
	key.sign(t, filepath.Join(dir, "SHA256SUMS"))
	return release{dir: dir, binary: fakeBinary, unit: unit}
}

func serveRelease(t *testing.T, r release) string {
	t.Helper()
	srv := httptest.NewServer(http.FileServer(http.Dir(r.dir)))
	t.Cleanup(srv.Close)
	return srv.URL
}

func writeTokenFile(t *testing.T, content string, mode fs.FileMode) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "enrollment-token")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
	return path
}

// installEnv is a dry run against a plain-http test server, which the script allows only with its test switch.
func installEnv(t *testing.T, base string, key releaseKey) map[string]string {
	t.Helper()
	return map[string]string{
		"AUDITWARD_DOWNLOAD_BASE":   base,
		"AUDITWARD_SIGNING_KEY":     key.public,
		"AUDITWARD_AGENT_VERSION":   releaseVersion,
		"AUDITWARD_TEST_ALLOW_HTTP": "1",
		"AUDITWARD_TOKEN_FILE":      writeTokenFile(t, testToken+"\n", 0o600),
	}
}

type installRun struct {
	root   string
	output string
	status int
}

func installCommand(t *testing.T, root string, env map[string]string, name string, args ...string) *exec.Cmd {
	t.Helper()
	cmd := exec.Command(name, args...)
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + t.TempDir(), "AUDITWARD_DRY_RUN=1", "AUDITWARD_ROOT=" + root}
	for key, value := range env {
		cmd.Env = append(cmd.Env, key+"="+value)
	}
	return cmd
}

func exitStatus(t *testing.T, err error) int {
	t.Helper()
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		return exit.ExitCode()
	}
	if err != nil {
		t.Fatal(err)
	}
	return 0
}

func runInstall(t *testing.T, env map[string]string, stdin string) installRun {
	t.Helper()
	root := t.TempDir()
	cmd := installCommand(t, root, env, "/bin/sh", installScript)
	cmd.Stdin = strings.NewReader(stdin)
	out, err := cmd.CombinedOutput()
	return installRun{root: root, output: string(out), status: exitStatus(t, err)}
}

func readInstalled(t *testing.T, run installRun, path string) (string, fs.FileMode) {
	t.Helper()
	full := filepath.Join(run.root, path)
	data, err := os.ReadFile(full)
	if err != nil {
		t.Fatalf("%s was not installed: %v\n%s", path, err, run.output)
	}
	info, err := os.Stat(full)
	if err != nil {
		t.Fatal(err)
	}
	return string(data), info.Mode().Perm()
}

func runLines(output string) []string {
	var lines []string
	for _, line := range strings.Split(output, "\n") {
		if command, ok := strings.CutPrefix(strings.TrimRight(line, "\r"), "would run: "); ok {
			lines = append(lines, command)
		}
	}
	return lines
}

func lineIndex(lines []string, prefix string) int {
	for i, line := range lines {
		if strings.HasPrefix(line, prefix) {
			return i
		}
	}
	return -1
}

func assertNothingInstalled(t *testing.T, run installRun) {
	t.Helper()
	if lines := runLines(run.output); len(lines) != 0 {
		t.Errorf("ran %q before refusing", lines)
	}
	for _, path := range []string{binPath, installedUnit, tokenPath, envPath} {
		if _, err := os.Stat(filepath.Join(run.root, path)); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("%s exists after a refusal: %v", path, err)
		}
	}
}

// AC-agent-install-unit-6
func TestInstallScriptStartsWithSetEu(t *testing.T) {
	data, err := os.ReadFile(installScript)
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if line != "set -eu" {
			t.Errorf("the first command is %q, want set -eu", line)
		}
		return
	}
	t.Error("install.sh holds no command")
}

// AC-agent-install-unit-6
func TestInstallScriptInstallsTheVerifiedRelease(t *testing.T) {
	key := newReleaseKey(t)
	rel := newRelease(t, key)

	run := runInstall(t, installEnv(t, serveRelease(t, rel), key), "")

	if run.status != 0 {
		t.Fatalf("install.sh exited %d\n%s", run.status, run.output)
	}
	binary, mode := readInstalled(t, run, binPath)
	if binary != rel.binary || mode != 0o755 {
		t.Errorf("binary mode %o, content %q", mode, binary)
	}
	unit, _ := readInstalled(t, run, installedUnit)
	if unit != string(rel.unit) {
		t.Errorf("installed unit differs from the release's")
	}
	token, mode := readInstalled(t, run, tokenPath)
	if token != testToken+"\n" || mode != 0o600 {
		t.Errorf("token file mode %o, holds the token: %v", mode, token == testToken+"\n")
	}
	if info, err := os.Stat(filepath.Join(run.root, filepath.Dir(tokenPath))); err != nil || info.Mode().Perm() != 0o750 {
		t.Errorf("the token directory: %v %v, want mode 0750", info, err)
	}
	if _, err := os.Stat(filepath.Join(run.root, envPath)); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("wrote %s without a proxy: %v", envPath, err)
	}
	lines := runLines(run.output)
	useradd := lineIndex(lines, "useradd --system")
	chown := lineIndex(lines, "chown "+agentUser+":"+agentUser+" ")
	reload := lineIndex(lines, "systemctl daemon-reload")
	enable := lineIndex(lines, "systemctl enable auditward-agent.service")
	restart := lineIndex(lines, "systemctl restart auditward-agent.service")
	if useradd < 0 || !strings.HasSuffix(lines[useradd], " "+agentUser) {
		t.Errorf("no useradd of %s in %q", agentUser, lines)
	}
	if chown < 0 || !strings.Contains(lines[chown], "enrollment-token") {
		t.Errorf("the token is not handed to %s: %q", agentUser, lines)
	}
	if !(useradd < chown && chown < reload && reload < enable && enable < restart) {
		t.Errorf("commands out of order: %q", lines)
	}
	assertNoSecrets(t, run.output)
}

// AC-agent-install-unit-6
func TestInstallScriptReadsTheTokenFromStdin(t *testing.T) {
	key := newReleaseKey(t)
	env := installEnv(t, serveRelease(t, newRelease(t, key)), key)
	delete(env, "AUDITWARD_TOKEN_FILE")

	run := runInstall(t, env, testToken+"\n")

	if run.status != 0 {
		t.Fatalf("install.sh exited %d\n%s", run.status, run.output)
	}
	if token, mode := readInstalled(t, run, tokenPath); token != testToken+"\n" || mode != 0o600 {
		t.Errorf("token file mode %o, holds the token: %v", mode, token == testToken+"\n")
	}
	assertNoSecrets(t, run.output)
}

func ioctl(t *testing.T, fd uintptr, request uintptr, arg unsafe.Pointer) {
	t.Helper()
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, fd, request, uintptr(arg)); errno != 0 {
		t.Fatalf("ioctl %#x: %v", request, errno)
	}
}

// openTerminal opens a pseudo-terminal pair; the slave starts with echo on, as a login terminal does.
func openTerminal(t *testing.T) (*os.File, *os.File) {
	t.Helper()
	master, err := os.OpenFile("/dev/ptmx", os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { master.Close() })
	var unlock int32
	ioctl(t, master.Fd(), syscall.TIOCSPTLCK, unsafe.Pointer(&unlock))
	var number uint32
	ioctl(t, master.Fd(), syscall.TIOCGPTN, unsafe.Pointer(&number))
	slave, err := os.OpenFile(fmt.Sprintf("/dev/pts/%d", number), os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		t.Fatal(err)
	}
	return master, slave
}

// AC-agent-install-unit-6
func TestInstallScriptTurnsEchoOffWhenATerminalTypesTheToken(t *testing.T) {
	key := newReleaseKey(t)
	env := installEnv(t, serveRelease(t, newRelease(t, key)), key)
	delete(env, "AUDITWARD_TOKEN_FILE")
	master, slave := openTerminal(t)
	root := t.TempDir()
	cmd := installCommand(t, root, env, "/bin/sh", installScript)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = slave, slave, slave
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 0}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	slave.Close()
	var output strings.Builder
	prompted := false
	buffer := make([]byte, 4096)
	_ = master.SetReadDeadline(time.Now().Add(30 * time.Second))
	for {
		n, err := master.Read(buffer)
		output.Write(buffer[:n])
		if !prompted && strings.Contains(output.String(), "Enrollment token:") {
			prompted = true
			_, _ = io.WriteString(master, testToken+"\n")
		}
		if err != nil {
			break
		}
	}
	run := installRun{root: root, output: output.String(), status: exitStatus(t, cmd.Wait())}

	if !prompted {
		t.Fatalf("no prompt for the token on a terminal:\n%s", run.output)
	}
	if run.status != 0 {
		t.Fatalf("install.sh exited %d\n%s", run.status, run.output)
	}
	if token, _ := readInstalled(t, run, tokenPath); token != testToken+"\n" {
		t.Errorf("the typed token was not written")
	}
	assertNoSecrets(t, run.output)
}

type connectProxy struct {
	mu    sync.Mutex
	hosts []string
	srv   *httptest.Server
}

func newConnectProxy(t *testing.T, upstream string) *connectProxy {
	t.Helper()
	p := &connectProxy{}
	p.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect {
			http.Error(w, "CONNECT only", http.StatusBadRequest)
			return
		}
		p.mu.Lock()
		p.hosts = append(p.hosts, r.Host)
		p.mu.Unlock()
		target, err := net.Dial("tcp", upstream)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		conn, buffered, err := w.(http.Hijacker).Hijack()
		if err != nil {
			target.Close()
			return
		}
		_, _ = io.WriteString(conn, "HTTP/1.1 200 Connection established\r\n\r\n")
		go func() {
			_, _ = io.Copy(target, buffered)
			target.Close()
		}()
		_, _ = io.Copy(conn, target)
		conn.Close()
	}))
	t.Cleanup(p.srv.Close)
	return p
}

// AC-agent-install-unit-6
func TestInstallScriptDownloadsThroughHTTPSProxyAndPassesItToTheService(t *testing.T) {
	key := newReleaseKey(t)
	rel := newRelease(t, key)
	files := httptest.NewTLSServer(http.StripPrefix("/release", http.FileServer(http.Dir(rel.dir))))
	t.Cleanup(files.Close)
	proxy := newConnectProxy(t, files.Listener.Addr().String())
	env := installEnv(t, "https://example.com/release", key)
	delete(env, "AUDITWARD_TEST_ALLOW_HTTP")
	env["HTTPS_PROXY"] = proxy.srv.URL
	env["NO_PROXY"] = "169.254.169.254"
	env["CURL_CA_BUNDLE"] = writeCA(t, files)

	run := runInstall(t, env, "")

	if run.status != 0 {
		t.Fatalf("install.sh exited %d\n%s", run.status, run.output)
	}
	proxy.mu.Lock()
	hosts := append([]string(nil), proxy.hosts...)
	proxy.mu.Unlock()
	if len(hosts) == 0 {
		t.Fatal("no download went through the proxy")
	}
	for _, host := range hosts {
		if host != "example.com:443" {
			t.Errorf("the proxy was asked for %s", host)
		}
	}
	environment, mode := readInstalled(t, run, envPath)
	want := "HTTPS_PROXY=" + proxy.srv.URL + "\nNO_PROXY=169.254.169.254\n"
	if environment != want || mode != 0o600 {
		t.Errorf("environment file mode %o:\n%s\nwant:\n%s", mode, environment, want)
	}
	if binary, _ := readInstalled(t, run, binPath); binary != rel.binary {
		t.Errorf("binary %q", binary)
	}
}

// AC-agent-install-unit-7
func TestInstallScriptRefusesARedirectToPlainHTTP(t *testing.T) {
	key := newReleaseKey(t)
	rel := newRelease(t, key)
	var mu sync.Mutex
	plainHits := 0
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		plainHits++
		mu.Unlock()
		http.FileServer(http.Dir(rel.dir)).ServeHTTP(w, r)
	}))
	t.Cleanup(plain.Close)
	secure := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, plain.URL+r.URL.Path, http.StatusFound)
	}))
	t.Cleanup(secure.Close)
	env := installEnv(t, secure.URL, key)
	delete(env, "AUDITWARD_TEST_ALLOW_HTTP")
	env["CURL_CA_BUNDLE"] = writeCA(t, secure)

	run := runInstall(t, env, "")

	if run.status == 0 {
		t.Fatalf("install.sh followed a redirect to http\n%s", run.output)
	}
	if !strings.Contains(run.output, "could not download") {
		t.Errorf("output does not name the failed download:\n%s", run.output)
	}
	mu.Lock()
	defer mu.Unlock()
	if plainHits != 0 {
		t.Errorf("the plain http server got %d requests", plainHits)
	}
	assertNothingInstalled(t, run)
}

// AC-agent-install-unit-7
func TestInstallScriptRefusesAndInstallsNothing(t *testing.T) {
	key := newReleaseKey(t)
	cases := []struct {
		name    string
		version string
		prepare func(t *testing.T, env map[string]string, rel release)
		message string
	}{
		{"tampered binary", releaseVersion, func(t *testing.T, env map[string]string, rel release) {
			writeFile(t, filepath.Join(rel.dir, binaryName()), "#!/bin/sh\necho something else\n")
		}, "does not match SHA256SUMS"},
		{"tampered unit", releaseVersion, func(t *testing.T, env map[string]string, rel release) {
			writeFile(t, filepath.Join(rel.dir, "auditward-agent.service"), "[Service]\nUser=root\n")
		}, "does not match SHA256SUMS"},
		{"signature from another key", releaseVersion, func(t *testing.T, env map[string]string, rel release) {
			env["AUDITWARD_SIGNING_KEY"] = newReleaseKey(t).public
		}, "signature"},
		{"older signed release", "1.4.1", func(t *testing.T, env map[string]string, rel release) {}, "version"},
		{"plain http without the test switch", releaseVersion, func(t *testing.T, env map[string]string, rel release) {
			delete(env, "AUDITWARD_TEST_ALLOW_HTTP")
		}, "could not download"},
		{"token in the environment", releaseVersion, func(t *testing.T, env map[string]string, rel release) {
			env["AUDITWARD_TOKEN"] = testToken
		}, "AUDITWARD_TOKEN"},
		{"group-readable token file", releaseVersion, func(t *testing.T, env map[string]string, rel release) {
			env["AUDITWARD_TOKEN_FILE"] = writeTokenFile(t, testToken+"\n", 0o640)
		}, "AUDITWARD_TOKEN_FILE"},
		{"world-readable token file", releaseVersion, func(t *testing.T, env map[string]string, rel release) {
			env["AUDITWARD_TOKEN_FILE"] = writeTokenFile(t, testToken+"\n", 0o604)
		}, "AUDITWARD_TOKEN_FILE"},
		{"missing token file", releaseVersion, func(t *testing.T, env map[string]string, rel release) {
			env["AUDITWARD_TOKEN_FILE"] = filepath.Join(t.TempDir(), "none")
		}, "AUDITWARD_TOKEN_FILE"},
		{"no token", releaseVersion, func(t *testing.T, env map[string]string, rel release) {
			delete(env, "AUDITWARD_TOKEN_FILE")
		}, "enrollment token"},
		{"token with a space", releaseVersion, func(t *testing.T, env map[string]string, rel release) {
			env["AUDITWARD_TOKEN_FILE"] = writeTokenFile(t, "awe_abc def\n", 0o600)
		}, "enrollment token"},
		{"token with a newline", releaseVersion, func(t *testing.T, env map[string]string, rel release) {
			env["AUDITWARD_TOKEN_FILE"] = writeTokenFile(t, "awe_abc\nUser=root\n", 0o600)
		}, "enrollment token"},
		{"release not signed by the built-in key", releaseVersion, func(t *testing.T, env map[string]string, rel release) {
			delete(env, "AUDITWARD_SIGNING_KEY")
		}, "signature"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rel := newReleaseAt(t, key, tc.version)
			env := installEnv(t, serveRelease(t, rel), key)
			tc.prepare(t, env, rel)

			run := runInstall(t, env, "")

			if run.status == 0 {
				t.Fatalf("install.sh succeeded\n%s", run.output)
			}
			if !strings.Contains(run.output, tc.message) {
				t.Errorf("output does not name the problem (%q):\n%s", tc.message, run.output)
			}
			assertNothingInstalled(t, run)
		})
	}
}
