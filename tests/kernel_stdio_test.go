//go:build kerneltest

package tests

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/AuditWard/auditward-agent/internal/inventory"
	"github.com/AuditWard/auditward-agent/internal/rules"
	"github.com/AuditWard/auditward-agent/internal/sensor"
)

const (
	stdioHelperEnv = "AUDITWARD_KERNEL_STDIO_HELPER"
	// The agent's own user in the stdio test, another than the shell's.
	agentUID    = 65533
	helperReady = "ready"
)

// connectedTCP answers a TCP client socket, connected by dial to a new listener on address, as a file, and the
// listener's address. The listener is closed once it accepts, so only the connection remains.
func connectedTCP(t *testing.T, network string, address string, dial func(*net.TCPAddr) (*os.File, error)) (*os.File, *net.TCPAddr) {
	t.Helper()
	listener, err := net.Listen(network, address)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	accepted := make(chan net.Conn, 1)
	go func() {
		if conn, err := listener.Accept(); err == nil {
			accepted <- conn
		}
	}()
	remote := listener.Addr().(*net.TCPAddr)
	file, err := dial(remote)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { file.Close() })
	select {
	case server := <-accepted:
		t.Cleanup(func() { server.Close() })
	case <-time.After(eventTimeout):
		t.Fatal("the local listener never accepted the connection")
	}
	return file, remote
}

func goDial(network string) func(*net.TCPAddr) (*os.File, error) {
	return func(remote *net.TCPAddr) (*os.File, error) {
		conn, err := net.Dial(network, remote.String())
		if err != nil {
			return nil, err
		}
		defer conn.Close()
		return conn.(*net.TCPConn).File()
	}
}

// mappedDial connects an IPv6 socket to the IPv4 listener through its IPv4-mapped address. Go would open an IPv4
// socket for that address, or set IPV6_V6ONLY for tcp6, so the socket is made by hand.
func mappedDial(remote *net.TCPAddr) (*os.File, error) {
	fd, err := syscall.Socket(syscall.AF_INET6, syscall.SOCK_STREAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	target := &syscall.SockaddrInet6{Port: remote.Port, Addr: netip.AddrFrom4([4]byte(remote.IP.To4())).As16()}
	if err := syscall.Connect(fd, target); err != nil {
		syscall.Close(fd)
		return nil, err
	}
	return os.NewFile(uintptr(fd), "mapped"), nil
}

func tcpPair(t *testing.T) (*os.File, *net.TCPAddr) {
	t.Helper()
	return connectedTCP(t, "tcp4", "127.0.0.1:0", goDial("tcp4"))
}

// ipv6Available answers whether this kernel has IPv6. Every matrix kernel builds it in, so there it must; a host
// kernel built without it, such as this container's 6.18, only logs that the IPv6 cases ran elsewhere.
func ipv6Available(t *testing.T) bool {
	t.Helper()
	fd, err := syscall.Socket(syscall.AF_INET6, syscall.SOCK_STREAM|syscall.SOCK_CLOEXEC, 0)
	if err == nil {
		syscall.Close(fd)
		return true
	}
	if os.Getenv(featuresEnv) != "" {
		t.Fatalf("no IPv6 on a matrix kernel: %v", err)
	}
	t.Logf("this kernel has no IPv6 (%v); the IPv6 cases run on the matrix kernels", err)
	return false
}

func rawSocket(t *testing.T, protocol int) *os.File {
	t.Helper()
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, protocol)
	if err != nil {
		t.Fatal(err)
	}
	file := os.NewFile(uintptr(fd), "raw")
	t.Cleanup(func() { file.Close() })
	return file
}

// udpPair answers a connected UDP client socket as a file and the address it is connected to.
func udpPair(t *testing.T) (*os.File, *net.UDPAddr) {
	t.Helper()
	server, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { server.Close() })
	conn, err := net.DialUDP("udp4", nil, server.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	file, err := conn.File()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { file.Close() })
	return file, server.LocalAddr().(*net.UDPAddr)
}

func localPort(t *testing.T, file *os.File) uint16 {
	t.Helper()
	address, err := syscall.Getsockname(int(file.Fd()))
	if err != nil {
		t.Fatal(err)
	}
	if inet6, ok := address.(*syscall.SockaddrInet6); ok {
		return uint16(inet6.Port)
	}
	return uint16(address.(*syscall.SockaddrInet4).Port)
}

func unixPair(t *testing.T) *os.File {
	t.Helper()
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	ours, theirs := os.NewFile(uintptr(fds[0]), "unix-0"), os.NewFile(uintptr(fds[1]), "unix-1")
	t.Cleanup(func() {
		ours.Close()
		theirs.Close()
	})
	return ours
}

func pipeEnd(t *testing.T) *os.File {
	t.Helper()
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		reader.Close()
		writer.Close()
	})
	return writer
}

// AC-agent-socket-stdio-1 AC-agent-socket-stdio-7
func TestKernelTheExecRecordCarriesTheSocketOnStdinOrStdout(t *testing.T) {
	_, events := startSensor(t)
	tcp, tcpRemote := tcpPair(t)
	udp, udpRemote := udpPair(t)
	loopback := netip.MustParseAddr("127.0.0.1")
	tcpWant := &sensor.StdioSocket{Protocol: inventory.TCP, Remote: loopback, RemotePort: uint16(tcpRemote.Port), LocalPort: localPort(t, tcp)}
	udpWant := &sensor.StdioSocket{Protocol: inventory.UDP, Remote: loopback, RemotePort: uint16(udpRemote.Port), LocalPort: localPort(t, udp)}
	cases := []struct {
		name          string
		stdin, stdout *os.File
		want          *sensor.StdioSocket
	}{
		{"tcp on stdin", tcp, pipeEnd(t), tcpWant},
		{"udp on stdout", nil, udp, udpWant},
		{"stdin wins over stdout", tcp, udp, tcpWant},
		{"stdout when stdin is a unix socket", unixPair(t), tcp, tcpWant},
		{"a unix socket and a pipe", unixPair(t), pipeEnd(t), nil},
		{"a raw socket naming tcp", rawSocket(t, syscall.IPPROTO_TCP), pipeEnd(t), nil},
		{"a raw socket naming udp", nil, rawSocket(t, syscall.IPPROTO_UDP), nil},
		{"nothing", nil, nil, nil},
	}
	if ipv6Available(t) {
		tcp6, tcp6Remote := connectedTCP(t, "tcp6", "[::1]:0", goDial("tcp6"))
		mapped, mappedRemote := connectedTCP(t, "tcp4", "127.0.0.1:0", mappedDial)
		cases = append(cases, []struct {
			name          string
			stdin, stdout *os.File
			want          *sensor.StdioSocket
		}{
			{"tcp over IPv6", tcp6, nil, &sensor.StdioSocket{
				Protocol: inventory.TCP, Remote: netip.IPv6Loopback(), RemotePort: uint16(tcp6Remote.Port), LocalPort: localPort(t, tcp6),
			}},
			{"an IPv4-mapped connection", nil, mapped, &sensor.StdioSocket{
				Protocol: inventory.TCP, Remote: netip.MustParseAddr("::ffff:127.0.0.1"), RemotePort: uint16(mappedRemote.Port),
				LocalPort: localPort(t, mapped),
			}},
		}...)
	}
	dir := t.TempDir()
	for index, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			binary := filepath.Join(dir, "auditward-stdio-"+strconv.Itoa(index))
			copyTrue(t, binary)
			command := exec.Command(binary)
			if c.stdin != nil {
				command.Stdin = c.stdin
			}
			if c.stdout != nil {
				command.Stdout = c.stdout
			}

			if err := command.Run(); err != nil {
				t.Fatalf("running %s: %v", binary, err)
			}

			got, ok := events.find(func(e sensor.Event) bool { return e.Kind == sensor.KindExec && e.Path == binary })
			if !ok {
				t.Fatalf("no exec event for %s", binary)
			}
			if !reflect.DeepEqual(got.Stdio, c.want) {
				t.Errorf("socket %+v, want %+v", got.Stdio, c.want)
			}
		})
	}
}

// AC-agent-socket-stdio-1
func TestKernelAnExecWithStdinAndStdoutClosedCarriesNoSocket(t *testing.T) {
	_, events := startSensor(t)
	tcp, _ := tcpPair(t)
	binary := filepath.Join(t.TempDir(), "auditward-stdio-closed")
	copyTrue(t, binary)
	command := exec.Command("/bin/sh", "-c", "exec <&- >&- "+binary)
	command.Stdin, command.Stdout = tcp, tcp

	if err := command.Run(); err != nil {
		t.Fatalf("running %s with stdin and stdout closed: %v", binary, err)
	}

	pid := uint32(command.Process.Pid)
	shell, ok := events.find(func(e sensor.Event) bool { return e.Kind == sensor.KindExec && e.PID == pid && e.Path != binary })
	if !ok || shell.Stdio == nil {
		t.Errorf("shell exec %+v (found %v), want the TCP socket it was given", shell, ok)
	}
	got, ok := events.find(func(e sensor.Event) bool { return e.Kind == sensor.KindExec && e.Path == binary })
	if !ok {
		t.Fatalf("no exec event for %s", binary)
	}
	if got.Stdio != nil {
		t.Errorf("socket %+v, want none with fds 0 and 1 closed", got.Stdio)
	}
}

// AC-agent-socket-stdio-8
func TestKernelARawSocketIsNoListener(t *testing.T) {
	sockets := startSockets(t)
	rawSocket(t, syscall.IPPROTO_UDP)
	rawSocket(t, syscall.IPPROTO_TCP)

	found, err := sockets.Listening()

	if err != nil {
		t.Fatal(err)
	}
	for _, socket := range found {
		if socket.PID == uint32(os.Getpid()) && (socket.Port == syscall.IPPROTO_UDP || socket.Port == syscall.IPPROTO_TCP) {
			t.Errorf("listed %+v, want a raw socket left out", socket)
		}
	}
}

// helperCopy copies this test binary to a folder every user may read, so a helper can run it as another user.
func helperCopy(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "auditward-stdio-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	self, err := os.ReadFile(os.Args[0])
	if err != nil {
		t.Fatal(err)
	}
	helper := filepath.Join(dir, "helper.test")
	if err := os.WriteFile(helper, self, 0o755); err != nil {
		t.Fatal(err)
	}
	return helper
}

// helperLoadTimeout bounds the helper's start: the verifier runs the exec program far slower under emulated arm64.
const helperLoadTimeout = 2 * time.Minute

// readLine answers the next line of reader, or fails after wait. A helper that waits eventTimeout for a hit gets
// twice eventTimeout to answer.
func readLine(t *testing.T, reader *bufio.Reader, wait time.Duration) string {
	t.Helper()
	line := make(chan string, 1)
	go func() {
		text, _ := reader.ReadString('\n')
		line <- strings.TrimSpace(text)
	}()
	select {
	case text := <-line:
		return text
	case <-time.After(wait):
		t.Fatal("the stdio helper did not answer")
		return ""
	}
}

// AC-agent-socket-stdio-6 AC-agent-socket-stdio-7
func TestKernelAReverseShellOfAnotherUserIsSeenWithoutPtrace(t *testing.T) {
	helper := exec.Command(helperCopy(t))
	helper.Dir = filepath.Dir(helper.Path)
	helper.Env = append(os.Environ(), stdioHelperEnv+"=1")
	helper.SysProcAttr = &syscall.SysProcAttr{
		Credential:  &syscall.Credential{Uid: agentUID, Gid: agentUID},
		AmbientCaps: []uintptr{sensor.CapBPF, sensor.CapPerfmon},
	}
	requests, err := helper.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	answers, err := helper.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	var stderr bytes.Buffer
	helper.Stderr = &stderr
	if err := helper.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = helper.Process.Kill()
		_ = helper.Wait()
	})
	output := bufio.NewReader(answers)
	if line := readLine(t, output, helperLoadTimeout); line != helperReady {
		t.Fatalf("the stdio helper answered %q, want %q (stderr: %s)", line, helperReady, stderr.String())
	}
	socket, remote := tcpPair(t)
	shell := shellCopy(t)
	if err := os.Chmod(filepath.Dir(shell), 0o755); err != nil {
		t.Fatal(err)
	}
	command := sleepingShell(t, shell)
	command.Stdin, command.Stdout = socket, socket
	command.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: nobody, Gid: nobody}}

	pid := startKept(t, command)

	if _, err := fmt.Fprintf(requests, "%d %s %d %s\n", pid, remote.IP, remote.Port, shell); err != nil {
		t.Fatal(err)
	}
	if line := readLine(t, output, 2*eventTimeout); line != "ok" {
		t.Errorf("the stdio helper answered %q, want ok (stderr: %s)", line, stderr.String())
	}
}

// stdioHelper runs as the agent does, as its own user with the eBPF capabilities until the sensor is loaded, and
// answers whether the detector reports the reverse shell the parent test names on its stdin.
func stdioHelper() error {
	sets, err := capabilitySets("/proc/self/status")
	if err != nil {
		return err
	}
	if !holdsSensorCapability(sets) || os.Getuid() != agentUID {
		return fmt.Errorf("the helper runs as uid %d with %v, want uid %d with the eBPF capabilities", os.Getuid(), sets,
			agentUID)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	hits := &hitLog{}
	detector := rules.NewDetector("/proc", 0, time.Now, rules.SystemUsers(), hits.report)
	go detector.Run(ctx, quietLog())
	runner := &sensor.Exec{Log: quietLog(), Now: time.Now, Seen: sensor.NewExecutables(), Observe: detector.Observe}
	if err := runner.Start(ctx); err != nil {
		return fmt.Errorf("loading the exec program: %w", err)
	}
	if err := sensor.DropCapabilities(); err != nil {
		return err
	}
	if sets, err := capabilitySets("/proc/self/status"); err != nil || holdsSensorCapability(sets) {
		return fmt.Errorf("the helper kept %v after the drop (error %v)", sets, err)
	}
	fmt.Println(helperReady)
	request, err := bufio.NewReader(os.Stdin).ReadString('\n')
	if err != nil {
		return err
	}
	var pid uint32
	var ip, shell string
	var port uint16
	if _, err := fmt.Sscan(request, &pid, &ip, &port, &shell); err != nil {
		return fmt.Errorf("reading the request %q: %w", request, err)
	}
	hit, ok := hits.waitFor(func(h rules.Hit) bool { return h.Rule == rules.NetworkServiceShell && h.Chain[0].PID == pid })
	if !ok {
		return fmt.Errorf("no network_service_shell hit for pid %d: %+v", pid, serviceHits(hits.all()))
	}
	if hit.Chain[0].Executable != shell || hit.Remote == nil || *hit.Remote != (rules.Remote{IP: ip, Port: port}) {
		return fmt.Errorf("hit %+v (remote %+v), want %s with remote %s:%d", hit, hit.Remote, shell, ip, port)
	}
	fmt.Println("ok")
	return nil
}
