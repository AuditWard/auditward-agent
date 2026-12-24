//go:build kerneltest

package tests

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/AuditWard/auditward-agent/internal/client"
	"github.com/AuditWard/auditward-agent/internal/sensor"
)

func startSockets(t *testing.T) *sensor.Sockets {
	t.Helper()
	sockets := &sensor.Sockets{}
	if err := sockets.Start(); err != nil {
		t.Fatalf("loading the socket iterator: %v", err)
	}
	t.Cleanup(sockets.Close)
	return sockets
}

func selfPath() (string, error) {
	path, err := os.Executable()
	if err != nil {
		return "", err
	}
	return filepath.EvalSymlinks(path)
}

func listedPorts(sockets *sensor.Sockets) ([]client.ListeningPort, error) {
	found, err := sockets.Listening()
	if err != nil {
		return nil, err
	}
	return client.SocketPorts(found), nil
}

// ownPort is the port this process listens on, as the agent reports it.
func ownPort(protocol string, address string, port int, mountNS uint32) (client.ListeningPort, error) {
	self, err := selfPath()
	if err != nil {
		return client.ListeningPort{}, err
	}
	return client.ListeningPort{Protocol: protocol, Family: "ipv4", Address: address, Port: port, Executable: self, MountNS: mountNS}, nil
}

// AC-host-runtime-facts-10 AC-agent-old-kernel-iterators-5
func TestKernelListsListeningSocketsWithTheirProgram(t *testing.T) {
	sockets := startSockets(t)
	tcp, err := net.Listen("tcp4", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcp.Close()
	udp, err := net.ListenPacket("udp4", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	loopback, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer loopback.Close()

	ports, err := listedPorts(sockets)

	if err != nil {
		t.Fatal(err)
	}
	ns := ownMountNS(t)
	for _, want := range []struct {
		protocol string
		port     int
	}{
		{"tcp", tcp.Addr().(*net.TCPAddr).Port},
		{"udp", udp.LocalAddr().(*net.UDPAddr).Port},
	} {
		expected, err := ownPort(want.protocol, "0.0.0.0", want.port, ns)
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Contains(ports, expected) {
			t.Errorf("%+v is not listed: %+v", expected, ports)
		}
	}
	hidden := loopback.Addr().(*net.TCPAddr).Port
	if slices.ContainsFunc(ports, func(port client.ListeningPort) bool { return port.Port == hidden }) {
		t.Errorf("the loopback port %d is listed", hidden)
	}
}

// AC-host-runtime-facts-10 AC-agent-old-kernel-iterators-5
func TestKernelListsAPlainTCPListener(t *testing.T) {
	sockets := startSockets(t)
	var config net.ListenConfig
	config.SetMultipathTCP(false)
	tcp, err := config.Listen(context.Background(), "tcp4", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcp.Close()

	ports, err := listedPorts(sockets)

	if err != nil {
		t.Fatal(err)
	}
	expected, err := ownPort("tcp", "0.0.0.0", tcp.Addr().(*net.TCPAddr).Port, ownMountNS(t))
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(ports, expected) {
		t.Errorf("%+v is not listed: %+v", expected, ports)
	}
}

// socketsAfterDrop checks, in the unprivileged helper, that a socket iterator loaded before the capability drop still
// lists a port opened after it.
func socketsAfterDrop(sockets *sensor.Sockets, mountNS uint32) error {
	tcp, err := net.Listen("tcp4", "0.0.0.0:0")
	if err != nil {
		return err
	}
	defer tcp.Close()
	ports, err := listedPorts(sockets)
	if err != nil {
		return fmt.Errorf("listing sockets after the drop: %w", err)
	}
	expected, err := ownPort("tcp", "0.0.0.0", tcp.Addr().(*net.TCPAddr).Port, mountNS)
	if err != nil {
		return err
	}
	if !slices.Contains(ports, expected) {
		return fmt.Errorf("%+v is not listed after the drop: %+v", expected, ports)
	}
	return nil
}

const listenHelperEnv = "AUDITWARD_LISTEN_HELPER"

// listenHelper listens on all interfaces, prints its port and waits until its stdin closes.
func listenHelper() {
	tcp, err := net.Listen("tcp4", "0.0.0.0:0")
	if err != nil {
		fmt.Println(err)
		os.Exit(1)
	}
	fmt.Println(tcp.Addr().(*net.TCPAddr).Port)
	_, _ = bufio.NewReader(os.Stdin).ReadString('\n')
	os.Exit(0)
}

// initialMountNS reads the mount namespace of kthreadd (pid 2), which kernel threads share with init_task. pid 1 can
// be out of reach in a sandbox, as it is in the cloud VM the tests run in.
func initialMountNS(t *testing.T) uint32 {
	t.Helper()
	link, err := os.Readlink("/proc/2/ns/mnt")
	if err != nil {
		t.Fatal(err)
	}
	inode, err := strconv.ParseUint(strings.TrimSuffix(strings.TrimPrefix(link, "mnt:["), "]"), 10, 32)
	if err != nil {
		t.Fatal(err)
	}
	return uint32(inode)
}

// AC-host-runtime-facts-12
func TestKernelReadsTheHostMountNamespace(t *testing.T) {
	sockets := startSockets(t)

	got, err := sockets.HostMountNS()

	if err != nil {
		t.Fatal(err)
	}
	if want := initialMountNS(t); got != want {
		t.Errorf("host mount namespace %d, want the initial one %d", got, want)
	}
}

// AC-host-runtime-facts-12 AC-agent-old-kernel-iterators-5
func TestKernelFlagsAListenerWhoseProgramWasDeleted(t *testing.T) {
	sockets := startSockets(t)
	self, err := selfPath()
	if err != nil {
		t.Fatal(err)
	}
	original, err := os.ReadFile(self)
	if err != nil {
		t.Fatal(err)
	}
	binary := filepath.Join(t.TempDir(), "auditward-listen-helper")
	if err := os.WriteFile(binary, original, 0o755); err != nil {
		t.Fatal(err)
	}
	command := exec.Command(binary)
	command.Env = append(os.Environ(), listenHelperEnv+"=1")
	stdin, err := command.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := command.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		stdin.Close()
		_ = command.Wait()
	}()
	line, err := bufio.NewReader(stdout).ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(strings.TrimSpace(line))
	if err != nil {
		t.Fatalf("the helper said %q", line)
	}
	if err := os.Remove(binary); err != nil {
		t.Fatal(err)
	}

	ports, err := listedPorts(sockets)

	if err != nil {
		t.Fatal(err)
	}
	want := client.ListeningPort{Protocol: "tcp", Family: "ipv4", Address: "0.0.0.0", Port: port, Executable: binary,
		MountNS: ownMountNS(t), Deleted: true}
	if !slices.Contains(ports, want) {
		t.Errorf("%+v is not listed: %+v", want, ports)
	}
}
