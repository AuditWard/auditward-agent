package tests

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/AuditWard/auditward-agent/internal/rules"
	"github.com/AuditWard/auditward-agent/internal/sensor"
)

var errNoHostNamespace = errors.New("the host mount namespace is unknown")

func reverseEntry(local string, inode string) procEntry {
	return procEntry{
		uid: "0",
		fds: map[string]string{"0": "socket:[" + inode + "]", "1": "socket:[" + inode + "]"},
		net: map[string]string{"tcp": socketTableHeader + socketRow(local, "0500000A:115C", "01", inode)},
	}
}

func listenerOn(pid uint32, port uint16) sensor.Socket {
	return sensor.Socket{Protocol: "tcp", Port: port, PID: pid, Executable: sensor.Executable{MountNS: shellHostNS, Path: "/usr/lib/systemd/systemd"}}
}

// AC-agent-service-shell-rule-8
func TestAReverseShellWhoseParentIsPidOneFires(t *testing.T) {
	for name, listening := range map[string]*listeners{
		"no iterator":                  nil,
		"systemd listens on 22 only":   {sockets: []sensor.Socket{listenerOn(1, 22)}},
		"another process listens here": {sockets: []sensor.Socket{listenerOn(300, 46000)}},
	} {
		t.Run(name, func(t *testing.T) {
			proc := fakeProc(t, map[uint32]procEntry{500: reverseEntry("0100007F:B3B0", "1111")})
			detector, hits := serviceDetector(proc, listening)

			detector.Handle(procExec(500, 0, "/usr/bin/dash", 1))

			hit, ok := serviceHitFor(hits.all(), 500)
			if !ok {
				t.Fatalf("hits %+v, want one for a reverse shell reparented to pid 1", hits.all())
			}
			if want := (&rules.Remote{IP: "10.0.0.5", Port: 4444}); !reflect.DeepEqual(hit.Remote, want) {
				t.Errorf("remote %+v, want %+v", hit.Remote, want)
			}
		})
	}
}

// AC-agent-service-shell-rule-8
func TestAShellSystemdStartsForAnAcceptedConnectionDoesNotFire(t *testing.T) {
	proc := fakeProc(t, map[uint32]procEntry{500: reverseEntry("0100007F:08AE", "1111")})
	detector, hits := serviceDetector(proc, &listeners{sockets: []sensor.Socket{listenerOn(1, 2222)}})

	detector.Handle(procExec(500, 0, "/usr/bin/dash", 1))

	if got := serviceHits(hits.all()); len(got) != 0 {
		t.Errorf("hits %+v, want none: systemd listens on the socket's local port 2222", got)
	}
}

// AC-agent-service-shell-rule-9
func TestAnExcludedNameOutsideTheHostMountNamespaceDoesNotStopTheWalk(t *testing.T) {
	cases := []struct {
		name    string
		mountNS uint32
		host    func() (uint32, error)
		want    bool
	}{
		{"sshd in the host namespace", shellHostNS, shellHostMountNS, false},
		{"sshd in a container", shellContainerNS, shellHostMountNS, true},
		{"sshd with no namespace known", 0, shellHostMountNS, true},
		{"host namespace unknown", shellHostNS, func() (uint32, error) { return 0, errNoHostNamespace }, true},
		{"no host namespace reader", shellHostNS, nil, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			detector, hits := serviceDetector(fakeProc(t, nil), listenerAt(300, "/opt/app/server"))
			detector.HostMountNS = c.host
			parent := procExec(400, 0, "/usr/sbin/sshd", 300, 1)
			parent.MountNS = c.mountNS
			detector.Handle(parent)

			detector.Handle(procExec(500, 0, "/usr/bin/bash", 400, 300, 1))

			if _, got := serviceHitFor(hits.all(), 500); got != c.want {
				t.Errorf("hit %v, want %v (hits %+v)", got, c.want, hits.all())
			}
		})
	}
}

// AC-agent-service-shell-rule-9
func TestAListeningSshdInAContainerDoesNotStopTheWalk(t *testing.T) {
	for name, c := range map[string]struct {
		mountNS uint32
		want    bool
	}{"host": {shellHostNS, false}, "container": {shellContainerNS, true}} {
		t.Run(name, func(t *testing.T) {
			proc := fakeProc(t, map[uint32]procEntry{300: {uid: "0", comm: "sshd"}})
			listening := &listeners{sockets: []sensor.Socket{{Protocol: "tcp", Port: 22, PID: 300, Executable: sensor.Executable{MountNS: c.mountNS, Path: "/usr/sbin/sshd"}}}}
			detector, hits := serviceDetector(proc, listening)

			detector.Handle(procExec(500, 0, "/usr/bin/bash", 410, 300, 1))

			if _, got := serviceHitFor(hits.all(), 500); got != c.want {
				t.Errorf("hit %v, want %v (hits %+v)", got, c.want, hits.all())
			}
		})
	}
}

// AC-agent-service-shell-rule-9
func TestAnAncestorReadFromProcNeedsTheHostMountNamespace(t *testing.T) {
	for name, c := range map[string]struct {
		link string
		want bool
	}{"host": {shellHostNSLink, false}, "container": {"mnt:[4026532999]", true}, "unreadable": {"", true}} {
		t.Run(name, func(t *testing.T) {
			proc := fakeProc(t, map[uint32]procEntry{400: {uid: "0", exe: "/usr/sbin/cron", mountNS: c.link}})
			detector, hits := serviceDetector(proc, listenerAt(300, "/opt/app/server"))

			detector.Handle(procExec(500, 0, "/usr/bin/bash", 400, 300, 1))

			if _, got := serviceHitFor(hits.all(), 500); got != c.want {
				t.Errorf("hit %v, want %v (hits %+v)", got, c.want, hits.all())
			}
		})
	}
}

// AC-agent-service-shell-rule-10
func TestDhcpClientsAndThePostfixMasterStopTheWalk(t *testing.T) {
	cases := []struct {
		path string
		uid  uint32
		want bool
	}{
		{"/usr/sbin/dhclient", 0, false},
		{"/sbin/dhclient", 0, false},
		{"/usr/sbin/dhcpcd", 0, false},
		{"/usr/lib/postfix/sbin/master", 0, false},
		{"/usr/libexec/postfix/master", 0, false},
		{"/usr/sbin/dhclient", 1000, true},
		{"/home/deploy/master", 0, true},
		{"/opt/dhcpcd", 0, true},
	}
	for _, c := range cases {
		t.Run(c.path, func(t *testing.T) {
			if got := rules.ExcludedParent(c.path, c.uid); got == c.want {
				t.Errorf("ExcludedParent(%q, %d) = %v", c.path, c.uid, got)
			}
			detector, hits := serviceDetector(fakeProc(t, nil), listenerAt(400, c.path))
			detector.Handle(hostExec(400, c.uid, c.path, 1))

			detector.Handle(procExec(500, 0, "/usr/bin/dash", 400, 1))

			if _, got := serviceHitFor(hits.all(), 500); got != c.want {
				t.Errorf("listening parent %s run by uid %d: hit %v, want %v", c.path, c.uid, got, c.want)
			}
		})
	}
}

// AC-agent-service-shell-rule-11
func TestAWorkerRunWithItsListeningParentsExecutableDoesNotFire(t *testing.T) {
	cases := []struct {
		name       string
		parent     string
		child      string
		childHolds bool
		parents    []uint32
		want       bool
	}{
		{"uvicorn worker", "/usr/bin/python3.12", "/usr/bin/python3.12", false, []uint32{300, 1}, false},
		{"node cluster worker holding the socket", "/usr/bin/node", "/usr/bin/node", true, []uint32{300, 1}, false},
		{"python under node", "/usr/bin/node", "/usr/bin/python3.12", false, []uint32{300, 1}, true},
		{"sh under python", "/usr/bin/python3.12", "/usr/bin/dash", false, []uint32{300, 1}, true},
		{"same executable two levels up", "/usr/bin/python3.12", "/usr/bin/python3.12", false, []uint32{410, 300, 1}, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			listening := listenerAt(300, c.parent)
			if c.childHolds {
				listening.sockets = append(listening.sockets, sensor.Socket{Protocol: "tcp", Port: 3000, PID: 500})
			}
			detector, hits := serviceDetector(fakeProc(t, nil), nil)
			detector.Handle(procExec(300, 1000, c.parent, 1))
			detector.Handle(procExec(410, 1000, "/usr/bin/env", 300, 1))
			detector.Listening = listening.listening

			detector.Handle(procExec(500, 1000, c.child, c.parents...))

			if _, got := serviceHitFor(hits.all(), 500); got != c.want {
				t.Errorf("hit %v, want %v (hits %+v)", got, c.want, hits.all())
			}
		})
	}
}

// AC-agent-service-shell-rule-12
func TestSocketProtocolsNameOneTable(t *testing.T) {
	cases := map[string]string{"TCP": "tcp", "TCPv6": "tcp6", "UDP": "udp", "UDPv6": "udp6", "UNIX": "", "NETLINK": "", "": ""}
	for protocol, want := range cases {
		got, ok := rules.SocketTable(protocol)
		if got != want || ok != (want != "") {
			t.Errorf("SocketTable(%q) = %q, %v, want %q", protocol, got, ok, want)
		}
	}
}

// AC-agent-service-shell-rule-12
func TestASocketPastTheTableReadLimitIsNotFound(t *testing.T) {
	row := socketRow("0100007F:1F90", "0500000A:115C", "01", "77")
	filler := strings.Repeat(row, rules.MaxSocketTableBytes/len(row)+1)
	for name, c := range map[string]struct {
		content string
		want    bool
	}{
		"within the limit": {socketTableHeader + row + filler, true},
		"past the limit":   {socketTableHeader + filler + socketRow("0100007F:1F90", "0500000A:115C", "01", "1111"), false},
	} {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			dir := filepath.Join(root, strconv.Itoa(500))
			writeFile(t, filepath.Join(dir, "net", "tcp"), c.content)
			if err := os.MkdirAll(filepath.Join(dir, "fd"), 0o755); err != nil {
				t.Fatal(err)
			}
			inode := "1111"
			if c.want {
				inode = "77"
			}
			if err := os.Symlink("socket:["+inode+"]", filepath.Join(dir, "fd", "0")); err != nil {
				t.Fatal(err)
			}
			detector, hits := serviceDetector(root, nil)

			detector.Handle(procExec(500, 0, "/usr/bin/dash", 400, 1))

			if _, got := serviceHitFor(hits.all(), 500); got != c.want {
				t.Errorf("hit %v, want %v", got, c.want)
			}
		})
	}
}
