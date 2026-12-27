package rules

import (
	"bufio"
	"bytes"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/AuditWard/auditward-agent/internal/inventory"
	"github.com/AuditWard/auditward-agent/internal/sensor"
)

const (
	// ListenerTTL is how long the agent reuses one answer of the socket iterator.
	ListenerTTL = 5 * time.Second
	// MaxServiceDepth is how many ancestors above a shell may hold the listener.
	MaxServiceDepth = 3
	// MaxSocketTableBytes is how much of one /proc/<pid>/net socket table the agent reads looking for a socket.
	MaxSocketTableBytes = 16 << 20
	busybox             = "busybox"
	socketLink          = "socket:["
	mountLink           = "mnt:["
	protocolAttribute   = "system.sockprotoname"
	initPID             = 1
	localField          = 1
	remoteField         = 2
	inodeField          = 9
)

var (
	shellName       = regexp.MustCompile(`^(?:(?:a|ba|rba|da|z|k|mk|c|tc|hu)?sh(?:-?[0-9][0-9.]*)?|fish)$`)
	interpreterName = regexp.MustCompile(`^(?:(?:` + pythonNames + `|pypy|perl|ruby|php|lua|luajit)(?:-?[0-9][0-9.]*)?|node|nodejs)$`)
	excludedNames   = []string{
		"sshd", "sshd-session", "sshd-auth", "login", "cron", "crond", "systemd", "containerd", "runc", "crun", "dockerd",
		"conmon", "crio", "dhclient", "dhcpcd", "master",
	}
	excludedPrefixes = []string{"systemd-", "containerd-shim"}
	// Folders only root can write to on the host, so a program there running as root was put there by root.
	systemFolders = []string{
		"/usr/sbin/", "/usr/bin/", "/sbin/", "/bin/", "/usr/lib/", "/lib/", "/usr/libexec/", "/usr/local/sbin/",
		"/usr/local/bin/",
	}
	socketTables = []string{"tcp", "tcp6", "udp", "udp6"}
	// The kernel's names for inet sockets in the system.sockprotoname attribute, and the table each is listed in.
	protocolTables = map[string]string{"TCP": "tcp", "TCPv6": "tcp6", "UDP": "udp", "UDPv6": "udp6"}
	stdioFDs       = []string{"0", "1"}
)

// IsShell tells whether a program's file name is a shell's.
func IsShell(name string) bool {
	return shellName.MatchString(name)
}

type listenerOwner struct {
	path    string
	mountNS uint32
}

type listeningPort struct {
	protocol inventory.Protocol
	port     int
}

// listenerSet is one answer of the socket iterator: the processes holding a listener, and the ports pid 1 listens on.
type listenerSet struct {
	owners    map[uint32]listenerOwner
	initPorts map[listeningPort]bool
}

// ShellOrInterpreter answers whether an exec is one the network_service_shell rule checks: a shell or a script
// interpreter by the base name of its executable, version suffixes included, or busybox run as a shell, which only its
// arguments tell.
func ShellOrInterpreter(executable string, args []string) bool {
	if executable == "" {
		return false
	}
	name := strings.TrimPrefix(path.Base(executable), memfdName)
	if name == busybox {
		return busyboxShell(args)
	}
	return shellName.MatchString(name) || interpreterName.MatchString(name)
}

func busyboxShell(args []string) bool {
	if len(args) == 0 {
		return false
	}
	first := path.Base(args[0])
	if shellName.MatchString(first) {
		return true
	}
	return first == busybox && len(args) > 1 && shellName.MatchString(path.Base(args[1]))
}

// ExcludedParent answers whether a program may stop the network_service_shell walk: one run by root from a system
// folder whose name is sshd, login, cron, systemd, a container runtime's, a DHCP client's or postfix's master. A user
// can name a program sshd, but cannot run it as root from those folders. The detector also requires the host's mount
// namespace, since a container's root owns the container's own /usr/sbin.
func ExcludedParent(executable string, uid uint32) bool {
	if uid != 0 {
		return false
	}
	executable = strings.TrimSuffix(executable, deletedSuffix)
	if !slices.ContainsFunc(systemFolders, func(folder string) bool { return strings.HasPrefix(executable, folder) }) {
		return false
	}
	name := path.Base(executable)
	return slices.Contains(excludedNames, name) ||
		slices.ContainsFunc(excludedPrefixes, func(prefix string) bool { return strings.HasPrefix(name, prefix) })
}

// SocketTable names the /proc/net table that lists sockets of a protocol as the kernel names it in
// system.sockprotoname; none for a socket that is not TCP or UDP.
func SocketTable(protocol string) (string, bool) {
	table, ok := protocolTables[protocol]
	return table, ok
}

// serviceShell runs the network_service_shell rule on a shell or interpreter: an inet socket on its stdin or stdout,
// with that socket's remote end, or a listener held by it or one of its first MaxServiceDepth ancestors.
func (d *Detector) serviceShell(event sensor.Event) (bool, *Remote) {
	if found, remote := d.reverseShell(event); found {
		return true, remote
	}
	return d.underListener(event), nil
}

// reverseShell takes the inet socket the exec program found on fd 0 or 1, which needs no access to the process. Only
// when the event has none does it read where fds 0 and 1 point, which the kernel allows the agent for its own user's
// processes only; a socket counts only when the process's own network namespace lists it as TCP or UDP, so the Unix
// sockets journald and ssh hand out do not.
func (d *Detector) reverseShell(event sensor.Event) (bool, *Remote) {
	if socket := event.Stdio; socket != nil {
		var remote *Remote
		if socket.RemotePort != 0 {
			remote = &Remote{IP: socket.Remote.Unmap().String(), Port: socket.RemotePort}
		}
		return d.reverseVerdict(event, listeningPort{protocol: socket.Protocol, port: int(socket.LocalPort)}), remote
	}
	dir := filepath.Join(d.Proc, strconv.FormatUint(uint64(event.PID), 10))
	checked := ""
	for _, fd := range stdioFDs {
		link := filepath.Join(dir, "fd", fd)
		target, err := os.Readlink(link)
		if err != nil {
			continue
		}
		inode, socket := strings.CutPrefix(target, socketLink)
		inode, closed := strings.CutSuffix(inode, "]")
		if !socket || !closed || inode == checked {
			continue
		}
		checked = inode
		found, local, remote := inetSocket(dir, link, inode)
		if !found {
			continue
		}
		return d.reverseVerdict(event, local), remote
	}
	return false, nil
}

// reverseVerdict decides on a shell with an inet socket on stdin or stdout. A parent that is pid 1 only suppresses it
// when pid 1 listens on the socket's local port, as systemd does for a socket unit with Accept=yes; a shell reparented
// to pid 1 by setsid, nohup or a double fork still counts. Any other excluded parent suppresses it.
func (d *Detector) reverseVerdict(event sensor.Event, local listeningPort) bool {
	if len(event.Parents) == 0 {
		return true
	}
	parent := event.Parents[0]
	if parent == initPID {
		set := d.listeningSet()
		return set == nil || !set.initPorts[local]
	}
	return !d.excludedAncestor(parent, nil)
}

// inetSocket finds a socket inode in the process's /proc/<pid>/net tables, in the one table its protocol names when
// the kernel tells it, and answers its local port and its remote end, nil when it has none.
func inetSocket(dir string, link string, inode string) (bool, listeningPort, *Remote) {
	tables := socketTables
	if protocol, ok := socketProtocol(link); ok {
		table, inet := SocketTable(protocol)
		if !inet {
			return false, listeningPort{}, nil
		}
		tables = []string{table}
	}
	for _, table := range tables {
		file, err := os.Open(filepath.Join(dir, "net", table))
		if err != nil {
			continue
		}
		found, local, remote := findSocket(bufio.NewScanner(io.LimitReader(file, MaxSocketTableBytes)), inode)
		file.Close()
		if found {
			local.protocol = inventory.TCP
			if strings.HasPrefix(table, string(inventory.UDP)) {
				local.protocol = inventory.UDP
			}
			return true, local, remote
		}
	}
	return false, listeningPort{}, nil
}

func socketProtocol(link string) (string, bool) {
	buffer := make([]byte, 32)
	size, err := syscall.Getxattr(link, protocolAttribute, buffer)
	if err != nil || size <= 0 {
		return "", false
	}
	return string(bytes.TrimRight(buffer[:size], "\x00")), true
}

func findSocket(scanner *bufio.Scanner, inode string) (bool, listeningPort, *Remote) {
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) <= inodeField || fields[inodeField] != inode {
			continue
		}
		var local listeningPort
		if _, port, ok := inventory.ProcEndpoint([]byte(fields[localField])); ok {
			local.port = port
		}
		address, port, ok := inventory.ProcEndpoint([]byte(fields[remoteField]))
		if !ok {
			return true, local, nil
		}
		return true, local, &Remote{IP: address.Unmap().String(), Port: uint16(port)}
	}
	return false, listeningPort{}, nil
}

// underListener walks the process and its first MaxServiceDepth ancestors by pid, stopping at pid 1 or an excluded
// parent. A worker run with its listening parent's own executable (uvicorn, Node cluster) is skipped.
func (d *Detector) underListener(event sensor.Event) bool {
	set := d.listeningSet()
	if set == nil {
		return false
	}
	if len(event.Parents) > 0 {
		parent := event.Parents[0]
		_, listens := set.owners[parent]
		if ancestor, ok := d.resolve(parent, set); listens && ok &&
			strings.TrimSuffix(ancestor.executable, deletedSuffix) == strings.TrimSuffix(event.Path, deletedSuffix) {
			return false
		}
	}
	steps := append([]uint32{event.PID}, event.Parents[:min(MaxServiceDepth, len(event.Parents))]...)
	for index, pid := range steps {
		if index > 0 && (pid == initPID || d.excludedAncestor(pid, set)) {
			return false
		}
		if _, ok := set.owners[pid]; ok {
			return true
		}
	}
	return false
}

// resolve answers an ancestor's process; one known only by its name in brackets takes the socket iterator's path and
// mount namespace when it holds a listener.
func (d *Detector) resolve(pid uint32, set *listenerSet) (process, bool) {
	ancestor, ok := d.process(pid)
	if !ok || set == nil {
		return ancestor, ok
	}
	if owner, listens := set.owners[pid]; listens && strings.HasPrefix(ancestor.executable, "[") && owner.path != "" {
		ancestor.executable, ancestor.mountNS = owner.path, owner.mountNS
	}
	return ancestor, true
}

// excludedAncestor answers whether an ancestor is an excluded parent running in the host's mount namespace.
func (d *Detector) excludedAncestor(pid uint32, set *listenerSet) bool {
	ancestor, ok := d.resolve(pid, set)
	if !ok || !ExcludedParent(ancestor.executable, ancestor.uid) {
		return false
	}
	return d.inHostNS(ancestor.mountNS)
}

// hostMountNS answers the host's mount namespace, 0 while it is unknown; once read it is kept.
func (d *Detector) hostMountNS() uint32 {
	if d.hostNS != 0 || d.HostMountNS == nil {
		return d.hostNS
	}
	if namespace, err := d.HostMountNS(); err == nil {
		d.hostNS = namespace
	}
	return d.hostNS
}

// mountNamespace reads a /proc/<pid>/ns/mnt link, 0 when it cannot.
func mountNamespace(link string) uint32 {
	target, err := os.Readlink(link)
	if err != nil {
		return 0
	}
	number, found := strings.CutPrefix(target, mountLink)
	number, closed := strings.CutSuffix(number, "]")
	if !found || !closed {
		return 0
	}
	namespace, err := strconv.ParseUint(number, 10, 32)
	if err != nil {
		return 0
	}
	return uint32(namespace)
}

// listeningSet answers the socket iterator's listeners, read at most once per ListenerTTL. A failed read counts as
// none until it expires.
func (d *Detector) listeningSet() *listenerSet {
	if d.Listening == nil {
		return nil
	}
	now := d.Now()
	if d.listenersRead && !now.Before(d.listenersAt) && now.Sub(d.listenersAt) < ListenerTTL {
		return d.listeners
	}
	d.listenersRead, d.listenersAt, d.listeners = true, now, nil
	sockets, err := d.Listening()
	if err != nil {
		return nil
	}
	set := &listenerSet{owners: make(map[uint32]listenerOwner, len(sockets)), initPorts: map[listeningPort]bool{}}
	for _, socket := range sockets {
		if set.owners[socket.PID].path == "" {
			set.owners[socket.PID] = listenerOwner{path: socket.Executable.Path, mountNS: socket.Executable.MountNS}
		}
		if socket.PID == initPID {
			set.initPorts[listeningPort{protocol: socket.Protocol, port: int(socket.Port)}] = true
		}
	}
	d.listeners = set
	return set
}
