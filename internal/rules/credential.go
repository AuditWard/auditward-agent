package rules

import (
	"path"
	"slices"
	"strings"

	"github.com/AuditWard/auditward-agent/internal/sensor"
)

const (
	etcFolder          = "etc"
	sudoersFolder      = "sudoers.d"
	sshFolder          = ".ssh"
	identityFilePrefix = "id_"
	publicKeySuffix    = ".pub"
	// sudo skips the files of sudoers.d whose name holds a dot or ends in a tilde, so writing one grants nothing.
	sudoSkippedChars  = "."
	sudoSkippedSuffix = "~"
)

var (
	etcCredentials = []string{"shadow", "gshadow", "sudoers", "passwd", "group", sudoersFolder}
	sshKeyFiles    = []string{"authorized_keys", "authorized_keys2"}
)

// CredentialFile is the credential_file_write match on the last components of the path the sensor resolved, so a
// bind mount or a container's root still matches: the account, password and sudo files in a folder named etc, a file
// sudo reads from etc/sudoers.d, in any .ssh folder the authorized keys and the private keys named id_*, and the .ssh
// and etc/sudoers.d folders themselves, which a link or rename can swap whole.
func CredentialFile(file string) bool {
	rest, name := path.Split(file)
	rest = strings.TrimSuffix(rest, "/")
	rest, folder := path.Split(rest)
	grandparent := path.Base(rest)
	switch {
	case name == "":
		return false
	case name == sshFolder:
		return true
	case folder == etcFolder:
		return slices.Contains(etcCredentials, name)
	case folder == sudoersFolder && grandparent == etcFolder:
		return !strings.Contains(name, sudoSkippedChars) && !strings.HasSuffix(name, sudoSkippedSuffix)
	case folder == sshFolder:
		return slices.Contains(sshKeyFiles, name) ||
			strings.HasPrefix(name, identityFilePrefix) && !strings.HasSuffix(name, publicKeySuffix)
	}
	return false
}

// fileWrite is the credential_file_write rule. The writer is named from the table or /proc, since the event carries
// only its pid. Writes by the agent, by a root package manager of the host or under one, and by a program a
// per-project exception names are not reported.
func (d *Detector) fileWrite(event sensor.Event) {
	if !d.Switches.On(CredentialFileWrite) || event.Truncated || !CredentialFile(event.File) || d.fromAgent(event) {
		return
	}
	event = d.named(event)
	if d.excepted(CredentialFileWrite, event) {
		return
	}
	args := d.commandLine(event.PID)
	if d.hostInstall(event, args) {
		return
	}
	chain, _ := d.chain(event, false)
	hit := d.hit(CredentialFileWrite, chain, args)
	hit.File = capText(event.File, MaxExecutable)
	d.Report(hit)
}

// hostInstall answers whether a root package manager made the write, itself or as an ancestor, with the writer and
// every package manager among its ancestors in the host's mount namespace: a container's root can name any program
// dpkg, so a package manager there excuses nothing.
func (d *Detector) hostInstall(event sensor.Event, args []string) bool {
	if event.Deleted || !d.inHostNS(event.MountNS) {
		return false
	}
	installer := Installer(event.Path, event.UID, args)
	for _, pid := range event.Parents {
		ancestor, ok := d.process(pid)
		if !ok {
			break
		}
		if !Installer(ancestor.executable, ancestor.uid, d.commandLine(pid)) {
			continue
		}
		if ancestor.deleted || !d.inHostNS(ancestor.mountNS) {
			return false
		}
		installer = true
	}
	return installer
}

// fromAgent answers whether the agent or one of its children raised an event.
func (d *Detector) fromAgent(event sensor.Event) bool {
	return d.Self != 0 && (event.PID == d.Self || len(event.Parents) > 0 && event.Parents[0] == d.Self)
}

// named gives an event that carries no executable its process's, from the table or /proc, or else the process's name
// in brackets.
func (d *Detector) named(event sensor.Event) sensor.Event {
	if known, ok := d.process(event.PID); ok {
		event.Path, event.MountNS, event.Deleted = known.executable, known.mountNS, known.deleted
	} else {
		event.Path = "[" + event.Comm + "]"
	}
	return event
}
