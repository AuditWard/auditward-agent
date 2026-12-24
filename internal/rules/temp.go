package rules

import (
	"path"
	"regexp"
	"slices"
	"strings"
)

const (
	// pythonNames matches the base names of the Python interpreters, before any version suffix.
	pythonNames   = `(?:platform-)?python`
	memfdName     = "memfd:"
	memfdPrefix   = "/" + memfdName
	deletedSuffix = " (deleted)"
)

var (
	tempFolders = []string{"/tmp/", "/var/tmp/", "/dev/shm/"}
	// Package managers run their scripts through a shell, so any ancestor counts. These are the kernel's resolved
	// paths, which an unprivileged user cannot plant.
	packageManagers = []string{
		"/usr/bin/dpkg", "/usr/bin/apt", "/usr/bin/apt-get", "/usr/bin/aptitude", "/usr/bin/rpm", "/usr/bin/dnf5",
		"/usr/bin/microdnf", "/usr/bin/zypper",
	}
	// These run under Python, so they are known by the script in the interpreter's command line.
	packageManagerScripts = []string{"/usr/bin/dnf", "/usr/bin/dnf-3", "/usr/bin/yum", "/usr/bin/unattended-upgrade"}
	pythonName            = regexp.MustCompile(`^` + pythonNames + `[0-9.]*$`)
	// Only an interpreter installed by the distribution counts, not a copy a user put elsewhere.
	interpreterFolders = []string{"/usr/bin", "/usr/libexec"}
)

// FromTemp is the exec_from_temp match: a program run from /tmp, /var/tmp or /dev/shm, from a memfd, or from a file
// deleted before it ran.
func FromTemp(executable string, deleted bool) bool {
	if executable == "" {
		return false
	}
	if deleted || strings.HasPrefix(executable, memfdPrefix) {
		return true
	}
	for _, folder := range tempFolders {
		if strings.HasPrefix(executable, folder) {
			return true
		}
	}
	return false
}

// Installer answers whether a process is a package manager: one run by root, either a package manager's own
// executable, or a distribution Python whose first argument that is not a flag is a package manager's script. A user
// can run dpkg or rpm on a database of their own, so only root's count.
func Installer(executable string, uid uint32, args []string) bool {
	if uid != 0 {
		return false
	}
	executable = strings.TrimSuffix(executable, deletedSuffix)
	if slices.Contains(packageManagers, executable) {
		return true
	}
	if !pythonName.MatchString(path.Base(executable)) || !slices.Contains(interpreterFolders, path.Dir(executable)) {
		return false
	}
	for _, arg := range args[min(1, len(args)):] {
		if !strings.HasPrefix(arg, "-") {
			return slices.Contains(packageManagerScripts, arg)
		}
	}
	return false
}
