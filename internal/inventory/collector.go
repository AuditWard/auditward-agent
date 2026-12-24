package inventory

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

type Manager string

const (
	Dpkg Manager = "dpkg"
	Rpm  Manager = "rpm"
)

const (
	dpkgStatusPath    = "var/lib/dpkg/status"
	osReleasePath     = "etc/os-release"
	osReleaseFallback = "usr/lib/os-release"
	kernelPath        = "proc/sys/kernel/osrelease"
	hostnamePath      = "proc/sys/kernel/hostname"
	defaultHostname   = "localhost"
	databaseBytes     = 64 << 20
	smallFileBytes    = 64 << 10
)

// The files dpkg and the rpm database backends (sqlite, Berkeley DB, ndb) rewrite when packages change.
var packageDatabases = []string{
	dpkgStatusPath,
	"var/lib/rpm/rpmdb.sqlite",
	"var/lib/rpm/Packages",
	"var/lib/rpm/Packages.db",
	"usr/lib/sysimage/rpm/rpmdb.sqlite",
	"usr/lib/sysimage/rpm/Packages.db",
}

var (
	ErrNoPackageManager = errors.New("no dpkg status file and no rpm on this host")
	ErrNoPackages       = errors.New("the package database lists no installed package")
)

// SourceVersion is set only where dpkg names a source version other than the binary's own.
type Package struct {
	Name          string `json:"name"`
	Version       string `json:"version"`
	Source        string `json:"source"`
	SourceVersion string `json:"source_version,omitempty"`
	Architecture  string `json:"architecture"`
}

type Host struct {
	Hostname     string
	Distribution string
	Release      string
	Kernel       string
	Architecture string
}

type Snapshot struct {
	PackageManager Manager   `json:"package_manager"`
	Distribution   string    `json:"distribution"`
	Release        string    `json:"release"`
	Kernel         string    `json:"kernel"`
	Packages       []Package `json:"packages"`
}

// Collector reads the host under Root ("/" on a real host). Rpm lists rpm packages; nil runs QueryRpm. RpmFiles lists
// every file rpm installed with its package; nil runs QueryRpmFiles.
type Collector struct {
	Root     string
	Rpm      func(ctx context.Context) ([]byte, error)
	RpmFiles func(ctx context.Context) ([]byte, error)
}

// Architecture names a Go architecture the way uname -m does.
func Architecture(goarch string) string {
	switch goarch {
	case "amd64":
		return "x86_64"
	case "arm64":
		return "aarch64"
	}
	return goarch
}

func (c Collector) path(name string) string {
	root := c.Root
	if root == "" {
		root = "/"
	}
	return filepath.Join(root, name)
}

func readBounded(path string, limit int64) ([]byte, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("%s is larger than %d bytes", path, limit)
	}
	return data, nil
}

func (c Collector) osRelease() OsRelease {
	for _, name := range []string{osReleasePath, osReleaseFallback} {
		if data, err := readBounded(c.path(name), smallFileBytes); err == nil {
			return ParseOsRelease(data)
		}
	}
	return ParseOsRelease(nil)
}

func (c Collector) Host() (Host, error) {
	data, err := readBounded(c.path(kernelPath), smallFileBytes)
	if err != nil {
		return Host{}, fmt.Errorf("reading the running kernel version: %w", err)
	}
	kernel := Clean(string(data), KernelLength)
	if kernel == "" {
		return Host{}, errors.New("the running kernel version is blank")
	}
	hostname := ""
	if data, err := readBounded(c.path(hostnamePath), smallFileBytes); err == nil {
		hostname = Clean(string(data), HostnameLength)
	}
	if hostname == "" {
		hostname = defaultHostname
	}
	release := c.osRelease()
	return Host{
		Hostname:     hostname,
		Distribution: release.ID,
		Release:      release.VersionID,
		Kernel:       kernel,
		Architecture: Architecture(runtime.GOARCH),
	}, nil
}

func (c Collector) packages(ctx context.Context) (Manager, []Package, error) {
	status, err := readBounded(c.path(dpkgStatusPath), databaseBytes)
	if err == nil {
		return Dpkg, ParseDpkgStatus(status), nil
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return "", nil, fmt.Errorf("reading the dpkg status file: %w", err)
	}
	query := c.Rpm
	if query == nil {
		query = QueryRpm
	}
	output, err := query(ctx)
	if errors.Is(err, ErrNoRpm) {
		return "", nil, ErrNoPackageManager
	}
	if err != nil {
		return "", nil, err
	}
	return Rpm, ParseRpmQuery(output), nil
}

// Snapshot lists the host's packages, from dpkg when its status file exists and from rpm otherwise.
func (c Collector) Snapshot(ctx context.Context) (Snapshot, error) {
	host, err := c.Host()
	if err != nil {
		return Snapshot{}, err
	}
	manager, packages, err := c.packages(ctx)
	if err != nil {
		return Snapshot{}, err
	}
	if len(packages) == 0 {
		return Snapshot{}, ErrNoPackages
	}
	return Snapshot{
		PackageManager: manager,
		Distribution:   host.Distribution,
		Release:        host.Release,
		Kernel:         host.Kernel,
		Packages:       packages,
	}, nil
}

// Fingerprint changes when a package database file appears, goes, or changes size or modification time.
func (c Collector) Fingerprint() string {
	var fingerprint strings.Builder
	for _, name := range packageDatabases {
		if info, err := os.Stat(c.path(name)); err == nil {
			fmt.Fprintf(&fingerprint, "%s %d %d\n", name, info.Size(), info.ModTime().UnixNano())
		}
	}
	return fingerprint.String()
}
