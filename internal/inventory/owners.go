package inventory

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
)

const (
	dpkgInfoDir       = "var/lib/dpkg/info"
	dpkgListSuffix    = ".list"
	dpkgArchSeparator = ":"
	// RpmFilesFormat prints one line per installed file: its path, then the fields RpmQueryFormat prints.
	RpmFilesFormat = "[%{FILENAMES}\t" + RpmQueryFormat + "]"
)

// fileMatcher tells whether a path a package lists is one of the wanted paths, which the kernel resolved: the listed
// path's directory is resolved through symlinks under root, so /lib/x matches /usr/lib/x on a merged-/usr system.
type fileMatcher struct {
	root  string
	paths map[string]bool
	bases map[string]bool
	dirs  map[string]string
}

func newFileMatcher(root string, paths []string) *fileMatcher {
	matcher := &fileMatcher{root: root, paths: map[string]bool{}, bases: map[string]bool{}, dirs: map[string]string{}}
	for _, wanted := range paths {
		matcher.paths[wanted] = true
		matcher.bases[path.Base(wanted)] = true
	}
	return matcher
}

func (m *fileMatcher) resolved(dir string) string {
	if known, ok := m.dirs[dir]; ok {
		return known
	}
	resolved := dir
	if real, err := filepath.EvalSymlinks(filepath.Join(m.root, dir)); err == nil {
		if relative, err := filepath.Rel(m.root, real); err == nil && filepath.IsLocal(relative) {
			resolved = path.Join("/", filepath.ToSlash(relative))
		}
	}
	m.dirs[dir] = resolved
	return resolved
}

// match answers the wanted path a listed path names, if any.
func (m *fileMatcher) match(listed string) (string, bool) {
	base := path.Base(listed)
	if !m.bases[base] {
		return "", false
	}
	if m.paths[listed] {
		return listed, true
	}
	wanted := path.Join(m.resolved(path.Dir(listed)), base)
	return wanted, m.paths[wanted]
}

// Owners maps each of the given absolute paths that an installed package lists to every package listing it, sorted,
// from dpkg's file lists when its status file exists and from rpm's file database otherwise.
func (c Collector) Owners(ctx context.Context, paths []string) (map[string][]Package, error) {
	matcher := newFileMatcher(c.path(""), paths)
	status, err := readBounded(c.path(dpkgStatusPath), databaseBytes)
	if err == nil {
		return c.dpkgOwners(ParseDpkgStatus(status), matcher)
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("reading the dpkg status file: %w", err)
	}
	output, err := c.rpmFiles(ctx)
	if err != nil {
		return nil, err
	}
	return rpmOwners(output, matcher), nil
}

// rpmFiles lists every file rpm installed with its package, ErrNoPackageManager without rpm.
func (c Collector) rpmFiles(ctx context.Context) ([]byte, error) {
	query := c.RpmFiles
	if query == nil {
		query = QueryRpmFiles
	}
	output, err := query(ctx)
	if errors.Is(err, ErrNoRpm) {
		return nil, ErrNoPackageManager
	}
	return output, err
}

type dpkgName struct {
	name         string
	architecture string
}

// eachDpkgList hands every info/<package>[:<arch>].list file, in name order, to visit until visit answers false.
func (c Collector) eachDpkgList(visit func(name dpkgName, list []byte) bool) error {
	entries, err := os.ReadDir(c.path(dpkgInfoDir))
	if err != nil {
		return fmt.Errorf("reading the dpkg file lists: %w", err)
	}
	for _, entry := range entries {
		stem, ok := strings.CutSuffix(entry.Name(), dpkgListSuffix)
		if !ok || !entry.Type().IsRegular() {
			continue
		}
		list, err := readBounded(filepath.Join(c.path(dpkgInfoDir), entry.Name()), databaseBytes)
		if err != nil {
			return err
		}
		name, architecture, _ := strings.Cut(stem, dpkgArchSeparator)
		if !visit(dpkgName{name, architecture}, list) {
			return nil
		}
	}
	return nil
}

// installedOwners keeps the installed packages whose file list is among owners, sorted.
func installedOwners(installed []Package, owners map[dpkgName]bool) []Package {
	var found []Package
	for _, candidate := range installed {
		if owners[dpkgName{candidate.Name, candidate.Architecture}] || owners[dpkgName{candidate.Name, ""}] {
			found = append(found, candidate)
		}
	}
	return sortedPackages(found)
}

// dpkgOwners reads every file list and keeps, for each wanted path, the installed packages whose list names it.
func (c Collector) dpkgOwners(installed []Package, matcher *fileMatcher) (map[string][]Package, error) {
	listers := map[string]map[dpkgName]bool{}
	err := c.eachDpkgList(func(name dpkgName, list []byte) bool {
		for _, wanted := range listedPaths(list, matcher) {
			if listers[wanted] == nil {
				listers[wanted] = map[dpkgName]bool{}
			}
			listers[wanted][name] = true
		}
		return true
	})
	if err != nil {
		return nil, err
	}
	owners := map[string][]Package{}
	for wanted, names := range listers {
		if found := installedOwners(installed, names); len(found) > 0 {
			owners[wanted] = found
		}
	}
	return owners, nil
}

func listedPaths(list []byte, matcher *fileMatcher) []string {
	var found []string
	scanner := bufio.NewScanner(bytes.NewReader(list))
	scanner.Buffer(nil, len(list)+1)
	for scanner.Scan() {
		if wanted, ok := matcher.match(scanner.Text()); ok {
			found = append(found, wanted)
		}
	}
	return found
}

// rpmOwners reads the output of rpm -qa --queryformat RpmFilesFormat.
func rpmOwners(output []byte, matcher *fileMatcher) map[string][]Package {
	owners := map[string][]Package{}
	for _, line := range strings.Split(string(output), "\n") {
		listed, fields, ok := strings.Cut(line, "\t")
		if !ok {
			continue
		}
		if wanted, ok := matcher.match(listed); ok {
			owners[wanted] = append(owners[wanted], ParseRpmQuery([]byte(fields))...)
		}
	}
	for wanted, found := range owners {
		if found = sortedPackages(found); len(found) > 0 {
			owners[wanted] = found
		} else {
			delete(owners, wanted)
		}
	}
	return owners
}

func sortedPackages(packages []Package) []Package {
	slices.SortFunc(packages, func(a, b Package) int {
		return cmp.Or(cmp.Compare(a.Name, b.Name), cmp.Compare(a.Version, b.Version), cmp.Compare(a.Architecture, b.Architecture),
			cmp.Compare(a.Source, b.Source))
	})
	return slices.Compact(packages)
}

// QueryRpmFiles runs rpm -qa to list every installed file with its package.
func QueryRpmFiles(ctx context.Context) ([]byte, error) {
	return queryRpm(ctx, RpmPaths(), RpmFilesFormat)
}
