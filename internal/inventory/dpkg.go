package inventory

import "strings"

// Package states in which dpkg has put the package's files on disk.
var dpkgFilesOnDisk = map[string]bool{
	"installed":        true,
	"half-installed":   true,
	"unpacked":         true,
	"half-configured":  true,
	"triggers-awaited": true,
	"triggers-pending": true,
}

type dpkgStanza struct {
	name         string
	status       string
	version      string
	architecture string
	source       string
}

// ParseDpkgStatus lists the packages in a /var/lib/dpkg/status file whose files are on disk.
func ParseDpkgStatus(data []byte) []Package {
	var packages []Package
	var stanza dpkgStanza
	flush := func() {
		if found, ok := stanza.pkg(); ok {
			packages = append(packages, found)
		}
		stanza = dpkgStanza{}
	}
	for _, line := range strings.Split(string(data), "\n") {
		if strings.TrimSpace(line) == "" {
			flush()
			continue
		}
		if line[0] == ' ' || line[0] == '\t' {
			continue
		}
		key, value, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		value = strings.TrimSpace(value)
		switch strings.ToLower(strings.TrimSpace(key)) {
		case "package":
			stanza.name = value
		case "status":
			stanza.status = value
		case "version":
			stanza.version = value
		case "architecture":
			stanza.architecture = value
		case "source":
			stanza.source = value
		}
	}
	flush()
	return packages
}

func (s dpkgStanza) pkg() (Package, bool) {
	states := strings.Fields(s.status)
	if len(states) != 3 || !dpkgFilesOnDisk[states[2]] {
		return Package{}, false
	}
	found := Package{Name: s.name, Version: s.version, Source: dpkgSource(s.source, s.name), Architecture: s.architecture}
	if version := dpkgSourceVersion(s.source); version != s.version && fits(version, PackageTextLength) {
		found.SourceVersion = version
	}
	return found, found.fits()
}

// A Source field may carry the source version in parentheses ("glibc (2.39-0ubuntu8.3)"); advisories key on the name.
func dpkgSource(field string, name string) string {
	words := strings.Fields(field)
	if len(words) == 0 || strings.HasPrefix(words[0], "(") {
		return name
	}
	return words[0]
}

func dpkgSourceVersion(field string) string {
	_, rest, _ := strings.Cut(field, "(")
	version, _, closed := strings.Cut(rest, ")")
	if !closed {
		return ""
	}
	return strings.TrimSpace(version)
}
