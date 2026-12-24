package tests

import (
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"

	"github.com/AuditWard/auditward-agent/internal/inventory"
)

func assertFitText(t *testing.T, field string, value string, limit int, blankAllowed bool) {
	t.Helper()
	if value == "" && !blankAllowed {
		t.Errorf("%s is blank", field)
	}
	if !utf8.ValidString(value) {
		t.Errorf("%s is not valid UTF-8: %q", field, value)
	}
	if utf8.RuneCountInString(value) > limit {
		t.Errorf("%s has %d characters, over %d", field, utf8.RuneCountInString(value), limit)
	}
	if strings.TrimSpace(value) != value {
		t.Errorf("%s has surrounding space: %q", field, value)
	}
	for _, r := range value {
		if unicode.IsControl(r) {
			t.Errorf("%s holds a control character: %q", field, value)
		}
	}
}

func assertFitPackages(t *testing.T, packages []inventory.Package) {
	t.Helper()
	for _, p := range packages {
		assertFitText(t, "name", p.Name, inventory.PackageTextLength, false)
		assertFitText(t, "version", p.Version, inventory.PackageTextLength, false)
		assertFitText(t, "source", p.Source, inventory.PackageTextLength, false)
		assertFitText(t, "architecture", p.Architecture, inventory.ArchitectureLength, false)
	}
}

// AC-host-agent-skeleton-9
func FuzzParseDpkgStatus(f *testing.F) {
	f.Add([]byte(dpkgStatus))
	f.Add([]byte("Package: a\nStatus: install ok installed\nVersion: 1\nArchitecture: all\nSource: b (1)\n"))
	f.Add([]byte("Package:\nStatus:\n\n\n Source: (\n:\n"))
	f.Add([]byte("Package: x\x00\nStatus: install ok installed\nVersion: \xff\nArchitecture: amd64\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		assertFitPackages(t, inventory.ParseDpkgStatus(data))
	})
}

// AC-host-agent-skeleton-9
func FuzzParseRpmQuery(f *testing.F) {
	f.Add([]byte(rpmOutput))
	f.Add([]byte("a\t(none)\t1\t1\tx86_64\t-.src.rpm\n"))
	f.Add([]byte("a\t\t\t\t\t\n\t\t\t\t\t\n"))
	f.Add([]byte("a\t1\t\xff\t1\tnoarch\ta-1-1.nosrc.rpm"))
	f.Fuzz(func(t *testing.T, data []byte) {
		assertFitPackages(t, inventory.ParseRpmQuery(data))
	})
}

// AC-host-agent-skeleton-9
func FuzzParseOsRelease(f *testing.F) {
	f.Add([]byte(ubuntu))
	f.Add([]byte("ID=\"unterminated\nVERSION_ID='x\"\n"))
	f.Add([]byte("ID=\"\\\"\nID='\n=\n"))
	f.Add([]byte("ID=\x00\xff\nVERSION_ID=\" \t \"\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		release := inventory.ParseOsRelease(data)
		assertFitText(t, "ID", release.ID, inventory.DistributionLength, false)
		assertFitText(t, "VERSION_ID", release.VersionID, inventory.ReleaseLength, true)
	})
}
