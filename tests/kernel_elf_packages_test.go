//go:build kerneltest

package tests

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/AuditWard/auditward-agent/internal/inventory"
)

// AC-host-elf-packages-5
func TestKernelMappingIteratorSaysItScannedOnlyAfterAScan(t *testing.T) {
	mappings := startMappings(t)
	if mappings == nil {
		return
	}
	if mappings.Scanned() {
		t.Fatal("the mapping iterator says it scanned before any scan")
	}

	if err := mappings.Scan(); err != nil {
		t.Fatal(err)
	}

	if !mappings.Scanned() {
		t.Error("the mapping iterator does not say it scanned after a scan")
	}
}

// AC-host-elf-packages-1 AC-host-elf-packages-2
func TestKernelHostsCLibraryPackageOwnsAnELFFileAndNoKernelPackageIsClaimed(t *testing.T) {
	packages, err := inventory.Collector{Root: "/", Rpm: inventory.QueryRpm}.ELFPackages(context.Background())
	if errors.Is(err, inventory.ErrNoPackageManager) {
		t.Log("no dpkg status file and no rpm; the ELF pass is covered by the unit tests")
		return
	}
	if err != nil {
		t.Fatal(err)
	}

	if !slices.ContainsFunc(packages, func(p inventory.Package) bool { return p.Name == "libc6" || p.Name == "glibc" }) {
		t.Errorf("%d ELF packages without the C library's package", len(packages))
	}
	for _, found := range packages {
		if strings.HasPrefix(found.Name, "linux-") || strings.HasPrefix(found.Name, "kernel") ||
			strings.Contains(found.Name, "firmware") || strings.Contains(found.Name, "microcode") {
			t.Errorf("%s was claimed as owning an ELF file", found.Name)
		}
	}
	pairs := make([][2]string, 0, len(packages))
	for _, found := range packages {
		pairs = append(pairs, [2]string{found.Name, found.Version})
	}
	encoded, err := json.Marshal(pairs)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("%d installed packages own an ELF file; as name and version pairs they take %d bytes", len(packages), len(encoded))
}
