package tests

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/AuditWard/auditward-agent/internal/client"
	"github.com/AuditWard/auditward-agent/internal/inventory"
	"github.com/AuditWard/auditward-agent/internal/sensor"
)

const (
	elfRelocatable = 1
	elfExecutable  = 2
	elfShared      = 3
)

// elfHeader is the start of a little-endian 64-bit ELF file of the given type, padded past the 18 bytes the agent reads.
func elfHeader(fileType uint16) string {
	header := []byte{0x7f, 'E', 'L', 'F', 2, 1, 1}
	header = append(header, make([]byte, 9)...)
	header = binary.LittleEndian.AppendUint16(header, fileType)
	return string(append(header, make([]byte, 46)...))
}

func dpkgEntry(name string, architecture string, version string) string {
	return fmt.Sprintf("\nPackage: %s\nStatus: install ok installed\nArchitecture: %s\nVersion: %s\n", name, architecture, version)
}

var elfDpkgStatus = loadedDpkgStatus +
	dpkgEntry("tzdata", "all", "2024a-3ubuntu1.1") +
	dpkgEntry("libc6-dev", "amd64", "2.39-0ubuntu8.3") +
	dpkgEntry("python3-yaml", "amd64", "6.0.1-2build2") +
	dpkgEntry("opt-app", "amd64", "4.2.0") +
	dpkgEntry("libexec-tool", "amd64", "1.0-1") +
	dpkgEntry("docs-only", "all", "1.0") +
	dpkgEntry("link-only", "amd64", "1.0") +
	dpkgEntry("module-extras", "amd64", "1.0") +
	dpkgEntry("debug-symbols", "amd64", "1.0") +
	dpkgEntry("linux-tools-common", "all", "6.8.0-45.45") +
	dpkgEntry("intel-microcode", "amd64", "3.20240514.0ubuntu0.24.04.1") +
	dpkgEntry("grub-pc-bin", "amd64", "2.12-1ubuntu7") +
	dpkgEntry("firmware-extra", "all", "1.0") +
	dpkgEntry("systemd-boot-tools", "amd64", "1.0")

func elfPackage(name string, architecture string, version string) inventory.Package {
	return inventory.Package{Name: name, Version: version, Source: name, Architecture: architecture}
}

// elfDpkgRoot is a merged-/usr Ubuntu host whose packages own ELF files, files that only look like code, and files
// in the folders the agent never claims.
func elfDpkgRoot(t *testing.T) string {
	t.Helper()
	root := hostRoot(t, hostFiles{hostname: hostname, osRelease: ubuntu, kernel: kernel, dpkgStatus: elfDpkgStatus})
	if err := os.Symlink("usr/lib", filepath.Join(root, "lib")); err != nil {
		t.Fatal(err)
	}
	lists := map[string]string{
		"openssl.list":              "/.\n/usr\n/usr/bin\n/usr/share/doc/openssl/README\n/usr/bin/openssl\n",
		"libc6:amd64.list":          "/.\n/lib/x86_64-linux-gnu\n/lib/x86_64-linux-gnu/libc.so.6\n",
		"libssl3:amd64.list":        "/.\n/usr/lib/x86_64-linux-gnu/libssl.so.3\n",
		"libssl3:i386.list":         "/.\n/usr/lib/i386-linux-gnu/libssl.so.3\n",
		"zlib1g:amd64.list":         "/.\n/usr/lib/x86_64-linux-gnu/libz.so.1.3\n",
		"tzdata.list":               "/.\n/usr/share/zoneinfo/UTC\n",
		"libc6-dev:amd64.list":      "/.\n/usr/lib/x86_64-linux-gnu/crt1.o\n/usr/lib/x86_64-linux-gnu/libc.so\n",
		"python3-yaml.list":         "/.\n/usr/lib/python3/dist-packages/yaml/__init__.py\n/usr/lib/python3/dist-packages/_yaml.cpython-312-x86_64-linux-gnu.so\n",
		"opt-app.list":              "/.\n/opt/app/bin/server\n",
		"libexec-tool.list":         "/.\n/usr/libexec/tool/helper\n",
		"docs-only.list":            "/.\n/usr/share/doc/docs-only/README\n/usr/share/docs-only/bin/viewer\n",
		"link-only.list":            "/.\n/usr/bin/link-to-openssl\n",
		"module-extras.list":        "/.\n/lib/modules/6.8.0-45-generic/extra/helper\n/usr/lib/x86_64-linux-gnu/extra.ko\n",
		"debug-symbols.list":        "/.\n/usr/lib/debug/.build-id/ab/cdef.debug\n",
		"linux-tools-common.list":   "/.\n/usr/bin/perf\n",
		"intel-microcode.list":      "/.\n/usr/sbin/iucode-tool\n",
		"grub-pc-bin:amd64.list":    "/.\n/usr/lib/grub/i386-pc/grub-bios-setup\n/usr/sbin/grub-probe\n",
		"firmware-extra.list":       "/.\n/usr/bin/fwtool\n",
		"systemd-boot-tools.list":   "/.\n/usr/bin/bootctl-extra\n",
		"libssl3:amd64.md5sums":     "/usr/lib/x86_64-linux-gnu/libssl.so.3\n",
		"python3-yaml.preinst":      "#!/bin/sh\n",
		"orphan-not-installed.list": "/.\n/usr/bin/orphan\n",
	}
	for name, list := range lists {
		writeFile(t, filepath.Join(root, "var/lib/dpkg/info", name), list)
	}
	files := map[string]string{
		"usr/bin/openssl":                                                     elfHeader(elfShared),
		"usr/lib/x86_64-linux-gnu/libc.so.6":                                  elfHeader(elfShared),
		"usr/lib/x86_64-linux-gnu/libssl.so.3":                                elfHeader(elfShared),
		"usr/lib/i386-linux-gnu/libssl.so.3":                                  elfHeader(elfShared),
		"usr/share/zoneinfo/UTC":                                              "TZif2\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00",
		"usr/lib/x86_64-linux-gnu/crt1.o":                                     elfHeader(elfRelocatable),
		"usr/lib/x86_64-linux-gnu/libc.so":                                    "/* GNU ld script */\nGROUP ( libc.so.6 )\n",
		"usr/lib/python3/dist-packages/yaml/__init__.py":                      "from .error import *\n# a module\n",
		"usr/lib/python3/dist-packages/_yaml.cpython-312-x86_64-linux-gnu.so": elfHeader(elfShared),
		"opt/app/bin/server":                                                  elfHeader(elfExecutable),
		"usr/libexec/tool/helper":                                             elfHeader(elfExecutable),
		"usr/share/docs-only/bin/viewer":                                      elfHeader(elfExecutable),
		"usr/lib/modules/6.8.0-45-generic/extra/helper":                       elfHeader(elfShared),
		"usr/lib/x86_64-linux-gnu/extra.ko":                                   elfHeader(elfRelocatable),
		"usr/lib/debug/.build-id/ab/cdef.debug":                               elfHeader(elfShared),
		"usr/bin/perf":                                                        elfHeader(elfExecutable),
		"usr/sbin/iucode-tool":                                                elfHeader(elfExecutable),
		"usr/lib/grub/i386-pc/grub-bios-setup":                                elfHeader(elfExecutable),
		"usr/sbin/grub-probe":                                                 elfHeader(elfExecutable),
		"usr/bin/fwtool":                                                      elfHeader(elfExecutable),
		"usr/bin/bootctl-extra":                                               elfHeader(elfExecutable),
		"usr/bin/orphan":                                                      elfHeader(elfExecutable),
	}
	for name, content := range files {
		writeFile(t, filepath.Join(root, name), content)
	}
	if err := os.Symlink("openssl", filepath.Join(root, "usr/bin/link-to-openssl")); err != nil {
		t.Fatal(err)
	}
	return root
}

var dpkgELFPackages = []inventory.Package{
	{Name: "libc6", Version: "2.39-0ubuntu8.3", Source: "glibc", Architecture: "amd64"},
	elfPackage("libexec-tool", "amd64", "1.0-1"),
	{Name: "libssl3", Version: "3.0.13-0ubuntu3.4", Source: "openssl", Architecture: "amd64"},
	{Name: "libssl3", Version: "3.0.13-0ubuntu3.4", Source: "openssl", Architecture: "i386"},
	elfPackage("openssl", "amd64", "3.0.13-0ubuntu3.4"),
	elfPackage("opt-app", "amd64", "4.2.0"),
	elfPackage("python3-yaml", "amd64", "6.0.1-2build2"),
}

// AC-host-elf-packages-1
func TestDpkgFileListsNameThePackagesOwningELFFiles(t *testing.T) {
	collector := inventory.Collector{Root: elfDpkgRoot(t), Rpm: noRpm, RpmFiles: noRpm}

	got, err := collector.ELFPackages(context.Background())

	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, dpkgELFPackages) {
		t.Errorf("ELF packages %+v\nwant %+v", got, dpkgELFPackages)
	}
}

// AC-host-elf-packages-1
func TestKernelFirmwareBootAndMicrocodePackagesAreNeverClaimed(t *testing.T) {
	collector := inventory.Collector{Root: elfDpkgRoot(t), Rpm: noRpm, RpmFiles: noRpm}

	got, err := collector.ELFPackages(context.Background())

	if err != nil {
		t.Fatal(err)
	}
	for _, found := range got {
		for _, never := range []string{"linux-tools-common", "intel-microcode", "grub-pc-bin", "firmware-extra",
			"systemd-boot-tools", "module-extras", "debug-symbols", "libc6-dev", "tzdata", "docs-only", "link-only", "zlib1g"} {
			if found.Name == never {
				t.Errorf("%s was claimed as owning an ELF file", never)
			}
		}
	}
}

// AC-host-elf-packages-1
func TestTheELFPassWithoutAPackageManagerIsAnError(t *testing.T) {
	root := hostRoot(t, hostFiles{hostname: hostname, osRelease: ubuntu, kernel: kernel})
	collector := inventory.Collector{Root: root, Rpm: noRpm, RpmFiles: noRpm}

	if _, err := collector.ELFPackages(context.Background()); !errors.Is(err, inventory.ErrNoPackageManager) {
		t.Errorf("error %v, want no package manager", err)
	}
}

const rpmELFFiles = "/usr/bin/openssl\topenssl\t1\t3.0.7\t27.el9\tx86_64\topenssl-3.0.7-27.el9.src.rpm\n" +
	"/usr/share/doc/openssl/README\topenssl\t1\t3.0.7\t27.el9\tx86_64\topenssl-3.0.7-27.el9.src.rpm\n" +
	"/usr/lib64/libssl.so.3\topenssl-libs\t1\t3.0.7\t27.el9\tx86_64\topenssl-3.0.7-27.el9.src.rpm\n" +
	"/lib64/libc.so.6\tglibc\t(none)\t2.34\t100.el9\tx86_64\tglibc-2.34-100.el9.src.rpm\n" +
	"/usr/lib64/libz.so.1\tzlib\t(none)\t1.2.11\t40.el9\tx86_64\tzlib-1.2.11-40.el9.src.rpm\n" +
	"/usr/share/zoneinfo/UTC\ttzdata\t(none)\t2024a\t1.el9\tnoarch\ttzdata-2024a-1.el9.src.rpm\n" +
	"/usr/bin/perf\tkernel-tools\t(none)\t5.14.0\t427.el9\tx86_64\tkernel-5.14.0-427.el9.src.rpm\n" +
	"/lib/modules/5.14.0-427.el9.x86_64/vmlinuz\tkernel-core\t(none)\t5.14.0\t427.el9\tx86_64\tkernel-5.14.0-427.el9.src.rpm\n" +
	"/usr/sbin/iucode_tool\tmicrocode_ctl\t4\t20240531\t1.el9\tx86_64\tmicrocode_ctl-20240531-1.el9.src.rpm\n" +
	"(none)\tgpg-pubkey\t(none)\tfd431d51\t4ae0493b\t(none)\t(none)\n"

// AC-host-elf-packages-2
func TestRpmsFileListNamesThePackagesOwningELFFiles(t *testing.T) {
	root := hostRoot(t, hostFiles{hostname: hostname, osRelease: ubuntu, kernel: kernel})
	if err := os.Symlink("usr/lib64", filepath.Join(root, "lib64")); err != nil {
		t.Fatal(err)
	}
	for name, content := range map[string]string{
		"usr/bin/openssl":                               elfHeader(elfExecutable),
		"usr/lib64/libssl.so.3":                         elfHeader(elfShared),
		"usr/lib64/libc.so.6":                           elfHeader(elfShared),
		"usr/share/zoneinfo/UTC":                        "TZif2\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00",
		"usr/bin/perf":                                  elfHeader(elfExecutable),
		"usr/sbin/iucode_tool":                          elfHeader(elfExecutable),
		"usr/lib/modules/5.14.0-427.el9.x86_64/vmlinuz": elfHeader(elfExecutable),
	} {
		writeFile(t, filepath.Join(root, name), content)
	}
	if err := os.Symlink("usr/lib", filepath.Join(root, "lib")); err != nil {
		t.Fatal(err)
	}
	asked := 0
	collector := inventory.Collector{Root: root, Rpm: noRpm, RpmFiles: func(context.Context) ([]byte, error) {
		asked++
		return []byte(rpmELFFiles), nil
	}}

	got, err := collector.ELFPackages(context.Background())

	if err != nil {
		t.Fatal(err)
	}
	want := []inventory.Package{
		{Name: "glibc", Version: "2.34-100.el9", Source: "glibc", Architecture: "x86_64"},
		{Name: "openssl", Version: "1:3.0.7-27.el9", Source: "openssl", Architecture: "x86_64"},
		{Name: "openssl-libs", Version: "1:3.0.7-27.el9", Source: "openssl", Architecture: "x86_64"},
	}
	if !reflect.DeepEqual(got, want) || asked != 1 {
		t.Errorf("ELF packages %+v after %d rpm runs\nwant %+v after one", got, asked, want)
	}
}

// probeRoot has one package whose many listed files are text, then packages with ELF files before and after them.
func probeRoot(t *testing.T, textFiles int) string {
	t.Helper()
	status := dpkgEntry("aa-early", "amd64", "1") + dpkgEntry("mm-bulky", "all", "1") + dpkgEntry("zz-late", "amd64", "1")
	root := hostRoot(t, hostFiles{hostname: hostname, osRelease: ubuntu, kernel: kernel, dpkgStatus: status})
	info := filepath.Join(root, "var/lib/dpkg/info")
	writeFile(t, filepath.Join(info, "aa-early.list"), "/usr/bin/early\n")
	writeFile(t, filepath.Join(info, "zz-late.list"), "/usr/bin/late\n")
	writeFile(t, filepath.Join(root, "usr/bin/early"), elfHeader(elfExecutable))
	writeFile(t, filepath.Join(root, "usr/bin/late"), elfHeader(elfExecutable))
	var bulky strings.Builder
	dir := filepath.Join(root, "usr/lib/bulky")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	for i := range textFiles {
		name := fmt.Sprintf("data-%05d", i)
		fmt.Fprintf(&bulky, "/usr/lib/bulky/%s\n", name)
		if err := os.WriteFile(filepath.Join(dir, name), []byte("plain text, no code in here\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	writeFile(t, filepath.Join(info, "mm-bulky.list"), bulky.String())
	return root
}

// AC-host-elf-packages-3
func TestTheELFPassStopsAtItsProbeBudget(t *testing.T) {
	collector := inventory.Collector{Root: probeRoot(t, inventory.MaxELFProbes), Rpm: noRpm, RpmFiles: noRpm}

	first, err := collector.ELFPackages(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	second, err := collector.ELFPackages(context.Background())
	if err != nil {
		t.Fatal(err)
	}

	want := []inventory.Package{elfPackage("aa-early", "amd64", "1")}
	if inventory.MaxELFProbes != 32768 || !reflect.DeepEqual(first, want) {
		t.Errorf("ELF packages %+v with a budget of %d, want only the package before the budget ran out", first,
			inventory.MaxELFProbes)
	}
	if !reflect.DeepEqual(first, second) {
		t.Errorf("a second pass gave %+v, the first %+v", second, first)
	}
}

// AC-host-elf-packages-3
func TestPackagesWithinTheBudgetAreAllReached(t *testing.T) {
	collector := inventory.Collector{Root: probeRoot(t, 100), Rpm: noRpm, RpmFiles: noRpm}

	got, err := collector.ELFPackages(context.Background())

	want := []inventory.Package{elfPackage("aa-early", "amd64", "1"), elfPackage("zz-late", "amd64", "1")}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("ELF packages %+v (error %v), want both ELF packages", got, err)
	}
}

type sentELF struct {
	UnloadedELFPackages     []client.UnloadedPackage  `json:"unloaded_elf_packages"`
	UnloadedELFPackageCount int                       `json:"unloaded_elf_package_count"`
	LoadedPackages          []client.LoadedPackage    `json:"loaded_packages"`
	Listening               []client.ListeningPort    `json:"listening"`
	Executables             []client.RecentExecutable `json:"executables"`
	MappingIterator         *bool                     `json:"mapping_iterator"`
	Truncated               bool                      `json:"truncated"`
}

func elfSent(t *testing.T, raw []byte) sentELF {
	t.Helper()
	var got sentELF
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	return got
}

func checkinELF(t *testing.T, c call) (sentELF, []string) {
	t.Helper()
	var body struct {
		Runtime json.RawMessage `json:"runtime"`
	}
	if err := json.Unmarshal(c.Body, &body); err != nil {
		t.Fatal(err)
	}
	return elfSent(t, body.Runtime), runtimeKeys(t, c)
}

// AC-host-elf-packages-4
func TestTheCheckInCarriesTheELFPackagesThatWereNotLoaded(t *testing.T) {
	runner := &fakeSensor{
		hostNS:  hostMountNS,
		mapping: true,
		runs:    loadedOn(hostMountNS, "/usr/bin/openssl"),
		loaded:  slices.Concat(loadedOn(hostMountNS, libcPath), loadedOn(containerNS, "/opt/app/bin/server")),
	}

	h := sensorHarness(t, elfDpkgRoot(t), runner)

	got, keys := checkinELF(t, h.api.callsTo(client.CheckinPath)[0])
	want := []client.UnloadedPackage{
		{"libexec-tool", "1.0-1"}, {"libssl3", "3.0.13-0ubuntu3.4"}, {"opt-app", "4.2.0"}, {"python3-yaml", "6.0.1-2build2"},
	}
	if !reflect.DeepEqual(got.UnloadedELFPackages, want) || got.UnloadedELFPackageCount != len(want) {
		t.Errorf("unloaded ELF packages %v (count %d)\nwant %v: libc6 and openssl were loaded, and only a container ran "+
			"opt-app", got.UnloadedELFPackages, got.UnloadedELFPackageCount, want)
	}
	if !slices.Contains(keys, "unloaded_elf_packages") || !slices.Contains(keys, "unloaded_elf_package_count") {
		t.Errorf("runtime keys %q", keys)
	}
}

// AC-host-elf-packages-4
func TestNoUnloadedELFPackagesAreSentWithoutLoadedPackages(t *testing.T) {
	withoutNamespace := &fakeSensor{mapping: true, loaded: loadedOn(hostMountNS, libcPath)}
	withoutDatabase := &fakeSensor{hostNS: hostMountNS, mapping: true, loaded: loadedOn(hostMountNS, libcPath)}
	root := hostRoot(t, hostFiles{hostname: hostname, osRelease: ubuntu, kernel: kernel})

	for name, h := range map[string]*harness{
		"no host namespace": sensorHarness(t, elfDpkgRoot(t), withoutNamespace),
		"no database":       sensorHarness(t, root, withoutDatabase),
	} {
		_, keys := checkinELF(t, h.api.callsTo(client.CheckinPath)[0])
		if slices.Contains(keys, "unloaded_elf_packages") || slices.Contains(keys, "unloaded_elf_package_count") {
			t.Errorf("%s: runtime keys %q, want no unloaded ELF packages", name, keys)
		}
	}
}

// AC-host-elf-packages-4
func TestWithoutTheSensorNoUnloadedELFPackagesAreSent(t *testing.T) {
	h := enrolledHarness(t, elfDpkgRoot(t), 1)
	h.api.on(client.CheckinPath, reply{Status: 200, Body: checkinOK})
	h.api.on(client.InventoryPath, reply{Status: 201, Body: inventoryOK})
	if err := h.run(); err == nil {
		t.Fatal("Run returned nil")
	}

	_, keys := checkinELF(t, h.api.callsTo(client.CheckinPath)[0])

	if slices.Contains(keys, "unloaded_elf_packages") || slices.Contains(keys, "mapping_iterator") {
		t.Errorf("runtime keys %q without a sensor", keys)
	}
}

// AC-host-elf-packages-4
func TestTheELFPassRunsAgainOnlyWhenThePackageDatabaseChanges(t *testing.T) {
	root := hostRoot(t, hostFiles{hostname: hostname, osRelease: ubuntu, kernel: kernel})
	writeFile(t, filepath.Join(root, "usr/bin/openssl"), elfHeader(elfExecutable))
	writeFile(t, filepath.Join(root, "usr/lib64/libssl.so.3"), elfHeader(elfShared))
	listings := 0
	h := enrolledHarness(t, root, 3)
	h.agent.Inventory = inventory.Collector{Root: root, Rpm: noRpm, RpmFiles: func(context.Context) ([]byte, error) {
		listings++
		return []byte(rpmELFFiles), nil
	}}
	runner := &fakeSensor{hostNS: hostMountNS, mapping: true, runs: loadedOn(hostMountNS, "/usr/bin/openssl")}
	h.agent.Kernel = &fakeKernel{}
	h.agent.Sensor = runner
	h.agent.DropCapabilities = runner.drop
	h.api.on(client.CheckinPath, reply{Status: 200, Body: checkinOK})
	h.api.on(client.InventoryPath, reply{Status: 201, Body: inventoryOK})
	h.clock.hooks[1] = func() { writeFile(t, filepath.Join(root, "var/lib/rpm/rpmdb.sqlite"), "changed") }
	if err := h.run(); err == nil {
		t.Fatal("Run returned nil")
	}

	checkins := h.api.callsTo(client.CheckinPath)
	if len(checkins) != 3 {
		t.Fatalf("%d check-ins, want 3", len(checkins))
	}
	if listings != 5 {
		t.Errorf("%d rpm file listings over 3 check-ins, want 3 for the loaded files and 2 ELF passes (start and after "+
			"the package change)", listings)
	}
	for i, checkin := range checkins {
		got, _ := checkinELF(t, checkin)
		if want := []client.UnloadedPackage{{"openssl-libs", "1:3.0.7-27.el9"}}; !reflect.DeepEqual(got.UnloadedELFPackages, want) {
			t.Errorf("check-in %d: unloaded ELF packages %v, want %v", i, got.UnloadedELFPackages, want)
		}
	}
}

// AC-host-elf-packages-5
func TestTheCheckInSaysWhetherTheMappingIteratorRan(t *testing.T) {
	for _, ran := range []bool{true, false} {
		runner := &fakeSensor{hostNS: hostMountNS, mapping: ran}

		h := sensorHarness(t, ubuntuRoot(t), runner)

		got, keys := checkinELF(t, h.api.callsTo(client.CheckinPath)[0])
		if !slices.Contains(keys, "mapping_iterator") || got.MappingIterator == nil || *got.MappingIterator != ran {
			t.Errorf("mapping iterator %v sent as %v (keys %q)", ran, got.MappingIterator, keys)
		}
	}
}

// AC-host-elf-packages-5
func TestAMappingIteratorThatNeverLoadedDidNotRun(t *testing.T) {
	clk := &steppedClock{now: sensorStart}
	mappings := newMappings(clk)
	runtime := &sensor.Runtime{Log: quietLog(), Exec: newExec(clk), Sockets: &sensor.Sockets{}, Mappings: mappings}
	if mappings.Scanned() || runtime.MappingIterator() {
		t.Fatal("a mapping iterator that never scanned says it ran")
	}

	mappings.Record(mapped(execUID, libcPath))

	if !mappings.Scanned() {
		t.Error("the mappings do not say a scan finished")
	}
	if runtime.MappingIterator() {
		t.Error("the runtime says the mapping iterator ran although it never loaded")
	}
}

// AC-host-elf-packages-5
func TestAFailedScanIsNotAScan(t *testing.T) {
	mappings := newMappings(&steppedClock{now: sensorStart})

	if err := mappings.Scan(); err == nil || mappings.Scanned() {
		t.Errorf("a scan before Start answered %v and scanned %v", err, mappings.Scanned())
	}
}

func realisticFacts(unloaded int) client.RuntimeFacts {
	facts := client.RuntimeFacts{Sensor: &client.SensorCounters{}, HostMountNS: hostMountNS, MappingIterator: true}
	for i := range 30 {
		facts.Listening = append(facts.Listening, client.ListeningPort{Protocol: "tcp", Family: "ipv4", Address: "0.0.0.0",
			Port: 8000 + i, Executable: fmt.Sprintf("/usr/lib/service-%02d/bin/serverd", i), MountNS: hostMountNS})
	}
	for i := range 150 {
		facts.LoadedPackages = append(facts.LoadedPackages, client.LoadedPackage{
			Name: fmt.Sprintf("libloaded-%04d", i), Version: "1:2.3.4-0ubuntu1.2"})
	}
	for i := range unloaded {
		facts.UnloadedELFPackages = append(facts.UnloadedELFPackages, client.UnloadedPackage{
			fmt.Sprintf("libexample-%04d", i), "1:2.3.4-0ubuntu1.2"})
	}
	for i := range sensor.MaxExecutables {
		facts.Executables = append(facts.Executables, client.RecentExecutable{Path: fmt.Sprintf("/usr/bin/tool-%05d", i),
			MountNS: hostMountNS, LastSeen: sensorStart.Add(time.Duration(i) * time.Second)})
	}
	return facts
}

// AC-host-elf-packages-6
func TestARealisticServerFitsItsELFPackagesWhole(t *testing.T) {
	facts := realisticFacts(500)

	body, _, runtime := fitted(t, client.FitCheckin(client.Checkin{AgentVersion: "1.0.0"}, facts))

	got := elfSent(t, runtime)
	if len(body) > client.CheckinBytes || len(runtime) > client.RuntimeBytes {
		t.Fatalf("check-in %d bytes, runtime %d bytes", len(body), len(runtime))
	}
	if len(got.Listening) != 30 || len(got.LoadedPackages) != 150 || len(got.UnloadedELFPackages) != 500 ||
		got.UnloadedELFPackageCount != 500 {
		t.Errorf("%d ports, %d loaded, %d unloaded (count %d), want all of them", len(got.Listening),
			len(got.LoadedPackages), len(got.UnloadedELFPackages), got.UnloadedELFPackageCount)
	}
	if !got.Truncated || len(got.Executables) == 0 || len(got.Executables) >= sensor.MaxExecutables {
		t.Errorf("truncated %v with %d executables, want the executables cut and some kept", got.Truncated,
			len(got.Executables))
	}
	if !bytes.Contains(runtime, []byte(`["libexample-0000","1:2.3.4-0ubuntu1.2"]`)) {
		t.Errorf("the unloaded packages are not name and version pairs: %.200s", runtime)
	}
	t.Logf("runtime %d bytes: %d unloaded ELF packages, %d loaded packages, %d executables", len(runtime),
		len(got.UnloadedELFPackages), len(got.LoadedPackages), len(got.Executables))
}

// AC-host-elf-packages-6
func TestUnloadedELFPackagesAreCutAfterTheLoadedPackagesAndBeforeTheExecutables(t *testing.T) {
	facts := realisticFacts(client.MaxUnloadedELFPackages + 30)
	slices.Reverse(facts.UnloadedELFPackages)

	_, _, runtime := fitted(t, client.FitCheckin(client.Checkin{}, facts))

	got := elfSent(t, runtime)
	if client.MaxUnloadedELFPackages != 4096 || got.UnloadedELFPackageCount != client.MaxUnloadedELFPackages || !got.Truncated {
		t.Fatalf("count %d of cap %d, truncated %v", got.UnloadedELFPackageCount, client.MaxUnloadedELFPackages, got.Truncated)
	}
	if len(got.LoadedPackages) != 150 || len(got.Listening) != 30 || len(got.Executables) != 0 {
		t.Errorf("%d loaded, %d ports, %d executables, want every loaded package and port and no executable",
			len(got.LoadedPackages), len(got.Listening), len(got.Executables))
	}
	if len(got.UnloadedELFPackages) == 0 || len(got.UnloadedELFPackages) >= client.MaxUnloadedELFPackages {
		t.Fatalf("%d unloaded ELF packages, want a cut list", len(got.UnloadedELFPackages))
	}
	for i, found := range got.UnloadedELFPackages {
		if want := fmt.Sprintf("libexample-%04d", i); found[0] != want {
			t.Fatalf("unloaded package %d is %s, want the sorted prefix (%s)", i, found[0], want)
		}
	}
}

// AC-host-elf-packages-6
func TestTheSameUnloadedELFPackagesAlwaysGiveTheSameBody(t *testing.T) {
	facts := realisticFacts(900)
	shuffled := realisticFacts(900)
	shuffled.UnloadedELFPackages = append(shuffled.UnloadedELFPackages, shuffled.UnloadedELFPackages[7])
	random := rand.New(rand.NewPCG(5, 6))
	random.Shuffle(len(shuffled.UnloadedELFPackages), func(i, j int) {
		shuffled.UnloadedELFPackages[i], shuffled.UnloadedELFPackages[j] = shuffled.UnloadedELFPackages[j], shuffled.UnloadedELFPackages[i]
	})

	first, _, _ := fitted(t, client.FitCheckin(client.Checkin{}, facts))
	second, _, _ := fitted(t, client.FitCheckin(client.Checkin{}, shuffled))

	if !bytes.Equal(first, second) {
		t.Error("the same unloaded packages in another order, one repeated, gave another check-in")
	}
}

// AC-host-elf-packages-6
func TestASmallRuntimeSendsItsELFFactsWhole(t *testing.T) {
	facts := client.RuntimeFacts{
		Sensor:              &client.SensorCounters{},
		LoadedPackages:      []client.LoadedPackage{{Name: "bash", Version: "5"}},
		UnloadedELFPackages: []client.UnloadedPackage{{"zlib1g", "1"}, {"curl", "8"}},
	}

	_, _, runtime := fitted(t, client.FitCheckin(client.Checkin{}, facts))

	want := `"mapping_iterator":false`
	if !bytes.Contains(runtime, []byte(want)) || !bytes.Contains(runtime, []byte(`"unloaded_elf_packages":[["curl","8"],["zlib1g","1"]]`)) ||
		!bytes.Contains(runtime, []byte(`"unloaded_elf_package_count":2`)) || bytes.Contains(runtime, []byte("truncated")) {
		t.Errorf("runtime %s, want the pairs sorted, the count, %s and nothing cut", runtime, want)
	}
}
