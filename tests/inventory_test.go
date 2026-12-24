package tests

import (
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/AuditWard/auditward-agent/internal/client"
	"github.com/AuditWard/auditward-agent/internal/inventory"
)

func pkg(name, version, source, architecture string) inventory.Package {
	return inventory.Package{Name: name, Version: version, Source: source, Architecture: architecture}
}

const rpmOutput = "openssl\t1\t3.0.7\t27.el9\tx86_64\topenssl-3.0.7-27.el9.src.rpm\n" +
	"bash\t(none)\t5.1.8\t9.el9\tx86_64\tbash-5.1.8-9.el9.src.rpm\n" +
	"kernel\t(none)\t5.14.0\t362.8.1.el9_3\tx86_64\tkernel-5.14.0-362.8.1.el9_3.src.rpm\n" +
	"kernel\t(none)\t5.14.0\t427.13.1.el9_4\tx86_64\tkernel-5.14.0-427.13.1.el9_4.src.rpm\n" +
	"gpg-pubkey\t(none)\t8483c65d\t5ccc5b19\t(none)\t(none)\n"

// AC-host-agent-skeleton-9
func TestParseDpkgStatus(t *testing.T) {
	cases := map[string]struct {
		status string
		want   []inventory.Package
	}{
		"source with a version": {
			"Package: libc6\nStatus: install ok installed\nArchitecture: amd64\nSource: glibc (2.39-0ubuntu8.3)\nVersion: 2.39-0ubuntu8.3\n",
			[]inventory.Package{pkg("libc6", "2.39-0ubuntu8.3", "glibc", "amd64")},
		},
		"source without a version": {
			"Package: libssl3t64\nStatus: install ok installed\nSource: openssl\nVersion: 3.0.13-0ubuntu3.4\nArchitecture: amd64\n",
			[]inventory.Package{pkg("libssl3t64", "3.0.13-0ubuntu3.4", "openssl", "amd64")},
		},
		"no source": {
			"Package: openssl\nStatus: install ok installed\nVersion: 3.0.13-0ubuntu3.4\nArchitecture: amd64\n",
			[]inventory.Package{pkg("openssl", "3.0.13-0ubuntu3.4", "openssl", "amd64")},
		},
		"epoch and arch all": {
			"Package: tzdata\nStatus: install ok installed\nVersion: 1:2024a-3ubuntu1.1\nArchitecture: all\n",
			[]inventory.Package{pkg("tzdata", "1:2024a-3ubuntu1.1", "tzdata", "all")},
		},
		"removed and half states": {
			"Package: gone\nStatus: deinstall ok config-files\nVersion: 1.0\nArchitecture: amd64\n\n" +
				"Package: never\nStatus: purge ok not-installed\nArchitecture: amd64\n\n" +
				"Package: unpacked\nStatus: install ok unpacked\nVersion: 2.0\nArchitecture: amd64\n\n" +
				"Package: pending\nStatus: install ok triggers-pending\nVersion: 3.0\nArchitecture: amd64\n\n" +
				"Package: held\nStatus: hold ok installed\nVersion: 4.0\nArchitecture: amd64\n",
			[]inventory.Package{
				pkg("unpacked", "2.0", "unpacked", "amd64"),
				pkg("pending", "3.0", "pending", "amd64"),
				pkg("held", "4.0", "held", "amd64"),
			},
		},
		"kernel images and multi-arch copies": {
			"Package: linux-image-6.8.0-45-generic\nStatus: install ok installed\nSource: linux-signed\nVersion: 6.8.0-45.45\nArchitecture: amd64\n\n" +
				"Package: linux-image-6.8.0-49-generic\nStatus: install ok installed\nSource: linux-signed\nVersion: 6.8.0-49.49\nArchitecture: amd64\n\n" +
				"Package: libc6\nStatus: install ok installed\nSource: glibc\nVersion: 2.39-0ubuntu8.3\nArchitecture: i386\n\n" +
				"Package: libc6\nStatus: install ok installed\nSource: glibc\nVersion: 2.39-0ubuntu8.3\nArchitecture: amd64\n",
			[]inventory.Package{
				pkg("linux-image-6.8.0-45-generic", "6.8.0-45.45", "linux-signed", "amd64"),
				pkg("linux-image-6.8.0-49-generic", "6.8.0-49.49", "linux-signed", "amd64"),
				pkg("libc6", "2.39-0ubuntu8.3", "glibc", "i386"),
				pkg("libc6", "2.39-0ubuntu8.3", "glibc", "amd64"),
			},
		},
		"continuations, comments and odd case": {
			"package: curl\r\nstatus: install ok installed\r\nversion: 8.5.0-2ubuntu10.5\r\narchitecture: amd64\r\n" +
				"Description: command line tool\r\n Version: 9.9\r\n Package: fake\r\n",
			[]inventory.Package{pkg("curl", "8.5.0-2ubuntu10.5", "curl", "amd64")},
		},
		"incomplete or unfit stanzas": {
			"Package: noversion\nStatus: install ok installed\nArchitecture: amd64\n\n" +
				"Package: nostatus\nVersion: 1.0\nArchitecture: amd64\n\n" +
				"Package: bad\x00name\nStatus: install ok installed\nVersion: 1.0\nArchitecture: amd64\n\n" +
				"Package: " + strings.Repeat("n", 256) + "\nStatus: install ok installed\nVersion: 1.0\nArchitecture: amd64\n\n" +
				"Package: widearch\nStatus: install ok installed\nVersion: 1.0\nArchitecture: " + strings.Repeat("a", 33) + "\n\n" +
				"Package: fits\nStatus: install ok installed\nVersion: 1.0\nArchitecture: " + strings.Repeat("a", 32) + "\n",
			[]inventory.Package{pkg("fits", "1.0", "fits", strings.Repeat("a", 32))},
		},
		"empty": {"", nil},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			got := inventory.ParseDpkgStatus([]byte(tc.status))
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("got %+v, want %+v", got, tc.want)
			}
		})
	}
}

// AC-host-agent-skeleton-9
func TestParseRpmQuery(t *testing.T) {
	cases := map[string]struct {
		output string
		want   []inventory.Package
	}{
		"rocky": {
			rpmOutput,
			[]inventory.Package{
				pkg("openssl", "1:3.0.7-27.el9", "openssl", "x86_64"),
				pkg("bash", "5.1.8-9.el9", "bash", "x86_64"),
				pkg("kernel", "5.14.0-362.8.1.el9_3", "kernel", "x86_64"),
				pkg("kernel", "5.14.0-427.13.1.el9_4", "kernel", "x86_64"),
			},
		},
		"source differs from the name": {
			"openssl-libs\t1\t3.0.7\t27.el9\tx86_64\topenssl-3.0.7-27.el9.src.rpm\n" +
				"python3-dnf\t(none)\t4.14.0\t9.el9\tnoarch\tdnf-4.14.0-9.el9.src.rpm\n" +
				"kernel-core\t(none)\t6.1.115\t126.197.amzn2023\taarch64\tkernel-6.1.115-126.197.amzn2023.nosrc.rpm\n",
			[]inventory.Package{
				pkg("openssl-libs", "1:3.0.7-27.el9", "openssl", "x86_64"),
				pkg("python3-dnf", "4.14.0-9.el9", "dnf", "noarch"),
				pkg("kernel-core", "6.1.115-126.197.amzn2023", "kernel", "aarch64"),
			},
		},
		"epoch zero and no source": {
			"perl-Time-Local\t2\t1.300\t7.el9\tnoarch\t(none)\n" +
				"zlib\t0\t1.2.11\t40.el9\tx86_64\tzlib.src.rpm\n",
			[]inventory.Package{
				pkg("perl-Time-Local", "2:1.300-7.el9", "perl-Time-Local", "noarch"),
				pkg("zlib", "0:1.2.11-40.el9", "zlib", "x86_64"),
			},
		},
		"malformed lines": {
			"only\tthree\tfields\n\n" +
				"too\tmany\t1\t2\t3\t4\t5\n" +
				"\t(none)\t1.0\t1\tx86_64\tx-1.0-1.src.rpm\n" +
				"ok\t(none)\t1.0\t1\tx86_64\tok-1.0-1.src.rpm",
			[]inventory.Package{pkg("ok", "1.0-1", "ok", "x86_64")},
		},
		"empty": {"", nil},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			got := inventory.ParseRpmQuery([]byte(tc.output))
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("got %+v, want %+v", got, tc.want)
			}
		})
	}
}

// AC-host-agent-skeleton-9
func TestParseOsRelease(t *testing.T) {
	cases := map[string]struct {
		text string
		want inventory.OsRelease
	}{
		"ubuntu":        {ubuntu, inventory.OsRelease{ID: "ubuntu", VersionID: "24.04"}},
		"amazon linux":  {"NAME=\"Amazon Linux\"\nVERSION=\"2023\"\nID=\"amzn\"\nID_LIKE=\"fedora\"\nVERSION_ID=\"2023\"\n", inventory.OsRelease{ID: "amzn", VersionID: "2023"}},
		"single quotes": {"ID='rocky'\nVERSION_ID='9.4'\n", inventory.OsRelease{ID: "rocky", VersionID: "9.4"}},
		"escapes":       {"ID=\"de\\\"bi\\\\an\"\nVERSION_ID=\"1\\$2\"\n", inventory.OsRelease{ID: "de\"bi\\an", VersionID: "1$2"}},
		"comments and blanks": {
			"# written by hand\n\n  ID=debian  \nVERSION_ID=12\n# ID=ubuntu\n",
			inventory.OsRelease{ID: "debian", VersionID: "12"},
		},
		"later lines win": {"ID=fedora\nID=rhel\nVERSION_ID=9.4\n", inventory.OsRelease{ID: "rhel", VersionID: "9.4"}},
		"no id":           {"NAME=Linux\nVERSION_ID=1\n", inventory.OsRelease{ID: "linux", VersionID: "1"}},
		"blank id":        {"ID=\"\"\n", inventory.OsRelease{ID: "linux"}},
		"too long":        {"ID=" + strings.Repeat("d", 70) + "\nVERSION_ID=" + strings.Repeat("9", 70) + "\n", inventory.OsRelease{ID: strings.Repeat("d", 64), VersionID: strings.Repeat("9", 64)}},
		"empty":           {"", inventory.OsRelease{ID: "linux"}},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			if got := inventory.ParseOsRelease([]byte(tc.text)); got != tc.want {
				t.Errorf("got %+v, want %+v", got, tc.want)
			}
		})
	}
}

// AC-host-agent-skeleton-9
func TestArchitectureNamesFollowUname(t *testing.T) {
	for goarch, want := range map[string]string{"amd64": "x86_64", "arm64": "aarch64", "riscv64": "riscv64"} {
		if got := inventory.Architecture(goarch); got != want {
			t.Errorf("Architecture(%q) = %q, want %q", goarch, got, want)
		}
	}
}

// AC-host-agent-skeleton-9
func TestTheCollectorReadsTheHostFacts(t *testing.T) {
	root := ubuntuRoot(t)

	host, err := inventory.Collector{Root: root, Rpm: noRpm}.Host()

	if err != nil {
		t.Fatal(err)
	}
	want := inventory.Host{
		Hostname:     hostname,
		Distribution: "ubuntu",
		Release:      "24.04",
		Kernel:       kernel,
		Architecture: inventory.Architecture(runtime.GOARCH),
	}
	if host != want {
		t.Errorf("host %+v, want %+v", host, want)
	}
}

// AC-host-agent-skeleton-9
func TestTheCollectorFallsBackToUsrLibOsRelease(t *testing.T) {
	root := hostRoot(t, hostFiles{hostname: hostname, kernel: kernel})
	writeFile(t, filepath.Join(root, "usr/lib/os-release"), "ID=debian\nVERSION_ID=\"12\"\n")

	host, err := inventory.Collector{Root: root, Rpm: noRpm}.Host()

	if err != nil || host.Distribution != "debian" || host.Release != "12" {
		t.Errorf("host %+v, %v", host, err)
	}
	bare := hostRoot(t, hostFiles{hostname: hostname, kernel: kernel})
	if host, err := (inventory.Collector{Root: bare, Rpm: noRpm}).Host(); err != nil || host.Distribution != "linux" {
		t.Errorf("without os-release: %+v, %v", host, err)
	}
}

// AC-host-agent-skeleton-9
func TestTheCollectorNeedsTheRunningKernel(t *testing.T) {
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "etc/os-release"), ubuntu)

	if _, err := (inventory.Collector{Root: root, Rpm: noRpm}).Host(); err == nil {
		t.Error("read a host with no kernel version")
	}
}

// AC-host-agent-skeleton-9
func TestTheCollectorListsDpkgPackages(t *testing.T) {
	rpmCalled := func(context.Context) ([]byte, error) {
		t.Error("ran rpm on a dpkg host")
		return nil, nil
	}

	snapshot, err := inventory.Collector{Root: ubuntuRoot(t), Rpm: rpmCalled}.Snapshot(context.Background())

	if err != nil {
		t.Fatal(err)
	}
	want := inventory.Snapshot{
		PackageManager: inventory.Dpkg,
		Distribution:   "ubuntu",
		Release:        "24.04",
		Kernel:         kernel,
		Packages: []inventory.Package{
			pkg("openssl", "3.0.13-0ubuntu3.4", "openssl", "amd64"),
			pkg("libc6", "2.39-0ubuntu8.3", "glibc", "amd64"),
		},
	}
	if !reflect.DeepEqual(snapshot, want) {
		t.Errorf("snapshot %+v, want %+v", snapshot, want)
	}
}

// AC-host-agent-skeleton-9
func TestTheCollectorListsRpmPackages(t *testing.T) {
	root := hostRoot(t, hostFiles{hostname: hostname, osRelease: "ID=\"rocky\"\nVERSION_ID=\"9.4\"\n", kernel: "5.14.0-427.13.1.el9_4.x86_64"})
	rpm := func(context.Context) ([]byte, error) { return []byte(rpmOutput), nil }

	snapshot, err := inventory.Collector{Root: root, Rpm: rpm}.Snapshot(context.Background())

	if err != nil {
		t.Fatal(err)
	}
	if snapshot.PackageManager != inventory.Rpm || snapshot.Distribution != "rocky" || snapshot.Release != "9.4" {
		t.Errorf("snapshot %+v", snapshot)
	}
	if snapshot.Kernel != "5.14.0-427.13.1.el9_4.x86_64" || len(snapshot.Packages) != 4 {
		t.Errorf("snapshot kernel %q with %d packages", snapshot.Kernel, len(snapshot.Packages))
	}
}

// AC-host-agent-skeleton-9
func TestQueryRpmRunsTheFirstRpmThatExistsWithTheQueryFormat(t *testing.T) {
	bin := t.TempDir()
	argsFile := filepath.Join(t.TempDir(), "args")
	script := "#!/bin/sh\nfor arg in \"$@\"; do printf '%s\\n' \"$arg\"; done > \"$RPM_ARGS\"\nprintf 'bash\\t(none)\\t5.1.8\\t9.el9\\tx86_64\\tbash-5.1.8-9.el9.src.rpm\\n'\n"
	rpm := filepath.Join(bin, "rpm")
	if err := os.WriteFile(rpm, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("RPM_ARGS", argsFile)

	output, err := inventory.QueryRpmFrom(context.Background(), []string{filepath.Join(bin, "missing"), rpm})

	if err != nil {
		t.Fatal(err)
	}
	if got := inventory.ParseRpmQuery(output); !reflect.DeepEqual(got, []inventory.Package{pkg("bash", "5.1.8-9.el9", "bash", "x86_64")}) {
		t.Errorf("parsed %+v from %q", got, output)
	}
	args, err := os.ReadFile(argsFile)
	if err != nil {
		t.Fatal(err)
	}
	if want := "-qa\n--queryformat\n" + inventory.RpmQueryFormat + "\n"; string(args) != want {
		t.Errorf("rpm ran with %q, want %q", args, want)
	}
	if !strings.Contains(inventory.RpmQueryFormat, "%{SOURCERPM}") || !strings.Contains(inventory.RpmQueryFormat, "%{EPOCH}") {
		t.Errorf("query format %q", inventory.RpmQueryFormat)
	}
}

// AC-host-agent-skeleton-9
func TestWithoutDpkgOrRpmThereIsNoPackageManager(t *testing.T) {
	bin := t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, "rpm"), []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin)
	missing := []string{filepath.Join(bin, "usr/bin/rpm"), filepath.Join(bin, "bin/rpm")}

	if _, err := inventory.QueryRpmFrom(context.Background(), missing); !errors.Is(err, inventory.ErrNoRpm) {
		t.Errorf("QueryRpmFrom without rpm at its paths returned %v, want ErrNoRpm even with an rpm on the PATH", err)
	}
	root := hostRoot(t, hostFiles{hostname: hostname, osRelease: ubuntu, kernel: kernel})
	queryMissing := func(ctx context.Context) ([]byte, error) { return inventory.QueryRpmFrom(ctx, missing) }
	if _, err := (inventory.Collector{Root: root, Rpm: queryMissing}).Snapshot(context.Background()); !errors.Is(err, inventory.ErrNoPackageManager) {
		t.Errorf("Snapshot without dpkg or rpm returned %v", err)
	}
}

// AC-host-agent-skeleton-9
func TestAHostWithoutAPackageManagerSendsNoInventoryAndNoWarning(t *testing.T) {
	root := hostRoot(t, hostFiles{hostname: hostname, osRelease: ubuntu, kernel: kernel})
	h := enrolledHarness(t, root, 3)
	h.api.on(client.CheckinPath, reply{Status: http.StatusOK, Body: checkinOK})

	err := h.run()

	if !errors.Is(err, context.Canceled) {
		t.Fatalf("Run returned %v", err)
	}
	if got := len(h.api.callsTo(client.InventoryPath)); got != 0 {
		t.Errorf("%d inventory calls", got)
	}
	if got := len(h.api.callsTo(client.CheckinPath)); got != 3 {
		t.Errorf("%d check-ins, want 3", got)
	}
	logs := h.logs.String()
	if strings.Contains(logs, "level=WARN") || strings.Contains(logs, "level=ERROR") {
		t.Errorf("a host without a package manager logged a warning: %s", logs)
	}
}

// AC-host-agent-skeleton-10
func TestTheFingerprintFollowsThePackageDatabases(t *testing.T) {
	root := hostRoot(t, hostFiles{hostname: hostname, osRelease: ubuntu, kernel: kernel})
	collector := inventory.Collector{Root: root, Rpm: noRpm}
	empty := collector.Fingerprint()
	if empty != collector.Fingerprint() {
		t.Error("the fingerprint of an unchanged host changed")
	}
	for _, database := range []string{"var/lib/dpkg/status", "var/lib/rpm/rpmdb.sqlite", "var/lib/rpm/Packages", "usr/lib/sysimage/rpm/rpmdb.sqlite"} {
		before := collector.Fingerprint()
		path := filepath.Join(root, database)
		writeFile(t, path, "packages\n")
		created := collector.Fingerprint()
		if created == before {
			t.Errorf("creating %s left the fingerprint as it was", database)
		}
		later := time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)
		if err := os.Chtimes(path, later, later); err != nil {
			t.Fatal(err)
		}
		if touched := collector.Fingerprint(); touched == created {
			t.Errorf("a new modification time on %s left the fingerprint as it was", database)
		}
	}
}
