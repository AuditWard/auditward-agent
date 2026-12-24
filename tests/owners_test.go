package tests

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/AuditWard/auditward-agent/internal/inventory"
)

const loadedDpkgStatus = dpkgStatus + `
Package: libssl3
Status: install ok installed
Architecture: amd64
Multi-Arch: same
Source: openssl
Version: 3.0.13-0ubuntu3.4

Package: libssl3
Status: install ok installed
Architecture: i386
Multi-Arch: same
Source: openssl
Version: 3.0.13-0ubuntu3.4

Package: zlib1g
Status: install ok installed
Architecture: amd64
Version: 1:1.3.dfsg-3.1ubuntu2
`

var (
	openssl = inventory.Package{Name: "openssl", Version: "3.0.13-0ubuntu3.4", Source: "openssl", Architecture: "amd64"}
	libc6   = inventory.Package{Name: "libc6", Version: "2.39-0ubuntu8.3", Source: "glibc", Architecture: "amd64"}
	libssl3 = inventory.Package{Name: "libssl3", Version: "3.0.13-0ubuntu3.4", Source: "openssl", Architecture: "amd64"}
)

// dpkgFilesRoot is an Ubuntu host with merged /usr: /lib is a symlink to usr/lib, and libc6 still lists its files
// under /lib, while the kernel reports /usr/lib.
func dpkgFilesRoot(t *testing.T) string {
	t.Helper()
	root := hostRoot(t, hostFiles{hostname: hostname, osRelease: ubuntu, kernel: kernel, dpkgStatus: loadedDpkgStatus})
	info := filepath.Join(root, "var/lib/dpkg/info")
	writeFile(t, filepath.Join(info, "openssl.list"), "/.\n/usr\n/usr/bin\n/usr/bin/openssl\n/usr/share/doc/openssl/README\n")
	writeFile(t, filepath.Join(info, "libc6:amd64.list"), "/.\n/lib/x86_64-linux-gnu\n/lib/x86_64-linux-gnu/libc.so.6\n")
	writeFile(t, filepath.Join(info, "libssl3:amd64.list"), "/.\n/usr/lib/x86_64-linux-gnu/libssl.so.3\n")
	writeFile(t, filepath.Join(info, "libssl3:i386.list"), "/.\n/usr/lib/i386-linux-gnu/libssl.so.3\n")
	writeFile(t, filepath.Join(info, "zlib1g:amd64.list"), "/.\n/usr/lib/x86_64-linux-gnu/libz.so.1.3\n")
	writeFile(t, filepath.Join(info, "zlib1g:amd64.shlibs"), "/usr/lib/x86_64-linux-gnu/libssl.so.3\n")
	writeFile(t, filepath.Join(root, "usr/lib/x86_64-linux-gnu/libc.so.6"), "")
	if err := os.Symlink("usr/lib", filepath.Join(root, "lib")); err != nil {
		t.Fatal(err)
	}
	return root
}

// AC-host-loaded-packages-4 AC-listener-package-owner-1
func TestDpkgFileListsNameThePackagesOwningLoadedFiles(t *testing.T) {
	collector := inventory.Collector{Root: dpkgFilesRoot(t), Rpm: noRpm}

	got, err := collector.Owners(context.Background(), []string{libcPath, libsslPath, "/usr/bin/openssl", "/opt/app/bin/server"})

	if err != nil {
		t.Fatal(err)
	}
	want := map[string][]inventory.Package{libcPath: {libc6}, libsslPath: {libssl3}, "/usr/bin/openssl": {openssl}}
	if !reflect.DeepEqual(any(got), any(want)) {
		t.Errorf("owners %+v\nwant %+v, by path", got, want)
	}
}

// AC-listener-package-owner-1
func TestEveryPackageListingAPathOwnsIt(t *testing.T) {
	root := dpkgFilesRoot(t)
	writeFile(t, filepath.Join(root, "var/lib/dpkg/info/zlib1g:amd64.list"), "/.\n/usr/lib/x86_64-linux-gnu/libz.so.1.3\n/usr/bin/openssl\n")
	collector := inventory.Collector{Root: root, Rpm: noRpm}

	got, err := collector.Owners(context.Background(), []string{"/usr/bin/openssl"})

	if err != nil {
		t.Fatal(err)
	}
	zlib := inventory.Package{Name: "zlib1g", Version: "1:1.3.dfsg-3.1ubuntu2", Source: "zlib1g", Architecture: "amd64"}
	want := map[string][]inventory.Package{"/usr/bin/openssl": {openssl, zlib}}
	if !reflect.DeepEqual(any(got), any(want)) {
		t.Errorf("owners %+v\nwant %+v", got, want)
	}
}

// AC-host-loaded-packages-4 AC-listener-package-owner-1
func TestNoPackageOwnsAFileNoListNames(t *testing.T) {
	collector := inventory.Collector{Root: dpkgFilesRoot(t), Rpm: noRpm}

	got, err := collector.Owners(context.Background(), []string{"/opt/app/bin/server", "/usr/share/doc/other/README"})

	if err != nil || len(got) != 0 {
		t.Errorf("owners %+v (error %v), want none", got, err)
	}
}

const rpmFiles = "/usr/bin/openssl\topenssl\t1\t3.0.7\t27.el9\tx86_64\topenssl-3.0.7-27.el9.src.rpm\n" +
	"/usr/lib64/libssl.so.3\topenssl-libs\t1\t3.0.7\t27.el9\tx86_64\topenssl-3.0.7-27.el9.src.rpm\n" +
	"/lib64/libc.so.6\tglibc\t(none)\t2.34\t100.el9\tx86_64\tglibc-2.34-100.el9.src.rpm\n" +
	"/usr/lib64/libz.so.1\tzlib\t(none)\t1.2.11\t40.el9\tx86_64\tzlib-1.2.11-40.el9.src.rpm\n" +
	"(none)\tgpg-pubkey\t(none)\tfd431d51\t4ae0493b\t(none)\t(none)\n"

// AC-host-loaded-packages-4 AC-listener-package-owner-1
func TestRpmsFileListNamesThePackagesOwningLoadedFiles(t *testing.T) {
	root := hostRoot(t, hostFiles{hostname: hostname, osRelease: ubuntu, kernel: kernel})
	writeFile(t, filepath.Join(root, "usr/lib64/libc.so.6"), "")
	if err := os.Symlink("usr/lib64", filepath.Join(root, "lib64")); err != nil {
		t.Fatal(err)
	}
	asked := 0
	collector := inventory.Collector{Root: root, Rpm: noRpm, RpmFiles: func(context.Context) ([]byte, error) {
		asked++
		return []byte(rpmFiles), nil
	}}

	got, err := collector.Owners(context.Background(), []string{"/usr/lib64/libc.so.6", "/usr/lib64/libssl.so.3", "/usr/bin/sleep"})

	if err != nil {
		t.Fatal(err)
	}
	want := map[string][]inventory.Package{
		"/usr/lib64/libc.so.6":   {{Name: "glibc", Version: "2.34-100.el9", Source: "glibc", Architecture: "x86_64"}},
		"/usr/lib64/libssl.so.3": {{Name: "openssl-libs", Version: "1:3.0.7-27.el9", Source: "openssl", Architecture: "x86_64"}},
	}
	if !reflect.DeepEqual(any(got), any(want)) || asked != 1 {
		t.Errorf("owners %+v after %d rpm runs\nwant %+v after one", got, asked, want)
	}
}

// AC-host-loaded-packages-4
func TestOwnersWithoutAPackageManagerIsAnError(t *testing.T) {
	root := hostRoot(t, hostFiles{hostname: hostname, osRelease: ubuntu, kernel: kernel})
	collector := inventory.Collector{Root: root, Rpm: noRpm, RpmFiles: noRpm}

	if _, err := collector.Owners(context.Background(), []string{libcPath}); !errors.Is(err, inventory.ErrNoPackageManager) {
		t.Errorf("error %v, want no package manager", err)
	}
}

// AC-host-loaded-packages-4
func TestTheRpmFileQueryPrintsThePathBeforeThePackageFields(t *testing.T) {
	if !strings.HasPrefix(inventory.RpmFilesFormat, "[%{FILENAMES}\t") ||
		inventory.RpmFilesFormat != "[%{FILENAMES}\t"+inventory.RpmQueryFormat+"]" {
		t.Errorf("rpm file query format %q, want the file name, a tab and the package query format", inventory.RpmFilesFormat)
	}
}
