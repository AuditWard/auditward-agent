package tests

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/AuditWard/auditward-agent/internal/client"
	"github.com/AuditWard/auditward-agent/internal/inventory"
)

func inflateOneMember(t *testing.T, body []byte) []byte {
	t.Helper()
	compressed := bytes.NewReader(body)
	reader, err := gzip.NewReader(compressed)
	if err != nil {
		t.Fatalf("not gzip: %v", err)
	}
	reader.Multistream(false)
	inflated, err := io.ReadAll(reader)
	if err != nil {
		t.Fatalf("bad gzip member: %v", err)
	}
	if compressed.Len() != 0 {
		t.Errorf("%d bytes follow the first gzip member", compressed.Len())
	}
	return inflated
}

// AC-host-agent-skeleton-10
func TestTheInventoryGoesUpAsOneGzipMemberOfTheServersSchema(t *testing.T) {
	h := enrolledHarness(t, ubuntuRoot(t), 1)
	h.api.on(client.CheckinPath, reply{Status: http.StatusOK, Body: checkinOK})
	h.api.on(client.InventoryPath, reply{Status: http.StatusCreated, Body: inventoryOK})

	err := h.run()

	if !errors.Is(err, context.Canceled) {
		t.Fatalf("Run returned %v", err)
	}
	uploads := h.api.callsTo(client.InventoryPath)
	if len(uploads) != 1 {
		t.Fatalf("%d inventory calls, want 1", len(uploads))
	}
	upload := uploads[0]
	assertSentWithLength(t, upload)
	for header, want := range map[string]string{
		"Authorization":    "Bearer " + testCredential,
		"Content-Encoding": "gzip",
		"Content-Type":     "application/json",
	} {
		if got := upload.Header.Get(header); got != want {
			t.Errorf("%s %q, want %q", header, got, want)
		}
	}
	document := inflateOneMember(t, upload.Body)
	if got := jsonKeys(t, document); !reflect.DeepEqual(got, []string{"distribution", "kernel", "package_manager", "packages", "release"}) {
		t.Errorf("inventory keys %v", got)
	}
	var sent struct {
		PackageManager string            `json:"package_manager"`
		Distribution   string            `json:"distribution"`
		Release        string            `json:"release"`
		Kernel         string            `json:"kernel"`
		Packages       []json.RawMessage `json:"packages"`
	}
	if err := json.Unmarshal(document, &sent); err != nil {
		t.Fatal(err)
	}
	if sent.PackageManager != "dpkg" || sent.Distribution != "ubuntu" || sent.Release != "24.04" || sent.Kernel != kernel {
		t.Errorf("inventory %+v", sent)
	}
	want := []inventory.Package{
		pkg("openssl", "3.0.13-0ubuntu3.4", "openssl", "amd64"),
		pkg("libc6", "2.39-0ubuntu8.3", "glibc", "amd64"),
	}
	if len(sent.Packages) != len(want) {
		t.Fatalf("%d packages, want %d", len(sent.Packages), len(want))
	}
	for i, raw := range sent.Packages {
		if got := jsonKeys(t, raw); !reflect.DeepEqual(got, []string{"architecture", "name", "source", "version"}) {
			t.Errorf("package keys %v", got)
		}
		var got inventory.Package
		if err := json.Unmarshal(raw, &got); err != nil {
			t.Fatal(err)
		}
		if got != want[i] {
			t.Errorf("package %d is %+v, want %+v", i, got, want[i])
		}
	}
}

// AC-host-agent-skeleton-10
func TestTheInventoryFollowsItsIntervalAndPackageChanges(t *testing.T) {
	root := ubuntuRoot(t)
	h := enrolledHarness(t, root, 8)
	h.api.on(client.CheckinPath, reply{Status: http.StatusOK, Body: checkinOK})
	h.api.on(client.InventoryPath, reply{Status: http.StatusCreated, Body: inventoryOK})
	h.clock.hooks[7] = func() {
		later := time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)
		if err := os.Chtimes(filepath.Join(root, "var/lib/dpkg/status"), later, later); err != nil {
			t.Error(err)
		}
	}

	_ = h.run()

	var ticks []int
	checkins := 0
	for _, c := range h.api.all() {
		switch c.Path {
		case client.CheckinPath:
			checkins++
		case client.InventoryPath:
			ticks = append(ticks, checkins)
		}
	}
	if !reflect.DeepEqual(ticks, []int{1, 7, 8}) {
		t.Errorf("inventory went up after check-ins %v, want 1 (start), 7 (six hours) and 8 (package change)", ticks)
	}
}

func manyPackages(count int, name func(int) string) inventory.Snapshot {
	packages := make([]inventory.Package, count)
	for i := range packages {
		packages[i] = pkg(name(i), "1.0-1", "src", "amd64")
	}
	return inventory.Snapshot{PackageManager: inventory.Dpkg, Distribution: "ubuntu", Release: "24.04", Kernel: kernel, Packages: packages}
}

func randomText(random *rand.Rand, length int) string {
	const letters = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+-._~"
	text := make([]byte, length)
	for i := range text {
		text[i] = letters[random.IntN(len(letters))]
	}
	return string(text)
}

// AC-host-agent-skeleton-11
func TestAnInventoryOverTheServersCapsIsNotEncoded(t *testing.T) {
	random := rand.New(rand.NewPCG(1, 2))
	cases := map[string]inventory.Snapshot{
		"too many packages": manyPackages(inventory.MaxPackages+1, func(i int) string { return fmt.Sprintf("p%d", i) }),
		"too many objects":  manyPackages(100, func(int) string { return strings.Repeat("[", 255) }),
		"too much json":     manyPackages(17000, func(int) string { return strings.Repeat("n", 255) }),
		"too much gzip":     manyPackages(12000, func(int) string { return randomText(random, 250) }),
	}
	for name, snapshot := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := client.EncodeInventory(snapshot); !errors.Is(err, client.ErrInventoryTooLarge) {
				t.Errorf("EncodeInventory returned %v, want ErrInventoryTooLarge", err)
			}
		})
	}
	body, err := client.EncodeInventory(manyPackages(inventory.MaxPackages, func(i int) string { return fmt.Sprintf("p%d", i) }))
	if err != nil {
		t.Fatalf("20,000 small packages refused: %v", err)
	}
	if len(body) > 2<<20 {
		t.Errorf("encoded %d bytes", len(body))
	}
	var decoded inventory.Snapshot
	if err := json.Unmarshal(inflateOneMember(t, body), &decoded); err != nil || len(decoded.Packages) != inventory.MaxPackages {
		t.Errorf("decoded %d packages, %v", len(decoded.Packages), err)
	}
}

// AC-host-agent-skeleton-11
func TestTheAgentLogsAnInventoryItCannotSendAndWaitsForTheNextOne(t *testing.T) {
	var status strings.Builder
	for i := range inventory.MaxPackages + 1 {
		fmt.Fprintf(&status, "Package: p%d\nStatus: install ok installed\nVersion: 1.0\nArchitecture: amd64\n\n", i)
	}
	root := hostRoot(t, hostFiles{hostname: hostname, osRelease: ubuntu, kernel: kernel, dpkgStatus: status.String()})
	h := enrolledHarness(t, root, 3)
	h.api.on(client.CheckinPath, reply{Status: http.StatusOK, Body: checkinOK})
	h.api.on(client.InventoryPath, reply{Status: http.StatusCreated, Body: inventoryOK})

	err := h.run()

	if !errors.Is(err, context.Canceled) {
		t.Fatalf("Run returned %v", err)
	}
	if got := len(h.api.callsTo(client.InventoryPath)); got != 0 {
		t.Errorf("%d inventory calls for an inventory over the cap", got)
	}
	logs := h.logs.String()
	if strings.Count(logs, "too large to send") != 1 || !strings.Contains(logs, "level=WARN") {
		t.Errorf("want one warning that the inventory is too large to send: %s", logs)
	}
	if !reflect.DeepEqual(h.clock.sleeps, durations(time.Hour, time.Hour, time.Hour)) {
		t.Errorf("waited %v", h.clock.sleeps)
	}
}
