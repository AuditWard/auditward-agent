package tests

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/AuditWard/auditward-agent/internal/client"
	"github.com/AuditWard/auditward-agent/internal/sensor"
)

type sentPackages struct {
	LoadedPackages     []client.LoadedPackage    `json:"loaded_packages"`
	LoadedPackageCount int                       `json:"loaded_package_count"`
	Listening          []client.ListeningPort    `json:"listening"`
	Executables        []client.RecentExecutable `json:"executables"`
	Sensor             client.SensorCounters     `json:"sensor"`
	Truncated          bool                      `json:"truncated"`
}

func packagesSent(t *testing.T, raw []byte) sentPackages {
	t.Helper()
	var got sentPackages
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	return got
}

func checkinRuntime(t *testing.T, c call) (sentPackages, []string) {
	t.Helper()
	var body struct {
		Runtime json.RawMessage `json:"runtime"`
	}
	if err := json.Unmarshal(c.Body, &body); err != nil {
		t.Fatal(err)
	}
	return packagesSent(t, body.Runtime), runtimeKeys(t, c)
}

func loadedOn(mountNS uint32, paths ...string) []sensor.Run {
	var runs []sensor.Run
	for _, path := range paths {
		runs = append(runs, sensor.Run{Executable: sensor.Executable{MountNS: mountNS, Path: path}, LastSeen: sensorStart})
	}
	return runs
}

// AC-host-loaded-packages-5
func TestTheCheckInCarriesThePackagesLoadedOnTheHost(t *testing.T) {
	runner := &fakeSensor{
		hostNS:   hostMountNS,
		runs:     loadedOn(hostMountNS, "/usr/bin/openssl"),
		loaded:   slices.Concat(loadedOn(hostMountNS, libcPath, "/opt/app/lib/libapp.so"), loadedOn(containerNS, libsslPath)),
		counters: &sensor.Counters{Dropped: 1, EvictedFiles: 6, CappedFiles: 3},
	}

	h := sensorHarness(t, dpkgFilesRoot(t), runner)

	got, keys := checkinRuntime(t, h.api.callsTo(client.CheckinPath)[0])
	want := []client.LoadedPackage{{Name: "libc6", Version: "2.39-0ubuntu8.3"}, {Name: "openssl", Version: "3.0.13-0ubuntu3.4"}}
	if !reflect.DeepEqual(got.LoadedPackages, want) || got.LoadedPackageCount != 2 {
		t.Errorf("loaded packages %+v (count %d)\nwant %+v, libssl3 left out since only a container mapped it",
			got.LoadedPackages, got.LoadedPackageCount, want)
	}
	if !slices.Contains(keys, "loaded_packages") || !slices.Contains(keys, "loaded_package_count") {
		t.Errorf("runtime keys %q", keys)
	}
	if got.Sensor.EvictedFiles != 6 || got.Sensor.CappedFiles != 3 {
		t.Errorf("sensor counters %+v, want 6 evicted and 3 capped files", got.Sensor)
	}
}

// AC-host-loaded-packages-5
func TestNoLoadedPackagesAreSentWithoutTheHostNamespaceOrAPackageDatabase(t *testing.T) {
	withoutNamespace := &fakeSensor{loaded: loadedOn(hostMountNS, libcPath)}
	withoutDatabase := &fakeSensor{hostNS: hostMountNS, loaded: loadedOn(hostMountNS, libcPath)}
	root := hostRoot(t, hostFiles{hostname: hostname, osRelease: ubuntu, kernel: kernel})

	for name, h := range map[string]*harness{
		"no host namespace": sensorHarness(t, dpkgFilesRoot(t), withoutNamespace),
		"no database":       sensorHarness(t, root, withoutDatabase),
	} {
		_, keys := checkinRuntime(t, h.api.callsTo(client.CheckinPath)[0])
		if slices.Contains(keys, "loaded_packages") || slices.Contains(keys, "loaded_package_count") {
			t.Errorf("%s: runtime keys %q, want no loaded packages", name, keys)
		}
	}
}

// AC-host-loaded-packages-5
func TestWithoutTheSensorNoLoadedPackagesAreSent(t *testing.T) {
	h := enrolledHarness(t, dpkgFilesRoot(t), 1)
	h.api.on(client.CheckinPath, reply{Status: http.StatusOK, Body: checkinOK})
	h.api.on(client.InventoryPath, reply{Status: http.StatusCreated, Body: inventoryOK})
	if err := h.run(); !errors.Is(err, context.Canceled) {
		t.Fatalf("Run returned %v", err)
	}

	_, keys := checkinRuntime(t, h.api.callsTo(client.CheckinPath)[0])

	if slices.Contains(keys, "loaded_packages") {
		t.Errorf("runtime keys %q without a sensor", keys)
	}
}

func packageFacts(packages int, executables int) client.RuntimeFacts {
	facts := bigFacts(10, executables)
	for i := range packages {
		facts.LoadedPackages = append(facts.LoadedPackages, client.LoadedPackage{
			Name:    fmt.Sprintf("lib%s-%05d", strings.Repeat("p", 40), i),
			Version: "1:2.3.4-0ubuntu" + strings.Repeat("9", 20),
		})
	}
	return facts
}

// AC-host-loaded-packages-6
func TestLoadedPackagesAreKeptAfterTheListeningPortsAndBeforeTheExecutables(t *testing.T) {
	facts := packageFacts(200, sensor.MaxExecutables)

	body, _, runtime := fitted(t, client.FitCheckin(client.Checkin{Identity: hugeIdentity()}, facts))

	got := packagesSent(t, runtime)
	if len(body) > client.CheckinBytes || len(runtime) > client.RuntimeBytes {
		t.Fatalf("check-in %d bytes, runtime %d bytes", len(body), len(runtime))
	}
	if !got.Truncated || len(got.Listening) != 10 || len(got.LoadedPackages) != 200 || got.LoadedPackageCount != 200 {
		t.Errorf("truncated %v, %d ports, %d packages (count %d), want every port and package", got.Truncated,
			len(got.Listening), len(got.LoadedPackages), got.LoadedPackageCount)
	}
	if len(got.Executables) >= sensor.MaxExecutables {
		t.Errorf("%d executables kept, want the executables cut first", len(got.Executables))
	}
}

// AC-host-loaded-packages-6
func TestLoadedPackagesAreCutSortedAndCounted(t *testing.T) {
	facts := packageFacts(client.MaxLoadedPackages+30, 5)
	slices.Reverse(facts.LoadedPackages)

	_, _, runtime := fitted(t, client.FitCheckin(client.Checkin{}, facts))

	got := packagesSent(t, runtime)
	if client.MaxLoadedPackages != 2048 || got.LoadedPackageCount != client.MaxLoadedPackages || !got.Truncated {
		t.Fatalf("count %d of cap %d, truncated %v", got.LoadedPackageCount, client.MaxLoadedPackages, got.Truncated)
	}
	if len(got.LoadedPackages) == 0 || len(got.LoadedPackages) >= client.MaxLoadedPackages || len(got.Executables) != 0 {
		t.Fatalf("%d packages and %d executables, want a cut package list and no executable", len(got.LoadedPackages),
			len(got.Executables))
	}
	for i, found := range got.LoadedPackages {
		if want := fmt.Sprintf("lib%s-%05d", strings.Repeat("p", 40), i); found.Name != want {
			t.Fatalf("package %d is %s, want the sorted prefix (%s)", i, found.Name, want)
		}
	}
}

// AC-host-loaded-packages-6
func TestTheSameLoadedPackagesAlwaysGiveTheSameBody(t *testing.T) {
	facts := packageFacts(900, 100)
	shuffled := packageFacts(900, 100)
	shuffled.LoadedPackages = append(shuffled.LoadedPackages, shuffled.LoadedPackages[3])
	random := rand.New(rand.NewPCG(3, 4))
	random.Shuffle(len(shuffled.LoadedPackages), func(i, j int) {
		shuffled.LoadedPackages[i], shuffled.LoadedPackages[j] = shuffled.LoadedPackages[j], shuffled.LoadedPackages[i]
	})

	first, _, _ := fitted(t, client.FitCheckin(client.Checkin{}, facts))
	second, _, _ := fitted(t, client.FitCheckin(client.Checkin{}, shuffled))

	if !bytes.Equal(first, second) {
		t.Error("the same packages in another order, one repeated, gave another check-in")
	}
}

// AC-host-loaded-packages-6
func TestASmallPackageListIsSentWhole(t *testing.T) {
	facts := client.RuntimeFacts{LoadedPackages: []client.LoadedPackage{{Name: "zlib1g", Version: "1"}, {Name: "bash", Version: "5"}},
		Sensor: &client.SensorCounters{}}

	_, _, runtime := fitted(t, client.FitCheckin(client.Checkin{}, facts))

	got := packagesSent(t, runtime)
	if got.Truncated || got.LoadedPackageCount != 2 || got.LoadedPackages[0].Name != "bash" || bytes.Contains(runtime, []byte("truncated")) {
		t.Errorf("runtime %s, want both packages sorted and nothing cut", runtime)
	}
	if !bytes.Contains(runtime, []byte(`"evicted_files":0`)) || !bytes.Contains(runtime, []byte(`"capped_files":0`)) {
		t.Errorf("runtime %s, want the file counters", runtime)
	}
}
