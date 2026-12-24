package tests

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"path/filepath"
	"reflect"
	"slices"
	"testing"

	"github.com/AuditWard/auditward-agent/internal/client"
	"github.com/AuditWard/auditward-agent/internal/inventory"
	"github.com/AuditWard/auditward-agent/internal/sensor"
)

const (
	opensslPath    = "/usr/bin/openssl"
	opensslVersion = "3.0.13-0ubuntu3.4"
	appServerPath  = "/opt/app/bin/server"
)

type sentPort struct {
	Port       int               `json:"port"`
	Executable string            `json:"executable"`
	Package    map[string]string `json:"package"`
	keys       []string
}

func portsSent(t *testing.T, h *harness) []sentPort {
	t.Helper()
	var body struct {
		Runtime struct {
			Listening []json.RawMessage `json:"listening"`
		} `json:"runtime"`
	}
	if err := json.Unmarshal(h.api.callsTo(client.CheckinPath)[0].Body, &body); err != nil {
		t.Fatal(err)
	}
	ports := make([]sentPort, 0, len(body.Runtime.Listening))
	for _, raw := range body.Runtime.Listening {
		var port sentPort
		if err := json.Unmarshal(raw, &port); err != nil {
			t.Fatal(err)
		}
		port.keys = jsonKeys(t, raw)
		ports = append(ports, port)
	}
	return ports
}

func sentOn(t *testing.T, ports []sentPort, number int) sentPort {
	t.Helper()
	index := slices.IndexFunc(ports, func(p sentPort) bool { return p.Port == number })
	if index < 0 {
		t.Fatalf("no port %d in %+v", number, ports)
	}
	return ports[index]
}

func withoutPackage(t *testing.T, port sentPort) {
	t.Helper()
	if slices.Contains(port.keys, "package") || port.Package != nil {
		t.Errorf("port %d (%s) carries package %v, want none", port.Port, port.Executable, port.Package)
	}
}

func listenerSensor(sockets ...sensor.Socket) *fakeSensor {
	return &fakeSensor{hostNS: hostMountNS, runs: loadedOn(hostMountNS, libcPath), sockets: sockets}
}

// AC-listener-package-owner-2
func TestAListeningProgramCarriesThePackageThatOwnsIt(t *testing.T) {
	runner := listenerSensor(socket(inventory.TCP, "0.0.0.0", 4433, 10, opensslPath))

	h := sensorHarness(t, dpkgFilesRoot(t), runner)

	got := sentOn(t, portsSent(t, h), 4433)
	if want := map[string]string{"name": "openssl", "version": opensslVersion}; !reflect.DeepEqual(got.Package, want) {
		t.Errorf("port 4433 package %v, want %v", got.Package, want)
	}
}

// AC-listener-package-owner-3
func TestNoPackageIsGuessedForAListeningProgram(t *testing.T) {
	inContainer := socket(inventory.TCP, "0.0.0.0", 4434, 11, opensslPath)
	inContainer.Executable.MountNS = containerNS
	deleted := socket(inventory.TCP, "0.0.0.0", 4435, 12, opensslPath)
	deleted.Deleted = true
	runner := listenerSensor(
		socket(inventory.TCP, "0.0.0.0", 4433, 10, opensslPath),
		socket(inventory.TCP, "0.0.0.0", 8080, 13, appServerPath),
		inContainer,
		deleted,
		socket(inventory.UDP, "0.0.0.0", 68, 14, ""),
	)

	h := sensorHarness(t, dpkgFilesRoot(t), runner)

	ports := portsSent(t, h)
	if owned := sentOn(t, ports, 4433); owned.Package["name"] != "openssl" {
		t.Errorf("the owned program on port 4433 carries %v, want openssl", owned.Package)
	}
	for _, number := range []int{8080, 4434, 4435, 68} {
		withoutPackage(t, sentOn(t, ports, number))
	}
}

// AC-listener-package-owner-3
func TestAProgramTwoPackagesListHasNoPackage(t *testing.T) {
	root := dpkgFilesRoot(t)
	writeFile(t, filepath.Join(root, "var/lib/dpkg/info/zlib1g:amd64.list"), "/.\n/usr/lib/x86_64-linux-gnu/libz.so.1.3\n"+opensslPath+"\n")
	runner := listenerSensor(socket(inventory.TCP, "0.0.0.0", 4433, 10, opensslPath))

	h := sensorHarness(t, root, runner)

	withoutPackage(t, sentOn(t, portsSent(t, h), 4433))
}

// AC-listener-package-owner-3
func TestAProgramTwoVersionsOfOnePackageListHasNoPackage(t *testing.T) {
	const sshd = "/usr/sbin/sshd"
	files := sshd + "\topenssh-server\t(none)\t8.7p1\t38.el9\tx86_64\topenssh-8.7p1-38.el9.src.rpm\n" +
		sshd + "\topenssh-server\t(none)\t9.0p1\t1.el9\tx86_64\topenssh-9.0p1-1.el9.src.rpm\n" +
		"/usr/sbin/httpd\thttpd\t(none)\t2.4.62\t1.el9\tx86_64\thttpd-2.4.62-1.el9.src.rpm\n"
	h := enrolledHarness(t, hostRoot(t, hostFiles{hostname: hostname, osRelease: ubuntu, kernel: kernel}), 1)
	h.agent.Inventory = inventory.Collector{Root: h.agent.Inventory.(inventory.Collector).Root, Rpm: noRpm,
		RpmFiles: func(context.Context) ([]byte, error) { return []byte(files), nil }}
	runner := listenerSensor(socket(inventory.TCP, "0.0.0.0", 22, 10, sshd), socket(inventory.TCP, "0.0.0.0", 80, 11, "/usr/sbin/httpd"))
	h.agent.Kernel = &fakeKernel{}
	h.agent.Sensor = runner
	h.agent.DropCapabilities = runner.drop
	h.api.on(client.CheckinPath, reply{Status: http.StatusOK, Body: checkinOK})
	h.api.on(client.InventoryPath, reply{Status: http.StatusCreated, Body: inventoryOK})
	if err := h.run(); !errors.Is(err, context.Canceled) {
		t.Fatalf("Run returned %v", err)
	}

	ports := portsSent(t, h)
	if want := map[string]string{"name": "httpd", "version": "2.4.62-1.el9"}; !reflect.DeepEqual(sentOn(t, ports, 80).Package, want) {
		t.Errorf("port 80 package %v, want %v from the rpm database", sentOn(t, ports, 80).Package, want)
	}
	withoutPackage(t, sentOn(t, ports, 22))
}

// AC-listener-package-owner-3
func TestAProgramOnePackageListsOnTwoArchitecturesCarriesIt(t *testing.T) {
	const server = "/usr/sbin/sslserver"
	root := dpkgFilesRoot(t)
	info := filepath.Join(root, "var/lib/dpkg/info")
	writeFile(t, filepath.Join(info, "libssl3:amd64.list"), "/.\n/usr/lib/x86_64-linux-gnu/libssl.so.3\n"+server+"\n")
	writeFile(t, filepath.Join(info, "libssl3:i386.list"), "/.\n/usr/lib/i386-linux-gnu/libssl.so.3\n"+server+"\n")
	runner := listenerSensor(socket(inventory.TCP, "0.0.0.0", 4443, 10, server))

	h := sensorHarness(t, root, runner)

	got := sentOn(t, portsSent(t, h), 4443)
	if want := map[string]string{"name": "libssl3", "version": opensslVersion}; !reflect.DeepEqual(got.Package, want) {
		t.Errorf("port 4443 package %v, want %v, the one name and version both architectures list", got.Package, want)
	}
}

// AC-listener-package-owner-3
func TestNoPackageIsSentWithoutTheHostNamespaceOrAPackageDatabase(t *testing.T) {
	withoutNamespace := listenerSensor(socket(inventory.TCP, "0.0.0.0", 4433, 10, opensslPath))
	withoutNamespace.hostNS = 0
	withoutDatabase := listenerSensor(socket(inventory.TCP, "0.0.0.0", 4433, 10, opensslPath))
	root := hostRoot(t, hostFiles{hostname: hostname, osRelease: ubuntu, kernel: kernel})

	for name, h := range map[string]*harness{
		"no host namespace": sensorHarness(t, dpkgFilesRoot(t), withoutNamespace),
		"no database":       sensorHarness(t, root, withoutDatabase),
	} {
		t.Run(name, func(t *testing.T) {
			withoutPackage(t, sentOn(t, portsSent(t, h), 4433))
		})
	}
}

// AC-listener-package-owner-4
func TestAListeningProgramDoesNotAddToTheLoadedPackages(t *testing.T) {
	runner := listenerSensor(socket(inventory.TCP, "0.0.0.0", 4433, 10, opensslPath))

	h := sensorHarness(t, dpkgFilesRoot(t), runner)

	got, _ := checkinRuntime(t, h.api.callsTo(client.CheckinPath)[0])
	if want := []client.LoadedPackage{{Name: "libc6", Version: "2.39-0ubuntu8.3"}}; !reflect.DeepEqual(got.LoadedPackages, want) {
		t.Errorf("loaded packages %+v, want only the owner of the loaded file %+v", got.LoadedPackages, want)
	}
}
