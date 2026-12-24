package tests

import (
	"context"
	"errors"
	"net/http"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/AuditWard/auditward-agent/internal/client"
	"github.com/AuditWard/auditward-agent/internal/rules"
	"github.com/AuditWard/auditward-agent/internal/sensor"
)

const (
	helperPath    = "/tmp/app/helper"
	appServer     = "/opt/app/server"
	helperExcept  = `[{"rule":"exec_from_temp","path":"` + helperPath + `"}]`
	exceptionWarn = "level=WARN"
)

func exceptionConfig(exceptions string) string {
	return `{"checkin_interval_seconds":3600,"inventory_interval_seconds":21600,"disabled_rules":[],"rule_exceptions":` +
		exceptions + `}`
}

func checkinExcepting(exceptions string) reply {
	return reply{Status: http.StatusOK, Body: `{"config":` + exceptionConfig(exceptions) + `}`}
}

func exceptedDetector(proc string, exceptions ...rules.Exception) (*rules.Detector, *hitLog, *rules.Switches) {
	detector, hits := newTestDetector(proc)
	switches := &rules.Switches{}
	switches.Except(exceptions)
	detector.Switches = switches
	detector.HostMountNS = shellHostMountNS
	return detector, hits, switches
}

func hitPIDs(hits []rules.Hit, rule string) []uint32 {
	var pids []uint32
	for _, hit := range hits {
		if hit.Rule == rule {
			pids = append(pids, hit.Chain[0].PID)
		}
	}
	return pids
}

func twoListeners() *listeners {
	return &listeners{sockets: []sensor.Socket{
		{Protocol: "tcp", Port: 8080, PID: 300, Executable: sensor.Executable{MountNS: shellHostNS, Path: appServer}},
		{Protocol: "tcp", Port: 9090, PID: 310, Executable: sensor.Executable{MountNS: shellHostNS, Path: "/opt/other/server"}},
	}}
}

var dashUnderServer = rules.Exception{Rule: rules.NetworkServiceShell, Parent: appServer, Path: "/usr/bin/dash"}

// AC-host-rule-exceptions-1
func TestATempExceptionSkipsOnlyItsExactPath(t *testing.T) {
	proc := fakeProc(t, map[uint32]procEntry{604: {uid: "0", cmdline: procArgs("/tmp/xmrig", "--donate-level", "1")}})
	detector, hits, _ := exceptedDetector(proc,
		rules.Exception{Rule: rules.ExecFromTemp, Path: helperPath},
		rules.Exception{Rule: rules.ExecFromTemp, Path: "/tmp/xmrig"},
	)

	detector.Handle(hostExec(600, 0, helperPath, 1))
	detector.Handle(hostExec(601, 0, helperPath+"2", 1))
	detector.Handle(hostExec(602, 0, helperPath+"/x", 1))
	detector.Handle(hostExec(603, 0, "/tmp/other", 1))
	detector.Handle(hostExec(604, 0, "/tmp/xmrig", 1))

	if got, want := hitPIDs(hits.all(), rules.ExecFromTemp), []uint32{601, 602, 603}; !reflect.DeepEqual(got, want) {
		t.Errorf("exec_from_temp hits for pids %v, want %v", got, want)
	}
	if got, want := hitPIDs(hits.all(), rules.CryptoMiner), []uint32{604}; !reflect.DeepEqual(got, want) {
		t.Errorf("crypto_miner hits for pids %v, want %v: an exec_from_temp exception must not hide a miner", got, want)
	}
}

// AC-host-rule-exceptions-2
func TestAServiceShellExceptionNeedsBothTheParentAndTheChild(t *testing.T) {
	listening := twoListeners()
	detector, hits, switches := exceptedDetector(fakeProc(t, nil), dashUnderServer)
	detector.HostMountNS = shellHostMountNS
	detector.Listening = listening.listening
	detector.Handle(hostExec(300, 1000, appServer, 1))
	detector.Handle(hostExec(310, 1000, "/opt/other/server", 1))

	detector.Handle(hostExec(500, 1000, "/usr/bin/dash", 300, 1))
	if got := hits.all(); len(got) != 0 || listening.calls != 0 {
		t.Fatalf("hits %+v and %d listener reads, want none for the excepted shell", got, listening.calls)
	}
	detector.Handle(hostExec(501, 1000, "/usr/bin/bash", 300, 1))
	detector.Handle(hostExec(502, 1000, "/usr/bin/dash", 310, 1))

	if got, want := hitPIDs(hits.all(), rules.NetworkServiceShell), []uint32{501, 502}; !reflect.DeepEqual(got, want) {
		t.Errorf("network_service_shell hits for pids %v, want %v", got, want)
	}
	if changed, ignored := switches.Except(nil); !changed || ignored != 0 {
		t.Errorf("clearing the exceptions answered changed %v and %d ignored, want true and 0", changed, ignored)
	}
	detector.Handle(hostExec(503, 1000, "/usr/bin/dash", 300, 1))
	if _, ok := serviceHitFor(hits.all(), 503); !ok {
		t.Error("the shell made no hit once its exception was removed")
	}
}

// AC-host-rule-exceptions-2
func TestAServiceShellExceptionKnowsAParentFromProc(t *testing.T) {
	proc := fakeProc(t, map[uint32]procEntry{320: {uid: "1000", exe: appServer, mountNS: shellHostNSLink}})
	detector, hits, _ := exceptedDetector(proc, dashUnderServer)
	detector.HostMountNS = shellHostMountNS
	detector.Listening = listenerAt(320, appServer).listening

	detector.Handle(hostExec(500, 1000, "/usr/bin/dash", 320, 1))

	if got := hits.all(); len(got) != 0 {
		t.Errorf("hits %+v, want none for a shell under the excepted parent read from /proc", got)
	}
}

// AC-host-rule-exceptions-3
func TestATempExceptionNeverCoversADeletedFileOrAMemfd(t *testing.T) {
	detector, hits, _ := exceptedDetector(fakeProc(t, nil),
		rules.Exception{Rule: rules.ExecFromTemp, Path: helperPath},
		rules.Exception{Rule: rules.ExecFromTemp, Path: "/memfd:helper"},
	)
	deleted := hostExec(600, 0, helperPath, 1)
	deleted.Deleted = true

	detector.Handle(deleted)
	detector.Handle(hostExec(601, 0, "/memfd:helper", 1))

	if got, want := hitPIDs(hits.all(), rules.ExecFromTemp), []uint32{600, 601}; !reflect.DeepEqual(got, want) {
		t.Errorf("exec_from_temp hits for pids %v, want %v", got, want)
	}
}

// AC-host-rule-exceptions-4
func TestExceptionsTheAgentCannotApplyAreIgnoredAndLoggedOnce(t *testing.T) {
	invalid := []rules.Exception{
		{Rule: rules.CryptoMiner, Path: "/tmp/xmrig"},
		{Rule: "no_such_rule", Path: "/tmp/x"},
		{Rule: "EXEC_FROM_TEMP", Path: "/tmp/x"},
		{Rule: rules.ExecFromTemp, Parent: "/usr/sbin/cron", Path: "/tmp/x"},
		{Rule: rules.NetworkServiceShell, Path: "/usr/bin/dash"},
		{Rule: rules.ExecFromTemp, Path: "tmp/x"},
		{Rule: rules.ExecFromTemp, Path: "/memfd:x"},
		{Rule: rules.ExecFromTemp, Path: "/tmp/x (deleted)"},
		{Rule: rules.ExecFromTemp, Path: "/tmp/x" + rules.TruncatedMarker},
		{Rule: rules.NetworkServiceShell, Parent: "[server]", Path: "/usr/bin/dash"},
		{Rule: rules.NetworkServiceShell, Parent: appServer, Path: "bin/dash"},
	}
	proc := fakeProc(t, map[uint32]procEntry{601: {uid: "0", cmdline: procArgs("/tmp/xmrig", "--donate-level", "1")}})
	detector, hits := newTestDetector(proc)
	switches := &rules.Switches{}
	detector.Switches = switches
	detector.HostMountNS = shellHostMountNS
	detector.Listening = listenerAt(300, appServer).listening

	if changed, ignored := switches.Except(invalid); !changed || ignored != len(invalid) {
		t.Fatalf("Except answered changed %v and %d ignored, want true and %d", changed, ignored, len(invalid))
	}
	detector.Handle(hostExec(300, 1000, appServer, 1))
	detector.Handle(hostExec(600, 0, "/tmp/x", 1))
	detector.Handle(hostExec(601, 0, "/tmp/xmrig", 1))
	detector.Handle(hostExec(602, 0, "/memfd:x", 1))
	detector.Handle(hostExec(500, 1000, "/usr/bin/dash", 300, 1))

	if got, want := hitPIDs(hits.all(), rules.ExecFromTemp), []uint32{600, 601, 602}; !reflect.DeepEqual(got, want) {
		t.Errorf("exec_from_temp hits for pids %v, want %v", got, want)
	}
	if got, want := hitPIDs(hits.all(), rules.CryptoMiner), []uint32{601}; !reflect.DeepEqual(got, want) {
		t.Errorf("crypto_miner hits for pids %v, want %v", got, want)
	}
	if got, want := hitPIDs(hits.all(), rules.NetworkServiceShell), []uint32{500}; !reflect.DeepEqual(got, want) {
		t.Errorf("network_service_shell hits for pids %v, want %v", got, want)
	}

	h := newDetectionsHarness(t)
	h.detections.Except(invalid)
	h.detections.Except(invalid)
	if n := strings.Count(h.logs.String(), exceptionWarn); n != 1 {
		t.Errorf("%d warnings for the same ignored exceptions applied twice, want 1: %s", n, h.logs.String())
	}
	if changed, _ := h.detections.Switches.Except(invalid); changed {
		t.Error("applying the same list again reported a change")
	}
	var none *rules.Switches
	if changed, ignored := none.Except(invalid); changed || ignored != 0 {
		t.Error("nil switches must take no exceptions")
	}
}

// AC-host-rule-exceptions-5
func TestACheckinExceptionSkipsThePathUntilALaterCheckinDropsIt(t *testing.T) {
	h := enrolledHarness(t, ubuntuRoot(t), 2)
	h.agent.Detections = client.NewDetections(h.agent.Client, quietLog(), time.Now, detectionsBackoff)
	detector, hits := newTestDetector(fakeProc(t, nil))
	detector.Switches = h.agent.Detections.Switches
	detector.HostMountNS = shellHostMountNS
	h.api.on(client.CheckinPath, checkinExcepting(helperExcept), checkinExcepting(`[]`))
	h.api.on(client.InventoryPath, reply{Status: http.StatusCreated, Body: inventoryOK})
	h.clock.hooks[1] = func() {
		detector.Handle(hostExec(600, 0, helperPath, 1))
		detector.Handle(hostExec(601, 0, "/tmp/other", 1))
	}

	if err := h.run(); !errors.Is(err, context.Canceled) {
		t.Fatalf("Run returned %v", err)
	}
	detector.Handle(hostExec(602, 0, helperPath, 1))

	if got, want := hitPIDs(hits.all(), rules.ExecFromTemp), []uint32{601, 602}; !reflect.DeepEqual(got, want) {
		t.Errorf("exec_from_temp hits for pids %v, want %v", got, want)
	}
}

// AC-host-rule-exceptions-5
func TestTheEnrollmentConfigCarriesExceptions(t *testing.T) {
	h := newHarness(t, ubuntuRoot(t), 1)
	h.agent.Detections = client.NewDetections(h.agent.Client, quietLog(), time.Now, detectionsBackoff)
	detector, hits := newTestDetector(fakeProc(t, nil))
	detector.Switches = h.agent.Detections.Switches
	detector.HostMountNS = shellHostMountNS
	enrolled := `{"host_id":"00000000-0000-0000-0000-00000000000a","credential":"` + testCredential + `","config":` +
		exceptionConfig(helperExcept) + `}`
	h.api.on(client.EnrollPath, reply{Status: http.StatusCreated, Body: enrolled})

	if err := h.run(); !errors.Is(err, context.Canceled) {
		t.Fatalf("Run returned %v", err)
	}
	detector.Handle(hostExec(600, 0, helperPath, 1))

	if got := hits.all(); len(got) != 0 {
		t.Errorf("hits %+v, want none for a path the enrollment answer excepted", got)
	}
}

// AC-host-rule-exceptions-5
func TestAFailedCheckinKeepsTheExceptions(t *testing.T) {
	h := enrolledHarness(t, ubuntuRoot(t), 2)
	h.agent.Backoff.Attempts = 1
	h.agent.Detections = client.NewDetections(h.agent.Client, quietLog(), time.Now, detectionsBackoff)
	detector, hits := newTestDetector(fakeProc(t, nil))
	detector.Switches = h.agent.Detections.Switches
	detector.HostMountNS = shellHostMountNS
	h.api.on(client.CheckinPath, checkinExcepting(helperExcept), reply{Status: http.StatusServiceUnavailable, Body: `{"detail":"down"}`})
	h.api.on(client.InventoryPath, reply{Status: http.StatusCreated, Body: inventoryOK})

	if err := h.run(); !errors.Is(err, context.Canceled) {
		t.Fatalf("Run returned %v", err)
	}
	if n := len(h.api.callsTo(client.CheckinPath)); n != 2 {
		t.Fatalf("%d check-ins, want 2", n)
	}
	detector.Handle(hostExec(600, 0, helperPath, 1))

	if got := hits.all(); len(got) != 0 {
		t.Errorf("hits %+v, want none: the exception must hold after a failed check-in", got)
	}
}

// AC-host-rule-exceptions-5
func TestTheConfigAnswerDecodesExceptions(t *testing.T) {
	api := newFakeAPI(t)
	body := `[{"rule":"network_service_shell","parent":"` + appServer + `","path":"/usr/bin/dash"},{"rule":"exec_from_temp","path":"` +
		helperPath + `"}]`
	api.on(client.CheckinPath, checkinExcepting(body))
	c := &client.Client{BaseURL: api.srv.URL, HTTP: api.srv.Client(), UserAgent: "test"}

	config, err := c.Checkin(context.Background(), testCredential, client.Checkin{AgentVersion: agentVersion})

	if err != nil {
		t.Fatal(err)
	}
	want := []rules.Exception{dashUnderServer, {Rule: rules.ExecFromTemp, Path: helperPath}}
	if !reflect.DeepEqual(config.RuleExceptions, want) {
		t.Errorf("exceptions %+v, want %+v", config.RuleExceptions, want)
	}
}

// AC-host-rule-exceptions-7
func TestApplyingExceptionsWhileTheDetectorRunsIsRaceFree(t *testing.T) {
	h := newDetectionsHarness(t)
	detector := rules.NewDetector(fakeProc(t, nil), agentPID, time.Now, testUsers, h.detections.Report)
	detector.Switches = h.detections.Switches
	detector.HostMountNS = shellHostMountNS
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		detector.Run(ctx, quietLog())
	}()

	excepted := []rules.Exception{{Rule: rules.ExecFromTemp, Path: helperPath}}
	for n := range 200 {
		if n%2 == 0 {
			h.detections.Except(excepted)
		} else {
			h.detections.Except(nil)
		}
		detector.Observe(hostExec(600, 0, helperPath, 1))
	}
	cancel()
	wg.Wait()

	if changed, _ := h.detections.Switches.Except(nil); changed {
		t.Error("the last list applied, an empty one, is not the one in force")
	}
}

// AC-host-rule-exceptions-8
func TestAnExceptionHoldsOnlyInTheHostMountNamespace(t *testing.T) {
	cases := map[string]struct {
		exec   uint32
		parent uint32
		host   func() (uint32, error)
	}{
		"the exec runs in a container":   {shellContainerNS, shellHostNS, shellHostMountNS},
		"the parent runs in a container": {shellHostNS, shellContainerNS, shellHostMountNS},
		"the host namespace is unknown":  {shellHostNS, shellHostNS, nil},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			detector, hits, _ := exceptedDetector(fakeProc(t, nil), dashUnderServer, rules.Exception{Rule: rules.ExecFromTemp, Path: helperPath})
			detector.HostMountNS = c.host
			detector.Listening = listenerAt(300, appServer).listening
			server := procExec(300, 1000, appServer, 1)
			server.MountNS = c.parent
			shell := procExec(500, 1000, "/usr/bin/dash", 300, 1)
			shell.MountNS = c.exec
			helper := procExec(600, 0, helperPath, 300, 1)
			helper.MountNS = c.exec

			detector.Handle(server)
			detector.Handle(shell)
			detector.Handle(helper)

			wantTemp := []uint32(nil)
			if c.exec != shellHostNS || c.host == nil {
				wantTemp = []uint32{600}
			}
			if got := hitPIDs(hits.all(), rules.ExecFromTemp); !reflect.DeepEqual(got, wantTemp) {
				t.Errorf("exec_from_temp hits for pids %v, want %v", got, wantTemp)
			}
			if got, want := hitPIDs(hits.all(), rules.NetworkServiceShell), []uint32{500}; !reflect.DeepEqual(got, want) {
				t.Errorf("network_service_shell hits for pids %v, want %v", got, want)
			}
		})
	}
}

// AC-host-rule-exceptions-3
func TestADeletedParentNeverMatchesAServiceShellException(t *testing.T) {
	t.Run("from the table", func(t *testing.T) {
		detector, hits, _ := exceptedDetector(fakeProc(t, nil), dashUnderServer)
		detector.Listening = listenerAt(300, appServer).listening
		server := hostExec(300, 1000, appServer, 1)
		server.Deleted = true

		detector.Handle(server)
		detector.Handle(hostExec(500, 1000, "/usr/bin/dash", 300, 1))

		if got, want := hitPIDs(hits.all(), rules.NetworkServiceShell), []uint32{500}; !reflect.DeepEqual(got, want) {
			t.Errorf("network_service_shell hits for pids %v, want %v", got, want)
		}
	})
	t.Run("from proc", func(t *testing.T) {
		proc := fakeProc(t, map[uint32]procEntry{320: {uid: "1000", exe: appServer + " (deleted)", mountNS: shellHostNSLink}})
		detector, hits, _ := exceptedDetector(proc, dashUnderServer)
		detector.Listening = listenerAt(320, appServer).listening

		detector.Handle(hostExec(500, 1000, "/usr/bin/dash", 320, 1))

		if got, want := hitPIDs(hits.all(), rules.NetworkServiceShell), []uint32{500}; !reflect.DeepEqual(got, want) {
			t.Errorf("network_service_shell hits for pids %v, want %v", got, want)
		}
	})
}

// AC-host-rule-exceptions-4
func TestAnExceptionPathMustBeClean(t *testing.T) {
	unclean := []rules.Exception{
		{Rule: rules.ExecFromTemp, Path: "/tmp/app/../app/helper"},
		{Rule: rules.ExecFromTemp, Path: "/tmp//app/helper"},
		{Rule: rules.ExecFromTemp, Path: "/tmp/app/helper/"},
		{Rule: rules.ExecFromTemp, Path: "/tmp/./app/helper"},
		{Rule: rules.NetworkServiceShell, Parent: "/opt/app/../app/server", Path: "/usr/bin/dash"},
	}
	h := newDetectionsHarness(t)

	if changed, ignored := h.detections.Switches.Except(unclean); !changed || ignored != len(unclean) {
		t.Fatalf("Except answered changed %v and %d ignored, want true and %d", changed, ignored, len(unclean))
	}
	h.detections.Switches.Except(nil)
	h.detections.Except(unclean)
	if n := strings.Count(h.logs.String(), exceptionWarn); n != 1 {
		t.Errorf("%d warnings for unclean exception paths, want 1: %s", n, h.logs.String())
	}
}
