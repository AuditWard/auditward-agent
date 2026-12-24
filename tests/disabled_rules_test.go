package tests

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/AuditWard/auditward-agent/internal/client"
	"github.com/AuditWard/auditward-agent/internal/rules"
)

func configWith(disabled string) string {
	return `{"checkin_interval_seconds":3600,"inventory_interval_seconds":21600,"disabled_rules":` + disabled + `}`
}

func checkinWith(disabled string) reply {
	return reply{Status: http.StatusOK, Body: `{"config":` + configWith(disabled) + `}`}
}

func ruleHit(rule string, n int) rules.Hit {
	hit := numberedHit(n)
	hit.Rule = rule
	return hit
}

func sentRules(t *testing.T, calls []call) []string {
	t.Helper()
	var found []string
	for _, c := range calls {
		for _, raw := range decodeBatch(t, c).Hits {
			var hit rules.Hit
			if err := json.Unmarshal(raw, &hit); err != nil {
				t.Fatal(err)
			}
			found = append(found, hit.Rule)
		}
	}
	return found
}

func hitRules(hits []rules.Hit) []string {
	var found []string
	for _, hit := range hits {
		found = append(found, hit.Rule)
	}
	return found
}

func switchedDetector(proc string, disabled ...string) (*rules.Detector, *hitLog, *rules.Switches) {
	detector, hits := newTestDetector(proc)
	switches := &rules.Switches{}
	switches.Set(disabled)
	detector.Switches = switches
	return detector, hits, switches
}

// AC-agent-disabled-rules-1
func TestATurnedOffRuleMakesNoHitAndTheOthersStillDo(t *testing.T) {
	proc := fakeProc(t, map[uint32]procEntry{601: {uid: "0", cmdline: procArgs("/tmp/xmrig", "-o", "pool.example:3333")}})
	detector, hits, _ := switchedDetector(proc, rules.ExecFromTemp)

	detector.Handle(procExec(600, 0, "/tmp/x", 1))
	detector.Handle(procExec(601, 0, "/tmp/xmrig", 1))

	if got, want := hitRules(hits.all()), []string{rules.CryptoMiner}; !reflect.DeepEqual(got, want) {
		t.Errorf("hits %v, want only %v", got, want)
	}
}

// AC-agent-disabled-rules-2
func TestATurnedOffServiceShellRuleReadsNoListeners(t *testing.T) {
	reverse := procEntry{
		uid: "0",
		fds: map[string]string{"0": "socket:[1111]", "1": "socket:[1111]"},
		net: map[string]string{"tcp": socketTableHeader + socketRow("0100007F:1F90", "0500000A:115C", "01", "1111")},
	}
	proc := fakeProc(t, map[uint32]procEntry{500: reverse})
	listening := listenerAt(300, "/opt/app/server")
	detector, hits, _ := switchedDetector(proc, rules.NetworkServiceShell)
	detector.HostMountNS = shellHostMountNS
	detector.Listening = listening.listening

	detector.Handle(procExec(500, 0, "/usr/bin/dash", 410, 1))
	detector.Handle(procExec(501, 1000, "/usr/bin/bash", 300, 1))

	if got := hits.all(); len(got) != 0 {
		t.Errorf("hits %+v, want none", got)
	}
	if listening.calls != 0 {
		t.Errorf("%d listener reads, want none while the rule is off", listening.calls)
	}
}

// AC-agent-disabled-rules-2
func TestWithEveryRuleOffNothingFires(t *testing.T) {
	proc := fakeProc(t, map[uint32]procEntry{601: {uid: "0", cmdline: procArgs("/tmp/xmrig", "--donate-level", "1")}})
	listening := listenerAt(300, "/opt/app/server")
	detector, hits, _ := switchedDetector(proc, rules.ExecFromTemp, rules.CryptoMiner, rules.NetworkServiceShell)
	detector.Listening = listening.listening

	detector.Handle(procExec(600, 0, "/tmp/x", 1))
	detector.Handle(procExec(601, 0, "/tmp/xmrig", 1))
	detector.Handle(procExec(602, 0, "/usr/bin/dash", 300, 1))

	if got := hits.all(); len(got) != 0 || listening.calls != 0 {
		t.Errorf("hits %+v and %d listener reads, want none", got, listening.calls)
	}
}

// AC-agent-disabled-rules-3
func TestARuleTurnedBackOnFiresAgain(t *testing.T) {
	detector, hits, switches := switchedDetector(fakeProc(t, nil), rules.ExecFromTemp)
	detector.Handle(procExec(600, 0, "/tmp/x", 1))

	if changed := switches.Set(nil); !changed {
		t.Error("turning the rule back on reported no change")
	}
	detector.Handle(procExec(601, 0, "/tmp/y", 1))

	if got, want := hitRules(hits.all()), []string{rules.ExecFromTemp}; !reflect.DeepEqual(got, want) || hits.all()[0].Chain[0].PID != 601 {
		t.Errorf("hits %+v, want one exec_from_temp hit for pid 601", hits.all())
	}
	if switches.Set(nil) {
		t.Error("setting the same list again reported a change")
	}
}

// AC-agent-disabled-rules-4
func TestUnknownRuleNamesAreIgnored(t *testing.T) {
	proc := fakeProc(t, map[uint32]procEntry{601: {uid: "0", cmdline: procArgs("/tmp/xmrig")}})
	detector, hits, switches := switchedDetector(proc, "no_such_rule", "EXEC_FROM_TEMP", "")

	detector.Handle(procExec(601, 0, "/tmp/xmrig", 1))

	if got, want := hitRules(hits.all()), []string{rules.ExecFromTemp, rules.CryptoMiner}; !reflect.DeepEqual(got, want) {
		t.Errorf("hits %v, want %v", got, want)
	}
	for _, rule := range rules.Names {
		if !switches.On(rule) {
			t.Errorf("rule %s is off after a list of unknown names", rule)
		}
	}
	if want := []string{rules.ExecFromTemp, rules.CryptoMiner, rules.NetworkServiceShell, rules.UnexpectedListener, rules.CredentialFileWrite}; !reflect.DeepEqual(rules.Names, want) {
		t.Errorf("rule names %v, want %v", rules.Names, want)
	}
	var none *rules.Switches
	if !none.On(rules.ExecFromTemp) {
		t.Error("a detector without switches must run every rule")
	}
}

// AC-agent-disabled-rules-5
func TestTurningARuleOffDropsItsSpooledAndMergedHits(t *testing.T) {
	h := newDetectionsHarness(t)
	h.api.on(client.DetectionsPath, reply{Status: http.StatusCreated, Body: detectionsOK})
	h.detections.Spool.Add(ruleHit(rules.ExecFromTemp, 1))
	h.detections.Spool.Add(ruleHit(rules.CryptoMiner, 2))
	h.detections.Spool.Add(ruleHit(rules.ExecFromTemp, 3))
	merged := mergeHit(0, "/usr/bin/bash")
	h.detections.Merger.Add(merged)
	h.detections.Merger.Add(merged)

	h.detections.Disable([]string{rules.ExecFromTemp})
	h.detections.Report(ruleHit(rules.ExecFromTemp, 4))
	h.now = ruleClock.Add(rules.MergeWindow)
	h.send(t)

	if got, want := sentRules(t, h.api.callsTo(client.DetectionsPath)), []string{rules.CryptoMiner}; !reflect.DeepEqual(got, want) {
		t.Errorf("sent %v, want only %v", got, want)
	}
	if h.detections.Spool.Len() != 0 || h.detections.Spool.Bytes() != 0 || h.detections.Spool.Dropped() != 0 {
		t.Errorf("spool holds %d hits in %d bytes with %d counted as full drops, want it empty and no full drops",
			h.detections.Spool.Len(), h.detections.Spool.Bytes(), h.detections.Spool.Dropped())
	}
	if h.detections.Switches.On(rules.ExecFromTemp) || !h.detections.Switches.On(rules.CryptoMiner) {
		t.Error("the detections switches do not match the list")
	}
}

// AC-agent-disabled-rules-6
func TestACheckinThatTurnsARuleOffStopsItsPosts(t *testing.T) {
	h := enrolledHarness(t, ubuntuRoot(t), 1)
	h.agent.Detections = client.NewDetections(h.agent.Client, quietLog(), time.Now, detectionsBackoff)
	h.api.on(client.CheckinPath, checkinWith(`["exec_from_temp"]`))
	h.api.on(client.InventoryPath, reply{Status: http.StatusCreated, Body: inventoryOK})
	h.api.on(client.DetectionsPath, reply{Status: http.StatusCreated, Body: detectionsOK})
	h.agent.Detections.Report(ruleHit(rules.ExecFromTemp, 1))

	if err := h.run(); !errors.Is(err, context.Canceled) {
		t.Fatalf("Run returned %v", err)
	}
	h.agent.Detections.Report(ruleHit(rules.ExecFromTemp, 2))
	h.agent.Detections.Report(ruleHit(rules.CryptoMiner, 3))
	if _, err := h.agent.Detections.Send(context.Background(), testCredential); err != nil {
		t.Fatal(err)
	}

	if got, want := sentRules(t, h.api.callsTo(client.DetectionsPath)), []string{rules.CryptoMiner}; !reflect.DeepEqual(got, want) {
		t.Errorf("sent %v, want only %v", got, want)
	}
}

// AC-agent-disabled-rules-6
func TestALaterCheckinTurnsTheRuleBackOn(t *testing.T) {
	h := enrolledHarness(t, ubuntuRoot(t), 2)
	h.agent.Detections = client.NewDetections(h.agent.Client, quietLog(), time.Now, detectionsBackoff)
	h.api.on(client.CheckinPath, checkinWith(`["exec_from_temp"]`), checkinWith(`[]`))
	h.api.on(client.InventoryPath, reply{Status: http.StatusCreated, Body: inventoryOK})
	h.api.on(client.DetectionsPath, reply{Status: http.StatusCreated, Body: detectionsOK})
	h.clock.hooks[1] = func() { h.agent.Detections.Report(ruleHit(rules.ExecFromTemp, 1)) }

	if err := h.run(); !errors.Is(err, context.Canceled) {
		t.Fatalf("Run returned %v", err)
	}
	h.agent.Detections.Report(ruleHit(rules.ExecFromTemp, 2))
	if _, err := h.agent.Detections.Send(context.Background(), testCredential); err != nil {
		t.Fatal(err)
	}

	calls := h.api.callsTo(client.DetectionsPath)
	if got, want := sentRules(t, calls), []string{rules.ExecFromTemp}; !reflect.DeepEqual(got, want) {
		t.Fatalf("sent %v, want one exec_from_temp hit", got)
	}
	if pid := firstPID(t, decodeBatch(t, calls[0]).Hits[0]); pid != 3 {
		t.Errorf("sent the hit of pid %d, want the one reported after the rule came back on", pid)
	}
}

// AC-agent-disabled-rules-6
func TestTheEnrollmentConfigTurnsRulesOff(t *testing.T) {
	h := newHarness(t, ubuntuRoot(t), 1)
	h.agent.Detections = client.NewDetections(h.agent.Client, quietLog(), time.Now, detectionsBackoff)
	enrolled := `{"host_id":"00000000-0000-0000-0000-00000000000a","credential":"` + testCredential + `","config":` +
		configWith(`["exec_from_temp"]`) + `}`
	h.api.on(client.EnrollPath, reply{Status: http.StatusCreated, Body: enrolled})
	h.api.on(client.DetectionsPath, reply{Status: http.StatusCreated, Body: detectionsOK})

	if err := h.run(); !errors.Is(err, context.Canceled) {
		t.Fatalf("Run returned %v", err)
	}
	h.agent.Detections.Report(ruleHit(rules.ExecFromTemp, 1))
	if _, err := h.agent.Detections.Send(context.Background(), testCredential); err != nil {
		t.Fatal(err)
	}

	if calls := h.api.callsTo(client.DetectionsPath); len(calls) != 0 {
		t.Errorf("%d detections posts, want none for a rule the enrollment answer turned off", len(calls))
	}
}

// AC-agent-disabled-rules-7
func TestApplyingTheConfigWhileTheDetectorRunsIsRaceFree(t *testing.T) {
	proc := fakeProc(t, map[uint32]procEntry{601: {uid: "0", cmdline: procArgs("/tmp/xmrig")}})
	h := newDetectionsHarness(t)
	detector := rules.NewDetector(proc, agentPID, time.Now, testUsers, h.detections.Report)
	detector.Switches = h.detections.Switches
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		detector.Run(ctx, quietLog())
	}()

	for n := range 200 {
		if n%2 == 0 {
			h.detections.Disable([]string{rules.ExecFromTemp, rules.CryptoMiner})
		} else {
			h.detections.Disable(nil)
		}
		detector.Observe(procExec(601, 0, "/tmp/xmrig", 1))
	}
	h.detections.Disable([]string{rules.ExecFromTemp, rules.CryptoMiner})
	cancel()
	wg.Wait()

	if h.detections.Switches.On(rules.ExecFromTemp) || h.detections.Switches.On(rules.CryptoMiner) {
		t.Error("the last config applied is not the one in force")
	}
	if n := h.detections.Spool.Len(); n != 0 {
		t.Errorf("%d hits spooled after both rules were turned off, want none", n)
	}
}

// AC-agent-disabled-rules-5
func TestASendRacingTheConfigLeavesNoHitOfTheTurnedOffRule(t *testing.T) {
	h := newDetectionsHarness(t)
	h.api.on(client.DetectionsPath, reply{Status: http.StatusServiceUnavailable, Body: `{"detail":"down"}`})
	var clock sync.Mutex
	now := ruleClock
	h.detections.Now = func() time.Time {
		clock.Lock()
		defer clock.Unlock()
		return now
	}
	for round := range 5000 {
		h.detections.Disable(nil)
		opened := ruleClock.Add(time.Duration(round) * 2 * rules.MergeWindow)
		hit := mergeHit(0, "/usr/bin/bash")
		hit.ObservedAt = opened
		h.detections.Merger.Add(hit)
		h.detections.Merger.Add(hit)
		clock.Lock()
		now = opened.Add(rules.MergeWindow)
		clock.Unlock()

		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			if _, err := h.detections.Send(context.Background(), testCredential); err != nil {
				t.Error(err)
			}
		}()
		go func() {
			defer wg.Done()
			h.detections.Disable([]string{rules.ExecFromTemp})
		}()
		wg.Wait()

		if n := h.detections.Spool.Len(); n != 0 {
			t.Fatalf("round %d: %d exec_from_temp hits spooled after the rule was turned off, want none", round, n)
		}
	}
}

// AC-agent-disabled-rules-6
func TestAFailedOrStoppedCheckinKeepsTheRuleOff(t *testing.T) {
	for name, second := range map[string]reply{
		"server error": {Status: http.StatusServiceUnavailable, Body: `{"detail":"down"}`},
		"stop":         {Status: http.StatusForbidden, Body: lockedStop},
	} {
		t.Run(name, func(t *testing.T) {
			h := enrolledHarness(t, ubuntuRoot(t), 2)
			h.agent.Backoff.Attempts = 1
			h.agent.Detections = client.NewDetections(h.agent.Client, quietLog(), time.Now, detectionsBackoff)
			h.api.on(client.CheckinPath, checkinWith(`["exec_from_temp"]`), second)
			h.api.on(client.InventoryPath, reply{Status: http.StatusCreated, Body: inventoryOK})
			h.api.on(client.DetectionsPath, reply{Status: http.StatusCreated, Body: detectionsOK})

			if err := h.run(); !errors.Is(err, context.Canceled) {
				t.Fatalf("Run returned %v", err)
			}
			if n := len(h.api.callsTo(client.CheckinPath)); n != 2 {
				t.Fatalf("%d check-ins, want 2", n)
			}
			h.agent.Detections.Report(ruleHit(rules.ExecFromTemp, 1))
			if _, err := h.agent.Detections.Send(context.Background(), testCredential); err != nil {
				t.Fatal(err)
			}

			if calls := h.api.callsTo(client.DetectionsPath); len(calls) != 0 || h.agent.Detections.Switches.On(rules.ExecFromTemp) {
				t.Errorf("%d detections posts, want none: the rule must stay off after the second check-in", len(calls))
			}
		})
	}
}
