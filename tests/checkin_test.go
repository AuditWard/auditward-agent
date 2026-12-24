package tests

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/AuditWard/auditward-agent/internal/client"
	"github.com/AuditWard/auditward-agent/internal/sensor"
)

// AC-host-agent-skeleton-3
func TestCheckinSendsTheBearerCredentialAndWaitsTheInterval(t *testing.T) {
	h := enrolledHarness(t, ubuntuRoot(t), 1)
	h.api.on(client.CheckinPath, reply{Status: http.StatusOK, Body: checkinOK})
	h.api.on(client.InventoryPath, reply{Status: http.StatusCreated, Body: inventoryOK})

	err := h.run()

	if !errors.Is(err, context.Canceled) {
		t.Fatalf("Run returned %v", err)
	}
	if enrolls := h.api.callsTo(client.EnrollPath); len(enrolls) != 0 {
		t.Errorf("enrolled again with a stored credential")
	}
	checkins := h.api.callsTo(client.CheckinPath)
	if len(checkins) != 1 {
		t.Fatalf("%d check-ins, want 1", len(checkins))
	}
	checkin := checkins[0]
	assertSentWithLength(t, checkin)
	if got := checkin.Header.Get("Authorization"); got != "Bearer "+testCredential {
		t.Errorf("check-in Authorization %q", got)
	}
	if got := jsonKeys(t, checkin.Body); !reflect.DeepEqual(got, []string{"agent_version", "features", "runtime"}) {
		t.Errorf("check-in keys %v", got)
	}
	var body struct {
		AgentVersion string         `json:"agent_version"`
		Features     map[string]any `json:"features"`
		Runtime      any            `json:"runtime"`
	}
	if err := json.Unmarshal(checkin.Body, &body); err != nil {
		t.Fatal(err)
	}
	if body.AgentVersion != agentVersion {
		t.Errorf("agent_version %q", body.AgentVersion)
	}
	if _, ok := body.Runtime.(map[string]any); !ok {
		t.Errorf("runtime is %T, want an object", body.Runtime)
	}
	if body.Features["reason"] != sensor.NoProgramsReason {
		t.Errorf("features %v", body.Features)
	}
	if !reflect.DeepEqual(h.clock.sleeps, durations(time.Hour)) {
		t.Errorf("waited %v, want one hour", h.clock.sleeps)
	}
	assertNoSecrets(t, h.logs.String())
}

// AC-host-agent-skeleton-3
func TestJitterShortensTheWaitByAtMostATenth(t *testing.T) {
	seen := map[time.Duration]bool{}
	for range 1000 {
		got := client.Jitter(time.Hour)
		if got < 54*time.Minute || got > time.Hour {
			t.Fatalf("jittered hour %v is outside 54 to 60 minutes", got)
		}
		seen[got] = true
	}
	if len(seen) < 10 {
		t.Errorf("only %d distinct waits in 1000 draws", len(seen))
	}
}

// AC-host-agent-skeleton-4
func TestTheConfigAnswerAppliesOnlyClampedIntervals(t *testing.T) {
	cases := map[string]struct {
		config    string
		checkin   time.Duration
		inventory time.Duration
	}{
		"in bounds":    {`{"checkin_interval_seconds":7200,"inventory_interval_seconds":43200,"disabled_rules":["crypto_miner"]}`, 2 * time.Hour, 12 * time.Hour},
		"too short":    {`{"checkin_interval_seconds":60,"inventory_interval_seconds":60,"disabled_rules":[]}`, 15 * time.Minute, time.Hour},
		"too long":     {`{"checkin_interval_seconds":864000,"inventory_interval_seconds":2592000,"disabled_rules":[]}`, 24 * time.Hour, 7 * 24 * time.Hour},
		"not positive": {`{"checkin_interval_seconds":0,"inventory_interval_seconds":-5,"disabled_rules":[]}`, time.Hour, 6 * time.Hour},
		"missing":      {`{}`, time.Hour, 6 * time.Hour},
		"other fields": {`{"checkin_interval_seconds":7200,"inventory_interval_seconds":43200,"command":"id","rules":[{"name":"x"}],"collect":["env"]}`, 2 * time.Hour, 12 * time.Hour},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			api := newFakeAPI(t)
			api.on(client.CheckinPath, reply{Status: http.StatusOK, Body: `{"config":` + tc.config + `}`})
			c := &client.Client{BaseURL: api.srv.URL, HTTP: api.srv.Client(), UserAgent: "test"}

			config, err := c.Checkin(context.Background(), testCredential, client.Checkin{AgentVersion: agentVersion})

			if err != nil {
				t.Fatal(err)
			}
			if config.CheckinInterval != tc.checkin || config.InventoryInterval != tc.inventory {
				t.Errorf("intervals %v and %v, want %v and %v", config.CheckinInterval, config.InventoryInterval, tc.checkin, tc.inventory)
			}
		})
	}
}

// AC-host-agent-skeleton-4
func TestTheConfigHoldsOnlyIntervalsRulesTurnedOffAndExceptions(t *testing.T) {
	kind := reflect.TypeOf(client.Config{})
	var fields []string
	for i := range kind.NumField() {
		fields = append(fields, kind.Field(i).Name)
	}
	want := []string{"CheckinInterval", "InventoryInterval", "DisabledRules", "RuleExceptions"}
	if !reflect.DeepEqual(fields, want) {
		t.Errorf("Config fields %v, want %v", fields, want)
	}
	defaults := client.DefaultConfig()
	if defaults.CheckinInterval != time.Hour || defaults.InventoryInterval != 6*time.Hour {
		t.Errorf("default config %+v", defaults)
	}
}

// AC-host-agent-skeleton-4
func TestTheAgentWaitsTheIntervalTheServerAnswers(t *testing.T) {
	h := enrolledHarness(t, ubuntuRoot(t), 1)
	h.api.on(client.CheckinPath, reply{Status: http.StatusOK, Body: `{"config":{"checkin_interval_seconds":7200,"inventory_interval_seconds":21600,"disabled_rules":[]}}`})
	h.api.on(client.InventoryPath, reply{Status: http.StatusCreated, Body: inventoryOK})

	_ = h.run()

	if !reflect.DeepEqual(h.clock.sleeps, durations(2*time.Hour)) {
		t.Errorf("waited %v, want two hours", h.clock.sleeps)
	}
}

// AC-host-agent-skeleton-5
func TestAStopAnswerBacksOffWithoutRetryingOrSendingInventory(t *testing.T) {
	h := enrolledHarness(t, ubuntuRoot(t), 6)
	stop := reply{Status: http.StatusForbidden, Body: lockedStop}
	h.api.on(client.CheckinPath, stop, stop, stop, stop, reply{Status: http.StatusOK, Body: checkinOK})
	h.api.on(client.InventoryPath, reply{Status: http.StatusCreated, Body: inventoryOK})

	err := h.run()

	if !errors.Is(err, context.Canceled) {
		t.Fatalf("Run returned %v", err)
	}
	want := durations(time.Hour, 2*time.Hour, 4*time.Hour, 6*time.Hour, time.Hour, time.Hour)
	if !reflect.DeepEqual(h.clock.sleeps, want) {
		t.Errorf("waited %v, want %v", h.clock.sleeps, want)
	}
	calls := h.api.all()
	var paths []string
	for _, c := range calls {
		paths = append(paths, c.Path)
	}
	wantPaths := []string{
		client.CheckinPath, client.CheckinPath, client.CheckinPath, client.CheckinPath,
		client.CheckinPath, client.InventoryPath, client.CheckinPath,
	}
	if !reflect.DeepEqual(paths, wantPaths) {
		t.Errorf("calls %v, want %v", paths, wantPaths)
	}
	logs := h.logs.String()
	if !strings.Contains(logs, lockedDetail) || !strings.Contains(logs, "reason=locked") {
		t.Errorf("the log does not carry the server's message: %s", logs)
	}
	if strings.Contains(logs, "level=ERROR") {
		t.Errorf("a stop answer is logged as an error: %s", logs)
	}
}

// AC-host-agent-skeleton-5
func TestAStopAnswerToAnInventoryWaitsForTheNextCheckin(t *testing.T) {
	h := enrolledHarness(t, ubuntuRoot(t), 2)
	h.api.on(client.CheckinPath, reply{Status: http.StatusOK, Body: checkinOK})
	h.api.on(client.InventoryPath, reply{Status: http.StatusForbidden, Body: lockedStop}, reply{Status: http.StatusCreated, Body: inventoryOK})

	_ = h.run()

	if got := len(h.api.callsTo(client.InventoryPath)); got != 2 {
		t.Errorf("%d inventory calls, want one per check-in", got)
	}
	if !reflect.DeepEqual(h.clock.sleeps, durations(time.Hour, time.Hour)) {
		t.Errorf("waited %v", h.clock.sleeps)
	}
}

// AC-host-agent-skeleton-6
func TestARevokedCredentialStopsSendingAndSaysSoPlainly(t *testing.T) {
	for name, setup := range map[string]func(*fakeAPI){
		"check-in": func(api *fakeAPI) {
			api.on(client.CheckinPath, reply{Status: http.StatusUnauthorized, Body: unknownCred})
		},
		"inventory": func(api *fakeAPI) {
			api.on(client.CheckinPath, reply{Status: http.StatusOK, Body: checkinOK})
			api.on(client.InventoryPath, reply{Status: http.StatusUnauthorized, Body: unknownCred})
		},
	} {
		t.Run(name, func(t *testing.T) {
			h := enrolledHarness(t, ubuntuRoot(t), 5)
			setup(h.api)

			err := h.run()

			if !errors.Is(err, client.ErrCredentialRefused) {
				t.Fatalf("Run returned %v, want ErrCredentialRefused", err)
			}
			if client.ExitStatus(err) != client.ExitRefused {
				t.Errorf("exit status %d", client.ExitStatus(err))
			}
			if len(h.clock.sleeps) != 0 {
				t.Errorf("waited %v after a 401", h.clock.sleeps)
			}
			last := h.api.all()
			if n := len(last); n == 0 || len(h.api.callsTo(last[n-1].Path)) != 1 {
				t.Errorf("retried after a 401: %d calls", n)
			}
			logs := h.logs.String()
			for _, phrase := range []string{"level=ERROR", "no longer accepts this host's credential", "enroll it again"} {
				if !strings.Contains(logs, phrase) {
					t.Errorf("the log lacks %q: %s", phrase, logs)
				}
			}
			assertNoSecrets(t, logs)
			if stored, err := client.LoadCredential(h.agent.StateDir); err != nil || stored != testCredential {
				t.Errorf("the credential file changed: %q, %v", stored, err)
			}
		})
	}
}

// AC-host-agent-skeleton-7
func TestRetriesDoubleAndNeverPassTheCap(t *testing.T) {
	for name, broken := range map[string]func(*harness){
		"server error": func(h *harness) {
			h.api.on(client.CheckinPath, reply{Status: http.StatusServiceUnavailable, Body: `{"detail":"busy"}`})
		},
		"network error": func(h *harness) {
			down := newFakeAPI(t)
			h.agent.Client.BaseURL = down.srv.URL
			down.srv.Close()
		},
	} {
		t.Run(name, func(t *testing.T) {
			h := enrolledHarness(t, ubuntuRoot(t), 6)
			broken(h)

			err := h.run()

			if !errors.Is(err, context.Canceled) {
				t.Fatalf("Run returned %v", err)
			}
			want := durations(time.Second, 2*time.Second, 4*time.Second, 4*time.Second, 4*time.Second, time.Hour)
			if !reflect.DeepEqual(h.clock.sleeps, want) {
				t.Errorf("waited %v, want %v", h.clock.sleeps, want)
			}
			if name == "server error" {
				if got := len(h.api.callsTo(client.CheckinPath)); got != 6 {
					t.Errorf("%d check-in attempts, want 6", got)
				}
			}
			assertNoSecrets(t, h.logs.String())
		})
	}
}

// AC-host-agent-skeleton-7
func TestTheDefaultBackoffDoublesFromTenSecondsToFiveMinutes(t *testing.T) {
	backoff := client.DefaultBackoff()
	if backoff != (client.Backoff{Base: 10 * time.Second, Cap: 5 * time.Minute, Attempts: 8}) {
		t.Fatalf("default backoff %+v", backoff)
	}
	want := map[int]time.Duration{0: 10 * time.Second, 1: 20 * time.Second, 4: 160 * time.Second, 5: 5 * time.Minute, 62: 5 * time.Minute, 1000: 5 * time.Minute}
	for attempt, delay := range want {
		if got := backoff.Delay(attempt); got != delay {
			t.Errorf("delay after attempt %d is %v, want %v", attempt, got, delay)
		}
	}
}

// AC-host-agent-skeleton-7
func TestARateLimitWaitsItsRetryAfter(t *testing.T) {
	cases := map[string]struct {
		header map[string]string
		sleeps []time.Duration
		calls  int
	}{
		"short wait":        {map[string]string{"Retry-After": "3"}, durations(3*time.Second, time.Hour), 2},
		"zero wait":         {map[string]string{"Retry-After": "0"}, durations(time.Second, time.Hour), 2},
		"no header":         {nil, durations(time.Second, time.Hour), 2},
		"longer than a cap": {map[string]string{"Retry-After": "7200"}, durations(2*time.Hour, time.Hour), 2},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			h := enrolledHarness(t, ubuntuRoot(t), 2)
			limited := reply{Status: http.StatusTooManyRequests, Body: `{"detail":"Request was throttled."}`, Header: tc.header}
			h.api.on(client.CheckinPath, limited, reply{Status: http.StatusOK, Body: checkinOK})
			h.api.on(client.InventoryPath, reply{Status: http.StatusCreated, Body: inventoryOK})

			_ = h.run()

			if !reflect.DeepEqual(h.clock.sleeps, tc.sleeps) {
				t.Errorf("waited %v, want %v", h.clock.sleeps, tc.sleeps)
			}
			if got := len(h.api.callsTo(client.CheckinPath)); got != tc.calls {
				t.Errorf("%d check-ins, want %d", got, tc.calls)
			}
		})
	}
}
