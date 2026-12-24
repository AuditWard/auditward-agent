package tests

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/AuditWard/auditward-agent/internal/client"
	"github.com/AuditWard/auditward-agent/internal/rules"
	"github.com/AuditWard/auditward-agent/internal/sensor"
)

const detectionsOK = `{"stored":1}`

var detectionsBackoff = client.Backoff{Base: 10 * time.Second, Cap: 5 * time.Minute, Attempts: 8}

type detectionsHarness struct {
	api        *fakeAPI
	detections *client.Detections
	logs       *bytes.Buffer
	now        time.Time
}

func newDetectionsHarness(t *testing.T) *detectionsHarness {
	t.Helper()
	h := &detectionsHarness{api: newFakeAPI(t), logs: &bytes.Buffer{}, now: ruleClock}
	api := &client.Client{BaseURL: h.api.srv.URL, HTTP: h.api.srv.Client(), UserAgent: "auditward-agent/" + agentVersion}
	log := slog.New(slog.NewTextHandler(h.logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	h.detections = client.NewDetections(api, log, func() time.Time { return h.now }, detectionsBackoff)
	return h
}

func (h *detectionsHarness) send(t *testing.T) time.Duration {
	t.Helper()
	wait, err := h.detections.Send(context.Background(), testCredential)
	if err != nil {
		t.Fatalf("Send: %v", err)
	}
	return wait
}

func numberedHit(n int) rules.Hit {
	return rules.Hit{
		Rule:        rules.ExecFromTemp,
		ObservedAt:  ruleClock,
		Count:       1,
		Chain:       []rules.Step{{PID: uint32(n + 1), Executable: fmt.Sprintf("/tmp/payload-%04d", n), User: "root"}},
		CommandLine: "/tmp/payload",
	}
}

func wideHit(n int) rules.Hit {
	hit := numberedHit(n)
	hit.Chain = nil
	for step := range rules.MaxChain {
		hit.Chain = append(hit.Chain, rules.Step{
			PID:        uint32(n*10 + step + 1),
			Executable: fmt.Sprintf("/%04d/", n) + strings.Repeat("d", rules.MaxExecutable-6),
			User:       strings.Repeat("u", rules.MaxUser),
		})
	}
	hit.CommandLine = strings.Repeat("c", 1000)
	return hit
}

type sentBatch struct {
	Hits []json.RawMessage `json:"hits"`
}

func batchOf(t *testing.T, document []byte) sentBatch {
	t.Helper()
	if got := jsonKeys(t, document); !reflect.DeepEqual(got, []string{"hits"}) {
		t.Errorf("batch keys %v, want only hits", got)
	}
	var batch sentBatch
	if err := json.Unmarshal(document, &batch); err != nil {
		t.Fatal(err)
	}
	return batch
}

// batchJSON answers the JSON a sent batch inflates to; every batch goes up as one gzip member.
func batchJSON(t *testing.T, c call) []byte {
	t.Helper()
	if got := c.Header.Get("Content-Encoding"); got != "gzip" {
		t.Fatalf("Content-Encoding %q, want gzip", got)
	}
	return inflateOneMember(t, c.Body)
}

func decodeBatch(t *testing.T, c call) sentBatch {
	t.Helper()
	return batchOf(t, batchJSON(t, c))
}

func firstPID(t *testing.T, raw json.RawMessage) uint32 {
	t.Helper()
	var hit rules.Hit
	if err := json.Unmarshal(raw, &hit); err != nil {
		t.Fatal(err)
	}
	return hit.Chain[0].PID
}

// AC-agent-temp-exec-rule-7
func TestTheSpoolKeepsTheNewest1000HitsAndCountsTheDrops(t *testing.T) {
	spool := client.NewSpool()
	if spool.MaxHits != 1000 || spool.MaxBytes != 5<<20 {
		t.Errorf("spool bounds %d hits and %d bytes, want 1000 and 5 MB", spool.MaxHits, spool.MaxBytes)
	}
	for n := range 1005 {
		spool.Add(numberedHit(n))
	}

	if spool.Len() != 1000 || spool.Dropped() != 5 {
		t.Errorf("spool holds %d hits with %d dropped, want 1000 and 5", spool.Len(), spool.Dropped())
	}
	body, count, _ := spool.Batch()
	batch := batchOf(t, body)
	if count != client.MaxBatchHits || firstPID(t, batch.Hits[0]) != 6 {
		t.Errorf("first batch holds %d hits starting at pid %d, want %d starting at the 6th hit", count, firstPID(t, batch.Hits[0]), client.MaxBatchHits)
	}
}

// AC-agent-temp-exec-rule-7
func TestTheSpoolKeepsAtMost5MB(t *testing.T) {
	spool := client.NewSpool()
	for n := range 200 {
		spool.Add(wideHit(n))
	}

	if spool.Bytes() > 5<<20 || spool.Len() == 0 || spool.Len() >= 200 || spool.Dropped() != uint64(200-spool.Len()) {
		t.Errorf("spool holds %d hits in %d bytes with %d dropped, want under 5 MB and the drops counted",
			spool.Len(), spool.Bytes(), spool.Dropped())
	}
}

// AC-agent-temp-exec-rule-8
func TestHitsGoUpInBatchesOfAtMost50WithTheServersSchema(t *testing.T) {
	h := newDetectionsHarness(t)
	h.api.on(client.DetectionsPath, reply{Status: http.StatusCreated, Body: detectionsOK})
	for n := range 120 {
		h.detections.Spool.Add(numberedHit(n))
	}

	if wait := h.send(t); wait != 0 {
		t.Errorf("wait %s after sending everything, want 0", wait)
	}

	calls := h.api.callsTo(client.DetectionsPath)
	var sizes []int
	for _, c := range calls {
		assertSentWithLength(t, c)
		if got := c.Header.Get("Authorization"); got != "Bearer "+testCredential {
			t.Errorf("Authorization %q", got)
		}
		if got := c.Header.Get("Content-Type"); got != "application/json" {
			t.Errorf("Content-Type %q", got)
		}
		batch := decodeBatch(t, c)
		sizes = append(sizes, len(batch.Hits))
		for _, raw := range batch.Hits {
			if got := jsonKeys(t, raw); !reflect.DeepEqual(got, []string{"chain", "command_line", "count", "observed_at", "rule"}) {
				t.Errorf("hit keys %v", got)
			}
			var hit struct {
				Chain []json.RawMessage `json:"chain"`
			}
			if err := json.Unmarshal(raw, &hit); err != nil {
				t.Fatal(err)
			}
			if got := jsonKeys(t, hit.Chain[0]); !reflect.DeepEqual(got, []string{"executable", "pid", "user"}) {
				t.Errorf("step keys %v", got)
			}
		}
	}
	if !reflect.DeepEqual(sizes, []int{50, 50, 20}) {
		t.Errorf("batch sizes %v, want 50, 50 and 20", sizes)
	}
	if h.detections.Spool.Len() != 0 {
		t.Errorf("%d hits left in the spool", h.detections.Spool.Len())
	}
	first := decodeBatch(t, calls[0])
	if !bytes.Contains(first.Hits[0], []byte(`"observed_at":"2026-03-02T10:00:00Z"`)) || !bytes.Contains(first.Hits[0], []byte(`"rule":"exec_from_temp"`)) {
		t.Errorf("first hit %s", first.Hits[0])
	}
}

// AC-agent-temp-exec-rule-8
func TestEveryBatchStaysUnder256KB(t *testing.T) {
	h := newDetectionsHarness(t)
	h.api.on(client.DetectionsPath, reply{Status: http.StatusCreated, Body: detectionsOK})
	for n := range 40 {
		h.detections.Spool.Add(wideHit(n))
	}

	h.send(t)

	calls := h.api.callsTo(client.DetectionsPath)
	total := 0
	for _, c := range calls {
		if document := batchJSON(t, c); len(document) > client.MaxBatchBytes || client.MaxBatchBytes != 256<<10 {
			t.Errorf("a batch of %d bytes of JSON, want at most 256 KB", len(document))
		}
		assertSentWithLength(t, c)
		total += len(decodeBatch(t, c).Hits)
	}
	if len(calls) < 2 || total != 40 {
		t.Errorf("%d hits in %d batches, want all 40 split across several", total, len(calls))
	}
}

// AC-agent-temp-exec-rule-9
func TestA429KeepsTheHitsAndWaitsTheRetryAfter(t *testing.T) {
	h := newDetectionsHarness(t)
	h.api.on(client.DetectionsPath,
		reply{Status: http.StatusTooManyRequests, Body: `{"detail":"slow down"}`, Header: map[string]string{"Retry-After": "120"}},
		reply{Status: http.StatusCreated, Body: detectionsOK})
	h.detections.Spool.Add(numberedHit(1))

	if wait := h.send(t); wait != 120*time.Second || h.detections.Spool.Len() != 1 {
		t.Errorf("wait %s with %d hits kept, want 2m0s and the hit kept", wait, h.detections.Spool.Len())
	}
	if wait := h.send(t); wait != 0 || h.detections.Spool.Len() != 0 {
		t.Errorf("after the wait: wait %s with %d hits left, want the hit sent", wait, h.detections.Spool.Len())
	}
}

// AC-agent-temp-exec-rule-9
func TestAStopKeepsTheHitsAndWaitsLongerEachTime(t *testing.T) {
	h := newDetectionsHarness(t)
	h.api.on(client.DetectionsPath, reply{Status: http.StatusForbidden, Body: lockedStop})
	h.detections.Spool.Add(numberedHit(1))

	var waits []time.Duration
	for range 5 {
		waits = append(waits, h.send(t))
	}

	if want := durations(time.Hour, 2*time.Hour, 4*time.Hour, 6*time.Hour, 6*time.Hour); !reflect.DeepEqual(waits, want) {
		t.Errorf("waits %v, want %v", waits, want)
	}
	if h.detections.Spool.Len() != 1 || !strings.Contains(h.logs.String(), "reason=locked") {
		t.Errorf("%d hits kept; logs %s", h.detections.Spool.Len(), h.logs.String())
	}
	assertNoSecrets(t, h.logs.String())
}

// AC-agent-temp-exec-rule-9
func TestA401KeepsTheHitsAndStopsSending(t *testing.T) {
	h := newDetectionsHarness(t)
	h.api.on(client.DetectionsPath, reply{Status: http.StatusUnauthorized, Body: unknownCred})
	h.detections.Spool.Add(numberedHit(1))

	_, err := h.detections.Send(context.Background(), testCredential)

	if !errors.Is(err, client.ErrUnauthorized) || h.detections.Spool.Len() != 1 {
		t.Errorf("Send returned %v with %d hits kept, want ErrUnauthorized and the hit kept", err, h.detections.Spool.Len())
	}
	err = h.detections.Run(context.Background(), testCredential)
	if !errors.Is(err, client.ErrUnauthorized) {
		t.Errorf("Run returned %v, want ErrUnauthorized", err)
	}
}

// AC-agent-temp-exec-rule-9
func TestServerAndNetworkFailuresKeepTheHitsAndBackOff(t *testing.T) {
	h := newDetectionsHarness(t)
	h.api.on(client.DetectionsPath, reply{Status: http.StatusServiceUnavailable, Body: `{"detail":"down"}`})
	h.detections.Spool.Add(numberedHit(1))

	waits := durations(h.send(t), h.send(t))

	if want := durations(10*time.Second, 20*time.Second); !reflect.DeepEqual(waits, want) || h.detections.Spool.Len() != 1 {
		t.Errorf("waits %v with %d hits kept, want %v and the hit kept", waits, h.detections.Spool.Len(), want)
	}

	closed := httptest.NewServer(http.NotFoundHandler())
	closed.Close()
	offline := client.NewDetections(&client.Client{BaseURL: closed.URL, HTTP: closed.Client()}, quietLog(), time.Now, detectionsBackoff)
	offline.Spool.Add(numberedHit(1))
	wait, err := offline.Send(context.Background(), testCredential)
	if err != nil || wait != 10*time.Second || offline.Spool.Len() != 1 {
		t.Errorf("offline: wait %s, error %v, %d hits kept; want the backoff and the hit kept", wait, err, offline.Spool.Len())
	}
}

// AC-agent-temp-exec-rule-9
func TestARefusedBatchIsDroppedSoTheRestStillGoes(t *testing.T) {
	h := newDetectionsHarness(t)
	h.api.on(client.DetectionsPath,
		reply{Status: http.StatusBadRequest, Body: `{"detail":"bad hit"}`},
		reply{Status: http.StatusCreated, Body: detectionsOK})
	for n := range 60 {
		h.detections.Spool.Add(numberedHit(n))
	}

	if wait := h.send(t); wait != 0 {
		t.Errorf("wait %s, want 0", wait)
	}

	calls := h.api.callsTo(client.DetectionsPath)
	if len(calls) != 2 || h.detections.Spool.Len() != 0 || firstPID(t, decodeBatch(t, calls[1]).Hits[0]) != 51 {
		t.Errorf("%d calls, %d hits left, want the refused batch of 50 dropped and the last 10 sent", len(calls), h.detections.Spool.Len())
	}
	if !strings.Contains(h.logs.String(), "level=WARN") {
		t.Errorf("no warning about the dropped batch: %s", h.logs.String())
	}
}

// AC-agent-temp-exec-rule-6
func TestReportedHitsAreMergedBeforeTheySpool(t *testing.T) {
	h := newDetectionsHarness(t)
	h.api.on(client.DetectionsPath, reply{Status: http.StatusCreated, Body: detectionsOK})
	for range 3 {
		h.detections.Report(mergeHit(0, "/usr/bin/bash"))
	}

	h.send(t)
	h.now = ruleClock.Add(10 * time.Minute)
	h.send(t)

	calls := h.api.callsTo(client.DetectionsPath)
	if len(calls) != 2 {
		t.Fatalf("%d calls, want the first hit at once and the merged one after the window", len(calls))
	}
	var counts []int
	for _, c := range calls {
		var hit rules.Hit
		if err := json.Unmarshal(decodeBatch(t, c).Hits[0], &hit); err != nil {
			t.Fatal(err)
		}
		counts = append(counts, hit.Count)
	}
	if !reflect.DeepEqual(counts, []int{1, 2}) {
		t.Errorf("counts %v, want 1 then 2", counts)
	}
}

// AC-agent-temp-exec-rule-8
func TestRunSendsAReportedHitAtOnce(t *testing.T) {
	h := newDetectionsHarness(t)
	h.api.on(client.DetectionsPath, reply{Status: http.StatusCreated, Body: detectionsOK})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- h.detections.Run(ctx, testCredential) }()

	h.detections.Report(numberedHit(1))

	sent := false
	for range 50 {
		if len(h.api.callsTo(client.DetectionsPath)) == 1 {
			sent = true
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Errorf("Run returned %v", err)
	}
	if !sent {
		t.Error("the hit was not sent within 5 seconds")
	}
}

// AC-agent-temp-exec-rule-10
func TestDetectionIsOnWhenTheSensorRunsWithRules(t *testing.T) {
	for name, withRules := range map[string]bool{"with rules": true, "without rules": false} {
		t.Run(name, func(t *testing.T) {
			h := enrolledHarness(t, ubuntuRoot(t), 1)
			h.agent.Kernel = &fakeKernel{}
			h.agent.Sensor = &fakeSensor{}
			if withRules {
				h.agent.Detections = client.NewDetections(h.agent.Client, quietLog(), time.Now, detectionsBackoff)
			}
			h.api.on(client.CheckinPath, reply{Status: http.StatusOK, Body: checkinOK})
			h.api.on(client.InventoryPath, reply{Status: http.StatusCreated, Body: inventoryOK})

			if err := h.run(); !errors.Is(err, context.Canceled) {
				t.Fatalf("Run returned %v", err)
			}

			want := sensor.Features{BTF: true, Ringbuf: true, Reason: sensor.NoProgramsReason}
			if withRules {
				want.Reason = ""
			}
			if got := featuresSent(t, h.api.callsTo(client.CheckinPath)[0]); got != want {
				t.Errorf("check-in features %+v, want %+v", got, want)
			}
		})
	}
}
