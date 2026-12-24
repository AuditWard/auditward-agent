package tests

import (
	"bytes"
	"encoding/json"
	"math/rand/v2"
	"net/http"
	"reflect"
	"testing"

	"github.com/AuditWard/auditward-agent/internal/client"
	"github.com/AuditWard/auditward-agent/internal/rules"
)

const pathAlphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_."

// noisyHit carries high-entropy executables, so its JSON compresses about as badly as a real hit's can.
func noisyHit(random *rand.Rand, n int) rules.Hit {
	hit := wideHit(n)
	for step := range hit.Chain {
		executable := make([]byte, rules.MaxExecutable)
		executable[0] = '/'
		for i := 1; i < len(executable); i++ {
			executable[i] = pathAlphabet[random.IntN(len(pathAlphabet))]
		}
		hit.Chain[step].Executable = string(executable)
	}
	return hit
}

func sentPIDs(t *testing.T, batch sentBatch) []uint32 {
	t.Helper()
	pids := make([]uint32, 0, len(batch.Hits))
	for _, raw := range batch.Hits {
		pids = append(pids, firstPID(t, raw))
	}
	return pids
}

// AC-agent-gzip-detections-1
func TestDetectionBatchesGoUpAsOneGzipMember(t *testing.T) {
	h := newDetectionsHarness(t)
	h.api.on(client.DetectionsPath, reply{Status: http.StatusCreated, Body: detectionsOK})
	for n := range 3 {
		h.detections.Spool.Add(numberedHit(n))
	}

	h.send(t)

	calls := h.api.callsTo(client.DetectionsPath)
	if len(calls) != 1 {
		t.Fatalf("%d detections calls, want 1", len(calls))
	}
	c := calls[0]
	assertSentWithLength(t, c)
	for header, want := range map[string]string{
		"Authorization":    "Bearer " + testCredential,
		"Content-Encoding": "gzip",
		"Content-Type":     "application/json",
	} {
		if got := c.Header.Get(header); got != want {
			t.Errorf("%s %q, want %q", header, got, want)
		}
	}
	document := inflateOneMember(t, c.Body)
	if got := sentPIDs(t, batchOf(t, document)); !reflect.DeepEqual(got, []uint32{1, 2, 3}) {
		t.Errorf("hits with pids %v, want 1, 2 and 3 in order", got)
	}
	if len(c.Body) >= len(document) {
		t.Errorf("a %d-byte body for %d bytes of JSON, want it compressed", len(c.Body), len(document))
	}
}

// AC-agent-gzip-detections-2
func TestABatchNearTheCapSplitsAndInflatesUnder256KB(t *testing.T) {
	h := newDetectionsHarness(t)
	h.api.on(client.DetectionsPath, reply{Status: http.StatusCreated, Body: detectionsOK})
	random := rand.New(rand.NewPCG(1, 2))
	var sizes []int
	total := 0
	for n := 0; total <= 2*client.MaxBatchBytes; n++ {
		hit := noisyHit(random, n)
		encoded, err := json.Marshal(hit)
		if err != nil {
			t.Fatal(err)
		}
		sizes = append(sizes, len(encoded))
		total += len(encoded)
		h.detections.Spool.Add(hit)
	}

	if wait := h.send(t); wait != 0 {
		t.Errorf("wait %s after sending everything, want 0", wait)
	}

	calls := h.api.callsTo(client.DetectionsPath)
	if len(calls) < 3 {
		t.Fatalf("%d batches for %d bytes of hits, want at least 3", len(calls), total)
	}
	var pids []uint32
	for i, c := range calls {
		assertSentWithLength(t, c)
		if c.ContentLength > client.MaxBatchBytes {
			t.Errorf("batch %d declares %d bytes, want at most 256 KB", i, c.ContentLength)
		}
		document := batchJSON(t, c)
		if len(document) > client.MaxBatchBytes {
			t.Errorf("batch %d inflates to %d bytes, want at most 256 KB", i, len(document))
		}
		batch := batchOf(t, document)
		pids = append(pids, sentPIDs(t, batch)...)
		if next := len(pids); i < len(calls)-1 && len(document)+1+sizes[next] <= client.MaxBatchBytes {
			t.Errorf("batch %d holds %d bytes of JSON and the next %d-byte hit would still fit", i, len(document), sizes[next])
		}
	}
	want := make([]uint32, 0, len(sizes))
	for n := range sizes {
		want = append(want, uint32(n*10+1))
	}
	if !reflect.DeepEqual(pids, want) || h.detections.Spool.Len() != 0 {
		t.Errorf("sent pids %v with %d hits left, want every hit once in order", pids, h.detections.Spool.Len())
	}
}

// AC-agent-gzip-detections-3
func TestARetriedBatchGoesUpAgainGzipped(t *testing.T) {
	h := newDetectionsHarness(t)
	h.api.on(client.DetectionsPath,
		reply{Status: http.StatusServiceUnavailable, Body: `{"detail":"down"}`},
		reply{Status: http.StatusCreated, Body: detectionsOK})
	for n := range 5 {
		h.detections.Spool.Add(numberedHit(n))
	}

	if wait := h.send(t); wait != detectionsBackoff.Base || h.detections.Spool.Len() != 5 {
		t.Errorf("wait %s with %d hits kept, want the backoff and every hit kept", wait, h.detections.Spool.Len())
	}
	if wait := h.send(t); wait != 0 || h.detections.Spool.Len() != 0 {
		t.Errorf("wait %s with %d hits left, want every hit sent", wait, h.detections.Spool.Len())
	}

	calls := h.api.callsTo(client.DetectionsPath)
	if len(calls) != 2 {
		t.Fatalf("%d detections calls, want the refused try and the retry", len(calls))
	}
	first, retry := batchJSON(t, calls[0]), batchJSON(t, calls[1])
	if !bytes.Equal(first, retry) || len(batchOf(t, retry).Hits) != 5 {
		t.Errorf("the retry carries %s, want the same 5 hits as the first try %s", retry, first)
	}
}
