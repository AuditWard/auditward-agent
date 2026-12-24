package client

import (
	"bytes"
	"encoding/json"
	"slices"
	"sync"

	"github.com/AuditWard/auditward-agent/internal/rules"
)

const (
	SpoolHits     = 1000
	SpoolBytes    = 5 << 20
	MaxBatchHits  = 50
	MaxBatchBytes = 256 << 10
	// SpoolFile holds the spool in the state directory, one record per line.
	SpoolFile = "detection-spool"
)

var (
	batchStart = []byte(`{"hits":[`)
	batchEnd   = []byte(`]}`)
)

type spooled struct {
	seq     uint64
	rule    string
	encoded []byte
}

// Spool keeps the hits waiting to be sent, up to MaxHits hits and MaxBytes of their JSON; past that it drops the
// oldest and counts each drop. Once opened on a file it keeps them there too, so they outlive the process.
type Spool struct {
	MaxHits  int
	MaxBytes int
	mu       sync.Mutex
	hits     []spooled
	bytes    int
	next     uint64
	dropped  uint64
	disk     *spoolDisk
}

func NewSpool() *Spool {
	return &Spool{MaxHits: SpoolHits, MaxBytes: SpoolBytes}
}

// Add queues a hit. One that could never fit a batch on its own is dropped and counted, though the hit's caps keep
// any real one far below that.
func (s *Spool) Add(hit rules.Hit) {
	encoded, err := json.Marshal(hit)
	s.mu.Lock()
	defer s.mu.Unlock()
	if err != nil {
		s.dropped++
		return
	}
	if added, ok := s.push(hit.Rule, encoded); ok {
		s.disk.append(s, added)
	}
}

func (s *Spool) push(rule string, encoded []byte) (spooled, bool) {
	if len(batchStart)+len(encoded)+len(batchEnd) > MaxBatchBytes {
		s.dropped++
		return spooled{}, false
	}
	for len(s.hits) > 0 && (len(s.hits) >= s.MaxHits || s.bytes+len(encoded) > s.MaxBytes) {
		s.bytes -= len(s.hits[0].encoded)
		s.hits = s.hits[1:]
		s.dropped++
	}
	s.next++
	added := spooled{seq: s.next, rule: rule, encoded: encoded}
	s.hits = append(s.hits, added)
	s.bytes += len(encoded)
	return added, true
}

func (s *Spool) Len() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.hits)
}

func (s *Spool) Bytes() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.bytes
}

func (s *Spool) Dropped() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.dropped
}

// Batch answers the oldest hits as one request body of at most MaxBatchHits hits and MaxBatchBytes, how many it
// holds, and the mark to pass to Remove once the server took them.
func (s *Spool) Batch() ([]byte, int, uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	body := bytes.NewBuffer(append([]byte(nil), batchStart...))
	count := 0
	var mark uint64
	for _, hit := range s.hits {
		if count == MaxBatchHits || body.Len()+1+len(hit.encoded)+len(batchEnd) > MaxBatchBytes {
			break
		}
		if count > 0 {
			body.WriteByte(',')
		}
		body.Write(hit.encoded)
		count++
		mark = hit.seq
	}
	body.Write(batchEnd)
	return body.Bytes(), count, mark
}

// Remove drops the hits up to a Batch mark. Hits dropped meanwhile to make room are already gone.
func (s *Spool) Remove(mark uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	before := len(s.hits)
	for len(s.hits) > 0 && s.hits[0].seq <= mark {
		s.bytes -= len(s.hits[0].encoded)
		s.hits = s.hits[1:]
	}
	if len(s.hits) != before {
		s.disk.sent(mark)
	}
}

// Drop removes the hits of the rules keep turns down. They do not count as drops of a full spool.
func (s *Spool) Drop(keep func(rule string) bool) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	before := len(s.hits)
	s.hits = slices.DeleteFunc(s.hits, func(hit spooled) bool {
		if keep(hit.rule) {
			return false
		}
		s.bytes -= len(hit.encoded)
		return true
	})
	if len(s.hits) != before {
		s.disk.rewrite()
	}
	return before - len(s.hits)
}
