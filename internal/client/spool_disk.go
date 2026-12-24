package client

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"

	"github.com/AuditWard/auditward-agent/internal/rules"
)

// spoolMarkSuffix names the file next to the spool that holds the sequence number of the last hit the server took,
// so a sent batch costs a tiny write instead of a rewrite of the spool.
const (
	spoolMarkSuffix = ".sent"
	markFileBytes   = 32
	recordOverhead  = len(`{"seq":18446744073709551615,"hit":}` + "\n")
)

type spoolRecord struct {
	Seq uint64          `json:"seq"`
	Hit json.RawMessage `json:"hit"`
}

// spoolDisk keeps a Spool in its file. One writer goroutine does all the file work, so Add, Remove and Drop only
// note what changed under the spool's lock and never wait on the disk. The fields up to cond are guarded by that
// lock; the rest belong to the writer.
type spoolDisk struct {
	path      string
	appends   []spooled
	full      bool
	mark      uint64
	queued    uint64
	done      uint64
	err       error
	wake      chan struct{}
	cond      *sync.Cond
	lines     int
	size      int
	broken    bool
	savedMark uint64
}

// Open loads the hits a file kept, ahead of the hits added before the open, and keeps the spool in that file from
// then on. A line that is not a record of a hit, cannot fit a batch, lost its end in a crash or holds a hit the server
// already took is skipped. When the file cannot be read or written, the spool stays in memory only and Open answers
// why.
func (s *Spool) Open(path string) error {
	data, err := readRegular(path, syscall.O_NOFOLLOW, 2*s.MaxBytes+2*MaxBatchBytes)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	mark, err := readMark(path + spoolMarkSuffix)
	if err != nil {
		return err
	}
	s.mu.Lock()
	added, dropped := s.hits, s.dropped
	s.hits, s.bytes, s.next = nil, 0, max(s.next, mark)
	lines := bytes.Split(data, []byte("\n"))
	for _, line := range lines[:len(lines)-1] {
		if encoded, rule, ok := loadRecord(line, mark); ok {
			s.push(rule, encoded)
		}
	}
	s.dropped = dropped
	for _, hit := range added {
		s.push(hit.rule, hit.encoded)
	}
	snapshot, next := slices.Clone(s.hits), s.next
	s.mu.Unlock()

	disk := &spoolDisk{path: path, wake: make(chan struct{}, 1), cond: sync.NewCond(&s.mu), savedMark: mark}
	if err := disk.replace(snapshot); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.disk = disk
	if s.next != next {
		disk.rewrite()
	}
	go s.writeLoop()
	return nil
}

func loadRecord(line []byte, mark uint64) ([]byte, string, bool) {
	var record spoolRecord
	var hit rules.Hit
	if json.Unmarshal(line, &record) != nil || record.Seq <= mark || json.Unmarshal(record.Hit, &hit) != nil ||
		hit.Rule == "" {
		return nil, "", false
	}
	encoded, err := json.Marshal(hit)
	return encoded, hit.Rule, err == nil
}

func readMark(path string) (uint64, error) {
	data, err := readRegular(path, syscall.O_NOFOLLOW, markFileBytes)
	if errors.Is(err, fs.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	// A mark that does not parse sends the kept hits again rather than losing them.
	mark, err := strconv.ParseUint(strings.TrimSpace(string(data)), 10, 64)
	if err != nil {
		return 0, nil
	}
	return mark, nil
}

// Wait blocks until the writer has written every change made before the call; Send calls it, Report never does.
func (s *Spool) Wait() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.disk == nil {
		return
	}
	for target := s.disk.queued; s.disk.done < target; {
		s.disk.cond.Wait()
	}
}

// DiskError answers why the last write of the spool to disk failed, or nil once one succeeded; the hits stay in
// memory either way.
func (s *Spool) DiskError() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.disk == nil {
		return nil
	}
	return s.disk.err
}

func (d *spoolDisk) append(s *Spool, hit spooled) {
	if d == nil {
		return
	}
	d.appends = append(d.appends, hit)
	if len(d.appends) >= s.MaxHits {
		d.full, d.appends = true, nil
	}
	d.queue()
}

func (d *spoolDisk) sent(mark uint64) {
	if d == nil {
		return
	}
	d.mark = max(d.mark, mark)
	d.queue()
}

func (d *spoolDisk) rewrite() {
	if d == nil {
		return
	}
	d.full, d.appends = true, nil
	d.queue()
}

func (d *spoolDisk) queue() {
	d.queued++
	select {
	case d.wake <- struct{}{}:
	default:
	}
}

func (s *Spool) writeLoop() {
	for range s.disk.wake {
		s.writeDisk()
	}
}

// writeDisk takes what changed under the lock and writes it with the lock released. It appends new hits, rewrites
// the file when asked, after a failed write or once the file holds twice the bounds (Open replays the same bounds,
// so the stale lines of a full spool's drops load as the same hits), and then moves the sent mark.
func (s *Spool) writeDisk() {
	d := s.disk
	s.mu.Lock()
	generation, appends, mark := d.queued, d.appends, d.mark
	appendBytes := 0
	for _, hit := range appends {
		appendBytes += len(hit.encoded) + recordOverhead
	}
	full := d.full || d.broken || d.lines+len(appends) >= 2*s.MaxHits || d.size+appendBytes > 2*s.MaxBytes
	var snapshot []spooled
	if full {
		snapshot, appends = slices.Clone(s.hits), nil
	}
	d.appends, d.full = nil, false
	s.mu.Unlock()

	var err error
	switch {
	case full:
		err = d.replace(snapshot)
	case len(appends) > 0:
		err = d.appendRecords(appends)
	}
	if err == nil && mark > d.savedMark {
		if err = replaceFile(d.path+spoolMarkSuffix, []byte(strconv.FormatUint(mark, 10)+"\n")); err == nil {
			d.savedMark = mark
		}
	}

	s.mu.Lock()
	d.err, d.done = err, generation
	d.cond.Broadcast()
	s.mu.Unlock()
}

func records(hits []spooled) []byte {
	var data []byte
	for _, hit := range hits {
		data = fmt.Appendf(data, `{"seq":%d,"hit":%s}`+"\n", hit.seq, hit.encoded)
	}
	return data
}

// replace rewrites the file through a new file renamed over it, so a crash leaves the old or the new spool.
func (d *spoolDisk) replace(hits []spooled) error {
	data := records(hits)
	if err := replaceFile(d.path, data); err != nil {
		d.broken = true
		return err
	}
	d.lines, d.size, d.broken = len(hits), len(data), false
	return nil
}

// appendRecords adds records in one write. The file must already exist, so a spool file removed meanwhile is
// rewritten whole instead of restarted with only the newest hits.
func (d *spoolDisk) appendRecords(hits []spooled) error {
	data := records(hits)
	file, err := os.OpenFile(d.path, os.O_WRONLY|os.O_APPEND|syscall.O_NOFOLLOW, 0)
	if err == nil {
		_, err = file.Write(data)
		err = errors.Join(err, file.Close())
	}
	if err != nil {
		d.broken = true
		return err
	}
	d.lines += len(hits)
	d.size += len(data)
	return nil
}
