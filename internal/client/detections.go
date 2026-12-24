package client

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"sync"
	"time"

	"github.com/AuditWard/auditward-agent/internal/rules"
)

const (
	DetectionsPath = "/api/agent/v1/detections/"
	// FlushInterval is how often the sender closes merge windows while no hit wakes it.
	FlushInterval = time.Minute
)

// Detections sends one batch of the spool's JSON as a gzip member; the spool sizes it on the JSON, which is what the
// server's inflated cap counts.
func (c *Client) Detections(ctx context.Context, credential string, batch []byte) error {
	body, err := gzipMember(batch)
	if err != nil {
		return err
	}
	got, err := c.post(ctx, DetectionsPath, credential, body, gzipEncoding)
	if err != nil {
		return err
	}
	if got.status != http.StatusCreated {
		return refusalError(got)
	}
	return nil
}

// Detections merges, spools and sends the rules' hits as soon as they come. Switches is shared with the detector, so a
// rule the server turns off stops making hits and its waiting hits are dropped.
type Detections struct {
	Client      *Client
	Log         *slog.Logger
	Now         func() time.Time
	Backoff     Backoff
	Spool       *Spool
	Merger      *rules.Merger
	Switches    *rules.Switches
	mu          sync.Mutex
	wake        chan struct{}
	stops       int
	failures    int
	loggedDrops uint64
	diskCause   string
}

func NewDetections(client *Client, log *slog.Logger, now func() time.Time, backoff Backoff) *Detections {
	return &Detections{
		Client:   client,
		Log:      log,
		Now:      now,
		Backoff:  backoff,
		Spool:    NewSpool(),
		Merger:   rules.NewMerger(),
		Switches: &rules.Switches{},
		wake:     make(chan struct{}, 1),
	}
}

// Report takes a hit from a rule without blocking the sensor's reader, and drops one whose rule is turned off.
func (d *Detections) Report(hit rules.Hit) {
	d.mu.Lock()
	queued := 0
	if d.Switches.On(hit.Rule) {
		for _, hit := range d.Merger.Add(hit) {
			d.Spool.Add(hit)
			queued++
		}
	}
	d.mu.Unlock()
	if queued == 0 {
		return
	}
	select {
	case d.wake <- struct{}{}:
	default:
	}
}

// Disable applies the config's list of rules turned off. Under the lock Report and the flush take, the hits of those
// rules waiting in the merger or the spool are dropped, so none is sent once it returns; a batch already being sent is
// not recalled.
func (d *Detections) Disable(names []string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if !d.Switches.Set(names) {
		return
	}
	d.Merger.Drop(d.Switches.On)
	dropped := d.Spool.Drop(d.Switches.On)
	d.Log.Info("Applied the detection rules the server turned off", "off", d.Switches.Off(), "dropped_hits", dropped)
}

// Except applies the config's exceptions, which the detector reads from the shared switches. A changed list with
// entries the agent cannot apply is logged once at Warn.
func (d *Detections) Except(list []rules.Exception) {
	changed, ignored := d.Switches.Except(list)
	switch {
	case changed && ignored > 0:
		d.Log.Warn("Ignored rule exceptions the agent cannot apply", "exceptions", len(list), "ignored", ignored)
	case changed:
		d.Log.Info("Applied the rule exceptions the server sent", "exceptions", len(list))
	}
}

// Send closes the merge windows that ended, then sends the spool in batches until it is empty or the server or the
// network asks for a wait, which it answers. It answers ErrUnauthorized when the server refuses the credential.
func (d *Detections) Send(ctx context.Context, credential string) (time.Duration, error) {
	defer d.Spool.Wait()
	d.flush()
	d.Spool.Wait()
	d.logDrops()
	for d.Spool.Len() > 0 {
		body, count, mark := d.Spool.Batch()
		err := d.Client.Detections(ctx, credential, body)
		var stop *StopError
		var wait *WaitError
		var refused *StatusError
		switch {
		case err == nil:
			d.Spool.Remove(mark)
			d.stops, d.failures = 0, 0
			d.Log.Info("Sent detection hits", "hits", count)
		case ctx.Err() != nil:
			return 0, ctx.Err()
		case errors.Is(err, ErrUnauthorized):
			return 0, ErrUnauthorized
		case errors.As(err, &stop):
			d.stops++
			wait := d.stopWait()
			d.Log.Info("The server asked the agent to stop sending detection hits for now", "reason", stop.Reason,
				"detail", stop.Detail, "next_try_in", wait)
			return wait, nil
		case errors.As(err, &wait):
			return max(wait.After, minRetryWait), nil
		case errors.As(err, &refused) && refused.Code < http.StatusInternalServerError:
			d.Spool.Remove(mark)
			d.Log.Warn("The server did not take a batch of detection hits, so the agent dropped it", "hits", count,
				"error", err)
		default:
			d.failures++
			wait := d.Backoff.Delay(d.failures - 1)
			d.Log.Warn("Sending detection hits failed. The agent keeps them and tries again.", "error", err,
				"next_try_in", wait)
			return wait, nil
		}
	}
	return 0, nil
}

// flush spools the hits of the merge windows that ended, under the lock Disable takes, so a window closed here cannot
// slip a turned-off rule's hit back into the spool.
func (d *Detections) flush() {
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, hit := range d.Merger.Flush(d.Now()) {
		d.Spool.Add(hit)
	}
}

// stopWait is one check-in interval, doubled after each further stop up to MaxStopWait, as check-in waits.
func (d *Detections) stopWait() time.Duration {
	wait := DefaultCheckinInterval
	for range d.stops - 1 {
		if wait >= MaxStopWait {
			break
		}
		wait *= 2
	}
	return min(wait, MaxStopWait)
}

func (d *Detections) logDrops() {
	dropped := d.Spool.Dropped()
	if dropped > d.loggedDrops {
		d.Log.Warn("The detection spool was full, so the agent dropped its oldest hits", "dropped", dropped-d.loggedDrops)
		d.loggedDrops = dropped
	}
	err := d.Spool.DiskError()
	if cause := rootCause(err); cause != d.diskCause {
		d.diskCause = cause
		if err != nil {
			d.Log.Warn("Could not keep the detection spool on disk. The agent keeps the hits in memory.", "error", err)
		} else {
			d.Log.Info("The detection spool is on disk again")
		}
	}
}

// rootCause names the innermost error, so the same disk failure seen through open and through rename logs once.
func rootCause(err error) string {
	if err == nil {
		return ""
	}
	for errors.Unwrap(err) != nil {
		err = errors.Unwrap(err)
	}
	return err.Error()
}

// Run sends hits as they come until ctx ends or the server refuses the credential. While it waits on the server, a
// new hit only joins the spool.
func (d *Detections) Run(ctx context.Context, credential string) error {
	for {
		wait, err := d.Send(ctx, credential)
		if err != nil {
			return err
		}
		var wake <-chan struct{}
		if wait == 0 {
			wait, wake = FlushInterval, d.wake
		}
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-wake:
		case <-timer.C:
		}
		timer.Stop()
	}
}
