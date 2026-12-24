package sensor

import (
	"context"
	"log/slog"
	"time"
)

// Runtime runs the exec sensor and the socket and mapping iterators together. All load at Start, while the agent still
// holds the eBPF capabilities; an iterator failing to load only costs what it would have added.
type Runtime struct {
	Log      *slog.Logger
	Exec     *Exec
	Sockets  *Sockets
	Mappings *Mappings
	mapping  bool
	sockets  string
}

// Start answers the exec sensor's error, which sets the reason the check-in sends. The socket iterator loads first, so
// the executable set knows the host's mount namespace before the first event. Without the exec sensor no runtime facts
// are sent, and without the host's namespace no mapped file could be kept, so in either case the mapping iterator is
// not loaded; with both, it scans every MappingInterval until ctx ends.
func (r *Runtime) Start(ctx context.Context) error {
	if socketsErr := r.Sockets.Start(); socketsErr != nil {
		r.sockets = RefusalReason(socketsErr)
		r.Log.Warn("The eBPF socket iterator did not load. Listening ports are read from /proc without their programs.",
			"error", socketsErr)
	}
	hostNS, nsErr := r.Sockets.HostMountNS()
	if nsErr == nil {
		r.Exec.Seen.SetHostNS(hostNS)
		r.Mappings.SetHostNS(hostNS)
	}
	if err := r.Exec.Start(ctx); err != nil {
		return err
	}
	if nsErr != nil {
		r.Log.Warn("The host mount namespace is unknown, so the eBPF mapping iterator was not loaded. Loaded packages "+
			"come from the programs run alone.", "error", nsErr)
		return nil
	}
	if mappingsErr := r.Mappings.Start(); mappingsErr != nil {
		r.Log.Warn("The eBPF mapping iterator did not load. Loaded packages come from the programs run alone.",
			"error", mappingsErr)
		return nil
	}
	r.mapping = true
	go r.Mappings.Run(ctx, MappingInterval)
	return nil
}

// Refused names the optional programs the kernel would not run, each with its RefusalReason; empty when all loaded.
func (r *Runtime) Refused() map[Optional]string {
	refused := map[Optional]string{}
	if reason := r.Exec.FileWritesRefused(); reason != "" {
		refused[FileWritePrograms] = reason
	}
	if r.sockets != "" {
		refused[SocketIterator] = r.sockets
	}
	return refused
}

func (r *Runtime) Runs(now time.Time) []Run {
	return r.Exec.Runs(now)
}

// LoadedFiles answers the files mapped as code in the last ExecWindow, none when the mapping iterator did not load.
func (r *Runtime) LoadedFiles(now time.Time) []Run {
	if !r.mapping {
		return nil
	}
	return r.Mappings.Loaded.Runs(now)
}

// MappingIterator tells whether the mapping iterator loaded and finished a scan, so the loaded packages include the
// libraries processes map and not only the programs run.
func (r *Runtime) MappingIterator() bool {
	return r.mapping && r.Mappings.Scanned()
}

// WindowStartedAt answers the start of the mapping iterator's first whole scan, zero when it never loaded.
func (r *Runtime) WindowStartedAt() time.Time {
	if !r.mapping {
		return time.Time{}
	}
	return r.Mappings.WindowStartedAt()
}

func (r *Runtime) Counters() Counters {
	counters := r.Exec.Counters()
	files := r.Mappings.Counters()
	counters.EvictedFiles, counters.CappedFiles = files.EvictedFiles, files.CappedFiles
	counters.SkippedMappings, counters.DeletedFiles = files.SkippedMappings, files.DeletedFiles
	return counters
}

func (r *Runtime) Listening() ([]Socket, error) {
	return r.Sockets.Listening()
}

func (r *Runtime) HostMountNS() (uint32, error) {
	return r.Sockets.HostMountNS()
}
