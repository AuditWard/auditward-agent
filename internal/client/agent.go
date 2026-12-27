package client

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net/url"
	"path/filepath"
	"slices"
	"time"

	"github.com/AuditWard/auditward-agent/internal/admins"
	"github.com/AuditWard/auditward-agent/internal/inventory"
	"github.com/AuditWard/auditward-agent/internal/sensor"
)

const (
	ExitRefused        = 3
	AgentVersionLength = 64
	MaxStopWait        = 6 * time.Hour
	minRetryWait       = time.Second
	// DefaultELFBudget is how long a check-in waits for the ELF pass when Agent.ELFBudget is zero.
	DefaultELFBudget = 30 * time.Second
	// ELFPassLimit ends a pass that is still going, as on a slow file system; what it found by then is sent once.
	ELFPassLimit = 5 * time.Minute
	// elfSettle is how long a check-in looks for an earlier pass that is just finishing before it goes out without it.
	elfSettle = 100 * time.Millisecond
)

var (
	ErrTokenRefused      = errors.New("the server did not accept the enrollment token")
	ErrCredentialRefused = errors.New("the server no longer accepts this host's credential")
	errELFPassRunning    = errors.New("the ELF pass has not finished within its budget")
)

// Inventory is what the agent reads from its host; inventory.Collector reads a real one.
type Inventory interface {
	Host() (inventory.Host, error)
	Snapshot(ctx context.Context) (inventory.Snapshot, error)
	Fingerprint() string
	Listening() ([]inventory.Listener, error)
	Owners(ctx context.Context, paths []string) (map[string][]inventory.Package, error)
	ELFPackages(ctx context.Context) ([]inventory.Package, error)
}

// Sensor runs the eBPF programs and keeps what they see; sensor.Runtime runs the exec program and the socket and
// mapping iterators.
type Sensor interface {
	Start(ctx context.Context) error
	Runs(now time.Time) []sensor.Run
	LoadedFiles(now time.Time) []sensor.Run
	Counters() sensor.Counters
	Listening() ([]sensor.Socket, error)
	HostMountNS() (uint32, error)
	MappingIterator() bool
	WindowStartedAt() time.Time
	Refused() map[sensor.Optional]string
}

// IdentitySource reads the host's cloud instance identity; inventory.IMDS reads it on EC2.
type IdentitySource interface {
	Identity(ctx context.Context) (inventory.Identity, error)
}

type Agent struct {
	Client    *Client
	StateDir  string
	TokenFile string
	Version   string
	Inventory Inventory
	EC2       IdentitySource
	Kernel    sensor.Kernel
	Sensor    Sensor
	// Detections sends the hits of the rules that run on the sensor's events; without it detection stays off.
	Detections *Detections
	// Admins counts the accounts with admin rights; without it the check-in does not mention them.
	Admins *admins.Watch
	// DropCapabilities gives up the eBPF capabilities once the sensor is loaded or cannot be; sensor.DropCapabilities.
	DropCapabilities func() error
	Log              *slog.Logger
	Sleep            func(ctx context.Context, wait time.Duration) error
	Jitter           func(wait time.Duration) time.Duration
	Now              func() time.Time
	Backoff          Backoff
	// ELFBudget is how long a check-in waits for the ELF pass; zero means DefaultELFBudget.
	ELFBudget time.Duration
}

type session struct {
	credential string
	config     Config
	features   Features
	sensing    bool
	stops      int
	sentAt     time.Time
	sentPrint  string
	elf        []inventory.Package
	elfPrint   string
	elfKnown   bool
	elfPass    *elfPass
}

// elfPass is an ELF pass running beside the check-ins; done closes once its answer is set.
type elfPass struct {
	done     chan struct{}
	print    string
	packages []inventory.Package
	err      error
}

// ExitStatus maps Run's result to the process exit status: 3 when the server refused the token or the credential,
// so a service manager can stop restarting an agent that cannot be let in.
func ExitStatus(err error) int {
	switch {
	case err == nil, errors.Is(err, context.Canceled):
		return 0
	case errors.Is(err, ErrTokenRefused), errors.Is(err, ErrCredentialRefused):
		return ExitRefused
	}
	return 1
}

// Run enrolls the host when it has no credential yet, then checks in and sends inventory until ctx ends or the
// server refuses the host's credential.
func (a *Agent) Run(ctx context.Context) error {
	if err := PrepareStateDir(a.StateDir); err != nil {
		return err
	}
	if a.Detections != nil {
		if err := a.Detections.Spool.Open(filepath.Join(a.StateDir, SpoolFile)); err != nil {
			a.Log.Warn("Could not open the detection spool on disk. The agent keeps the hits in memory.", "error", err)
		}
	}
	s := &session{config: DefaultConfig()}
	s.features, s.sensing = a.features(ctx)
	credential, err := LoadCredential(a.StateDir)
	switch {
	case err == nil:
		s.credential = credential
	case errors.Is(err, fs.ErrNotExist):
		if err := a.enroll(ctx, s); err != nil {
			return err
		}
	default:
		return err
	}
	if s.sensing && a.Detections != nil {
		// Run stops the sender and waits for it, so nothing it started writes under the state dir after Run returns.
		senderCtx, stopSender := context.WithCancel(ctx)
		sent := make(chan struct{})
		defer func() {
			stopSender()
			<-sent
		}()
		go func() {
			defer close(sent)
			a.sendDetections(senderCtx, s.credential)
		}()
	}
	for {
		wait, err := a.tick(ctx, s)
		if err != nil {
			return err
		}
		if err := a.Sleep(ctx, wait); err != nil {
			return err
		}
	}
}

func (a *Agent) version() string {
	return inventory.Clean(a.Version, AgentVersionLength)
}

// features probes the kernel and starts the sensor where it can, answering whether the sensor runs.
func (a *Agent) features(ctx context.Context) (Features, bool) {
	if a.Kernel == nil {
		return Features{Reason: sensor.NoProgramsReason}, false
	}
	found, err := sensor.Probe(a.Kernel)
	if err != nil {
		a.Log.Warn("The eBPF feature check failed", "error", err)
	}
	sensing := false
	if found.BTF && found.Ringbuf && a.Sensor != nil {
		found.Reason, sensing = a.startSensor(ctx, found.Reason)
	}
	a.Log.Info("Probed the kernel for eBPF features", "btf", found.BTF, "ringbuf", found.Ringbuf, "reason", found.Reason)
	if a.DropCapabilities != nil {
		if err := a.DropCapabilities(); err != nil {
			a.Log.Warn("Could not give up the eBPF capabilities. The agent keeps running with them.", "error", err)
		}
	}
	return found, sensing
}

// startSensor answers an empty reason, which turns detection on, when the sensor starts and the rules run; without
// rules it keeps the probe's reason.
func (a *Agent) startSensor(ctx context.Context, reason string) (string, bool) {
	err := a.Sensor.Start(ctx)
	switch {
	case err == nil && a.Detections != nil:
		a.Log.Info("Started the eBPF exec sensor and runtime detection")
		return "", true
	case err == nil:
		a.Log.Info("Started the eBPF exec sensor")
		return reason, true
	case errors.Is(err, fs.ErrPermission):
		a.Log.Warn("The eBPF sensor may not load here", "error", err)
		return sensor.NoPermissionReason, false
	}
	a.Log.Warn("The eBPF sensor did not start", "error", err)
	return sensor.SensorFailedReason, false
}

// identity answers nil off EC2 or when the metadata service gives no identity, which is the normal case on most
// hosts, so it logs only at debug level.
func (a *Agent) identity(ctx context.Context) *inventory.Identity {
	if a.EC2 == nil {
		return nil
	}
	identity, err := a.EC2.Identity(ctx)
	if err != nil {
		a.Log.Debug("No EC2 instance identity", "error", err)
		return nil
	}
	return &identity
}

// listening names each port's program when the sensor's socket iterator runs, and falls back to procfs otherwise.
func (a *Agent) listening(s *session) []ListeningPort {
	if s.sensing {
		sockets, err := a.Sensor.Listening()
		if err == nil {
			return SocketPorts(sockets)
		}
		if !errors.Is(err, sensor.ErrSocketsNotStarted) {
			a.Log.Debug("Listing the sockets through eBPF failed", "error", err)
		}
	}
	listeners, err := a.Inventory.Listening()
	if err != nil {
		a.Log.Debug("No listening sockets read", "error", err)
		return nil
	}
	return ListenerPorts(listeners)
}

func (a *Agent) runtimeFacts(ctx context.Context, s *session) RuntimeFacts {
	facts := RuntimeFacts{Listening: a.listening(s)}
	if a.Admins != nil {
		facts.Admins = a.Admins.Facts(s.sensing)
	}
	if !s.sensing {
		return facts
	}
	now := a.Now()
	counters := a.Sensor.Counters()
	runs := a.Sensor.Runs(now)
	facts.Executables = recentExecutables(runs)
	facts.Sensor = &SensorCounters{
		DroppedEvents:      counters.Dropped,
		EvictedExecutables: counters.Evicted,
		CappedExecutables:  counters.Capped,
		EvictedFiles:       counters.EvictedFiles,
		CappedFiles:        counters.CappedFiles,
		SkippedMappings:    counters.SkippedMappings,
		DeletedFiles:       counters.DeletedFiles,
	}
	facts.MappingIterator = a.Sensor.MappingIterator()
	facts.Unavailable = unavailableRules(a.Sensor.Refused())
	if started := a.Sensor.WindowStartedAt(); !started.IsZero() {
		facts.Window = now.Sub(started)
	}
	if namespace, err := a.Sensor.HostMountNS(); err == nil {
		facts.HostMountNS = namespace
		loaded := hostFiles(namespace, slices.Concat(runs, a.Sensor.LoadedFiles(now)))
		owners, err := a.Inventory.Owners(ctx, hostPaths(namespace, loaded, facts.Listening))
		if err == nil {
			facts.LoadedPackages = loadedPackages(owners, loaded)
			ownListeners(facts.Listening, namespace, owners)
			facts.UnloadedELFPackages = a.unloadedELFPackages(ctx, s, facts.LoadedPackages)
		} else {
			a.Log.Debug("Could not join the loaded files to their packages", "error", err)
		}
	} else {
		a.Log.Debug("Could not read the host mount namespace", "err", err)
	}
	a.Log.Debug("Executables run in the last 7 days", "count", len(facts.Executables),
		"dropped_events", counters.Dropped, "evicted", counters.Evicted, "capped", counters.Capped,
		"loaded_packages", len(facts.LoadedPackages), "evicted_files", counters.EvictedFiles,
		"capped_files", counters.CappedFiles, "skipped_mappings", counters.SkippedMappings,
		"deleted_files", counters.DeletedFiles, "unloaded_elf_packages", len(facts.UnloadedELFPackages),
		"mapping_iterator", facts.MappingIterator)
	return facts
}

func (a *Agent) elfBudget() time.Duration {
	if a.ELFBudget > 0 {
		return a.ELFBudget
	}
	return DefaultELFBudget
}

// elfPackages answers the installed packages that own ELF files, read again only when the package database changed
// since the last complete pass. The pass runs in its own goroutine, ended after ELFPassLimit, and a check-in waits for
// it at most the budget only when it started the pass itself; a check-in that finds an earlier pass still running goes
// out without it after elfSettle, so a file system that never answers costs one wait. While a pass hangs no other starts. A pass cut by its limit is used once but not kept, since it may miss packages.
func (a *Agent) elfPackages(ctx context.Context, s *session) ([]inventory.Package, error) {
	fingerprint := a.Inventory.Fingerprint()
	if s.elfKnown && fingerprint == s.elfPrint {
		return s.elf, nil
	}
	budget := elfSettle
	if s.elfPass == nil {
		s.elfPass = a.startELFPass(ctx, fingerprint)
		budget = a.elfBudget()
	}
	pass := s.elfPass
	if err := waitForPass(ctx, pass, budget); err != nil {
		return nil, err
	}
	s.elfPass = nil
	switch {
	case pass.err == nil:
		s.elf, s.elfPrint, s.elfKnown = pass.packages, pass.print, true
	case errors.Is(pass.err, context.DeadlineExceeded):
		a.Log.Debug("The ELF pass ran past its limit; its packages are sent without being kept", "packages", len(pass.packages))
	default:
		return nil, pass.err
	}
	return pass.packages, nil
}

func waitForPass(ctx context.Context, pass *elfPass, budget time.Duration) error {
	select {
	case <-pass.done:
		return nil
	default:
	}
	timer := time.NewTimer(budget)
	defer timer.Stop()
	select {
	case <-pass.done:
		return nil
	case <-timer.C:
		return errELFPassRunning
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (a *Agent) startELFPass(ctx context.Context, fingerprint string) *elfPass {
	pass := &elfPass{done: make(chan struct{}), print: fingerprint}
	go func() {
		defer close(pass.done)
		passCtx, cancel := context.WithTimeout(ctx, ELFPassLimit)
		defer cancel()
		pass.packages, pass.err = a.Inventory.ELFPackages(passCtx)
	}()
	return pass
}

// unloadedELFPackages answers the name and version of each installed package that owns an ELF file and has no
// instance at that name and version among the loaded packages, or nil when the ELF pass failed.
func (a *Agent) unloadedELFPackages(ctx context.Context, s *session, loaded []LoadedPackage) []UnloadedPackage {
	packages, err := a.elfPackages(ctx, s)
	if err != nil {
		a.Log.Debug("Could not tell which packages own ELF files", "error", err)
		return nil
	}
	unloaded := make([]UnloadedPackage, 0, len(packages))
	for _, found := range packages {
		if _, ok := slices.BinarySearchFunc(loaded, LoadedPackage{Name: found.Name, Version: found.Version}, comparePackages); !ok {
			unloaded = append(unloaded, UnloadedPackage{found.Name, found.Version})
		}
	}
	slices.SortFunc(unloaded, compareUnloaded)
	return slices.Compact(unloaded)
}

// hostFiles keeps the paths of the files run or mapped as code in the host's own mount namespace. A container's paths
// say nothing about the host's packages, so they are left out.
func hostFiles(hostNS uint32, files []sensor.Run) []string {
	var paths []string
	for _, file := range files {
		if file.MountNS == hostNS {
			paths = append(paths, file.Path)
		}
	}
	return paths
}

// ownedListener tells whether a listening port's program is a file on the host whose owner can be read: one deleted
// on disk may be an older version than the package now listing its path.
func ownedListener(port ListeningPort, hostNS uint32) bool {
	return port.Executable != "" && port.MountNS == hostNS && !port.Deleted
}

// hostPaths lists, once each and sorted, the loaded files and the listening programs whose owners are asked for.
func hostPaths(hostNS uint32, loaded []string, ports []ListeningPort) []string {
	paths := slices.Clone(loaded)
	for _, port := range ports {
		if ownedListener(port, hostNS) {
			paths = append(paths, port.Executable)
		}
	}
	slices.Sort(paths)
	return slices.Compact(paths)
}

// loadedPackages joins the loaded files to the packages that own them.
func loadedPackages(owners map[string][]inventory.Package, loaded []string) []LoadedPackage {
	packages := []LoadedPackage{}
	for _, path := range loaded {
		for _, owner := range owners[path] {
			packages = append(packages, LoadedPackage{Name: owner.Name, Version: owner.Version})
		}
	}
	slices.SortFunc(packages, comparePackages)
	return slices.Compact(packages)
}

// ownListeners gives each listening program on the host the package that owns its file, only when the package
// database names exactly one name and version for it.
func ownListeners(ports []ListeningPort, hostNS uint32, owners map[string][]inventory.Package) {
	for i := range ports {
		if ownedListener(ports[i], hostNS) {
			ports[i].Package = soleOwner(owners[ports[i].Executable])
		}
	}
}

func soleOwner(packages []inventory.Package) ListenerPackage {
	var found ListenerPackage
	for _, owner := range packages {
		candidate := ListenerPackage{Name: owner.Name, Version: owner.Version}
		if found != (ListenerPackage{}) && found != candidate {
			return ListenerPackage{}
		}
		found = candidate
	}
	return found
}

func (a *Agent) enroll(ctx context.Context, s *session) error {
	token, err := ReadToken(a.TokenFile)
	if err != nil {
		return fmt.Errorf("no credential in %s yet: %w", a.StateDir, err)
	}
	host, err := a.Inventory.Host()
	if err != nil {
		return err
	}
	facts := Facts{
		Hostname:     host.Hostname,
		Distribution: host.Distribution,
		Release:      host.Release,
		Kernel:       host.Kernel,
		Architecture: host.Architecture,
		AgentVersion: a.version(),
		Features:     s.features,
		Identity:     a.identity(ctx),
	}
	for {
		var enrollment Enrollment
		err := a.attempt(ctx, func(ctx context.Context) error {
			var err error
			enrollment, err = a.Client.Enroll(ctx, token, facts)
			return err
		})
		if err == nil {
			if err := SaveCredential(a.StateDir, enrollment.Credential); err != nil {
				return err
			}
			a.Log.Info("Enrolled this host", "host_id", enrollment.HostID)
			s.credential = enrollment.Credential
			a.apply(s, enrollment.Config)
			return nil
		}
		if errors.Is(err, ErrUnauthorized) {
			a.Log.Error("The server did not accept the enrollment token. Check the token file and restart the agent.",
				"token_file", a.TokenFile)
			return ErrTokenRefused
		}
		wait, err := a.afterFailure(ctx, s, "Enrollment", err)
		if err != nil {
			return err
		}
		if err := a.Sleep(ctx, wait); err != nil {
			return err
		}
	}
}

func (a *Agent) tick(ctx context.Context, s *session) (time.Duration, error) {
	var config Config
	checkin := FitCheckin(Checkin{AgentVersion: a.version(), Features: s.features, Identity: a.identity(ctx)}, a.runtimeFacts(ctx, s))
	err := a.attempt(ctx, func(ctx context.Context) error {
		var err error
		config, err = a.Client.Checkin(ctx, s.credential, checkin)
		return err
	})
	if errors.Is(err, ErrUnauthorized) {
		return 0, a.revoked()
	}
	if err != nil {
		return a.afterFailure(ctx, s, "Check-in", err)
	}
	a.apply(s, config)
	if s.stops > 0 {
		a.Log.Info("The server takes data from this host again")
		s.stops = 0
	}
	return a.sendInventory(ctx, s)
}

// apply takes the server's config: its intervals, and the rules it turns off and the exceptions it sends, which the
// detector and the detections sender follow from now on.
func (a *Agent) apply(s *session, config Config) {
	s.config = config
	if a.Detections != nil {
		a.Detections.Disable(config.DisabledRules)
		a.Detections.Except(config.RuleExceptions)
	}
}

func (a *Agent) sendInventory(ctx context.Context, s *session) (time.Duration, error) {
	next := a.Jitter(s.config.CheckinInterval)
	now := a.Now()
	fingerprint := a.Inventory.Fingerprint()
	if !s.sentAt.IsZero() && now.Sub(s.sentAt) < s.config.InventoryInterval && fingerprint == s.sentPrint {
		return next, nil
	}
	snapshot, err := a.Inventory.Snapshot(ctx)
	if err == nil {
		err = a.attempt(ctx, func(ctx context.Context) error {
			return a.Client.Inventory(ctx, s.credential, snapshot)
		})
	}
	var stop *StopError
	var wait *WaitError
	var refused *StatusError
	switch {
	case err == nil:
		a.Log.Info("Sent the package inventory", "packages", len(snapshot.Packages))
	case ctx.Err() != nil:
		return 0, ctx.Err()
	case errors.Is(err, ErrUnauthorized):
		return 0, a.revoked()
	case errors.As(err, &stop):
		return a.stopped(s, stop), nil
	case errors.As(err, &wait):
		return max(next, wait.After), nil
	case errors.Is(err, inventory.ErrNoPackageManager):
		a.Log.Debug("This host has no dpkg status file and no rpm, so the agent sends no package inventory")
	case errors.Is(err, ErrInventoryTooLarge):
		a.Log.Warn("The package inventory is too large to send. The agent tries again at the next inventory time or package change.",
			"error", err)
	case errors.As(err, &refused) && refused.Code < 500, errors.Is(err, inventory.ErrNoPackages), errors.Is(err, ErrBadAnswer):
		a.Log.Warn("The package inventory was not taken. The agent tries again at the next inventory time or package change.",
			"error", err)
	default:
		a.Log.Warn("Sending the package inventory failed. The agent tries again at the next check-in.", "error", err)
		return next, nil
	}
	s.sentAt, s.sentPrint = now, fingerprint
	return next, nil
}

// attempt retries a call that failed on the network, with a 5xx or a 429, waiting longer each time up to the cap.
func (a *Agent) attempt(ctx context.Context, call func(context.Context) error) error {
	for try := 0; ; try++ {
		err := call(ctx)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err == nil || !retryable(err) || try+1 >= a.Backoff.Attempts {
			return err
		}
		delay := a.Backoff.Delay(try)
		var wait *WaitError
		if errors.As(err, &wait) {
			if wait.After > a.Backoff.Cap {
				return err
			}
			if wait.After > 0 {
				delay = wait.After
			}
		}
		if err := a.Sleep(ctx, max(delay, minRetryWait)); err != nil {
			return err
		}
	}
}

func retryable(err error) bool {
	var status *StatusError
	if errors.As(err, &status) {
		return status.Code >= 500
	}
	var wait *WaitError
	var network *url.Error
	return errors.As(err, &wait) || errors.As(err, &network)
}

func (a *Agent) afterFailure(ctx context.Context, s *session, what string, err error) (time.Duration, error) {
	if ctx.Err() != nil {
		return 0, ctx.Err()
	}
	next := a.Jitter(s.config.CheckinInterval)
	var stop *StopError
	var wait *WaitError
	switch {
	case errors.As(err, &stop):
		return a.stopped(s, stop), nil
	case errors.As(err, &wait):
		return max(next, wait.After), nil
	}
	a.Log.Warn(what+" failed. The agent tries again later.", "error", err, "next_try_in", next)
	return next, nil
}

// stopped waits out a stop answer: the check-in interval, doubled after each further stop up to MaxStopWait.
func (a *Agent) stopped(s *session, stop *StopError) time.Duration {
	s.stops++
	ceiling := max(s.config.CheckinInterval, MaxStopWait)
	wait := s.config.CheckinInterval
	for range s.stops - 1 {
		if wait >= ceiling {
			break
		}
		wait *= 2
	}
	wait = a.Jitter(min(wait, ceiling))
	a.Log.Info("The server asked the agent to stop sending for now", "reason", stop.Reason, "detail", stop.Detail,
		"next_try_in", wait)
	return wait
}

// sendDetections runs the detections sender until ctx ends. A refused credential stops it; the next check-in gets the
// same answer and ends the agent.
func (a *Agent) sendDetections(ctx context.Context, credential string) {
	if err := a.Detections.Run(ctx, credential); errors.Is(err, ErrUnauthorized) {
		a.Log.Error("The server no longer accepts this host's credential, so the agent stopped sending detection hits")
	}
}

func (a *Agent) revoked() error {
	a.Log.Error("The server no longer accepts this host's credential, so the agent has stopped sending. "+
		"The host was removed or its credential was revoked. To enroll it again, delete the credential file and "+
		"restart the agent.", "credential_file", filepath.Join(a.StateDir, CredentialFile))
	return ErrCredentialRefused
}
