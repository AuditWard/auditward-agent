package client

import (
	"cmp"
	"encoding/json"
	"math"
	"net/netip"
	"slices"
	"time"

	"github.com/AuditWard/auditward-agent/internal/admins"
	"github.com/AuditWard/auditward-agent/internal/inventory"
	"github.com/AuditWard/auditward-agent/internal/rules"
	"github.com/AuditWard/auditward-agent/internal/sensor"
)

// The check-in body cap and the share of it the runtime facts may take; the server holds the same two numbers.
const (
	CheckinBytes = 64 << 10
	RuntimeBytes = 48 << 10
	// MaxLoadedPackages is how many loaded packages the check-in carries at most; the server holds the same cap.
	MaxLoadedPackages = 2048
	// MaxUnloadedELFPackages is how many ELF packages that were not loaded the check-in carries at most; the server
	// holds the same cap.
	MaxUnloadedELFPackages     = 4096
	familyIPv4                 = "ipv4"
	familyIPv6                 = "ipv6"
	listeningKey               = "listening"
	executablesKey             = "executables"
	executableCountKey         = "executable_count"
	loadedPackagesKey          = "loaded_packages"
	loadedPackageCountKey      = "loaded_package_count"
	unloadedELFPackagesKey     = "unloaded_elf_packages"
	unloadedELFPackageCountKey = "unloaded_elf_package_count"
	mappingIteratorKey         = "mapping_iterator"
	sensorKey                  = "sensor"
	truncatedKey               = "truncated"
	hostMountNSKey             = "host_mount_ns"
	windowSecondsKey           = "window_seconds"
	unavailableRulesKey        = "unavailable_rules"
	adminsKey                  = "admins"
)

// optionalRules names the rule that cannot run at all without each optional program group. crypto_miner is not
// here: without the connect program it still matches miner names and flags.
var optionalRules = map[sensor.Optional]string{
	sensor.FileWritePrograms: rules.CredentialFileWrite,
	sensor.SocketIterator:    rules.UnexpectedListener,
}

// UnavailableRule is a rule that does not run on this host because the kernel refused its programs, with the
// sensor's RefusalReason. Whether the server turned the rule off plays no part.
type UnavailableRule struct {
	Rule   string `json:"rule"`
	Reason string `json:"reason"`
}

// unavailableRules lists the rules of the refused programs in the order of rules.Names, nil when none was refused.
func unavailableRules(refused map[sensor.Optional]string) []UnavailableRule {
	reasons := map[string]string{}
	for program, reason := range refused {
		if rule, ok := optionalRules[program]; ok {
			reasons[rule] = reason
		}
	}
	var unavailable []UnavailableRule
	for _, rule := range rules.Names {
		if reason, ok := reasons[rule]; ok {
			unavailable = append(unavailable, UnavailableRule{Rule: rule, Reason: reason})
		}
	}
	return unavailable
}

// ListeningPort is a port open beyond loopback and the program holding it. Executable is empty, and MountNS 0, when
// the owner is not known: read from procfs, or a path too deep or long for the sensor. Deleted marks an owner whose
// file was unlinked or has no name on disk; it is left out when false, so 512 ports still fit the budget. Package is
// the one installed package that owns the program's file, left out when none or more than one does.
type ListeningPort struct {
	Protocol   string          `json:"protocol"`
	Family     string          `json:"family"`
	Address    string          `json:"address"`
	Port       int             `json:"port"`
	Executable string          `json:"executable"`
	MountNS    uint32          `json:"mount_ns"`
	Deleted    bool            `json:"deleted,omitempty"`
	Package    ListenerPackage `json:"package,omitzero"`
}

// ListenerPackage names the installed package that owns a listening program, as the inventory names it.
type ListenerPackage struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

type RecentExecutable struct {
	Path     string    `json:"path"`
	MountNS  uint32    `json:"mount_ns"`
	LastSeen time.Time `json:"last_seen"`
}

// LoadedPackage is an installed package that owns a file run or mapped as code on the host in the last 7 days.
type LoadedPackage struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

// UnloadedPackage is the name and version of an installed package that owns an ELF executable or shared object of
// which no file was run or mapped as code on the host in the last 7 days. It goes out as a two-item array.
type UnloadedPackage [2]string

type SensorCounters struct {
	DroppedEvents      uint64 `json:"dropped_events"`
	EvictedExecutables uint64 `json:"evicted_executables"`
	CappedExecutables  uint64 `json:"capped_executables"`
	EvictedFiles       uint64 `json:"evicted_files"`
	CappedFiles        uint64 `json:"capped_files"`
	SkippedMappings    uint64 `json:"skipped_mappings"`
	DeletedFiles       uint64 `json:"deleted_files"`
}

// RuntimeFacts is what the agent knows before it fits the check-in. Listening is nil when no table could be read;
// Sensor is nil when the exec sensor does not run, and then no executables are sent either. HostMountNS is 0 when the
// sensor could not read the host's mount namespace. LoadedPackages is nil when the agent could not join the loaded
// files to the package database. UnloadedELFPackages is nil when the agent could not tell which packages own ELF
// files. MappingIterator says whether the loaded packages include the libraries processes map, and is sent with the
// sensor. Window is the age of the 7-day window of loaded files, zero until the mapping iterator finished a whole scan;
// it is sent with the sensor in whole seconds, measured on the monotonic clock so that a wall clock set meanwhile does
// not age it. Unavailable is sent with the sensor too, and left out when empty. Admins is nil when the account files
// could not be read.
type RuntimeFacts struct {
	Unavailable         []UnavailableRule
	Listening           []ListeningPort
	Executables         []RecentExecutable
	LoadedPackages      []LoadedPackage
	UnloadedELFPackages []UnloadedPackage
	Sensor              *SensorCounters
	MappingIterator     bool
	HostMountNS         uint32
	Window              time.Duration
	Admins              *admins.Facts
}

func family(address netip.Addr) string {
	if address.Is4() {
		return familyIPv4
	}
	return familyIPv6
}

func comparePorts(a ListeningPort, b ListeningPort) int {
	return cmp.Or(
		cmp.Compare(a.Executable, b.Executable),
		cmp.Compare(a.MountNS, b.MountNS),
		cmp.Compare(a.Protocol, b.Protocol),
		cmp.Compare(a.Family, b.Family),
		cmp.Compare(a.Address, b.Address),
		cmp.Compare(a.Port, b.Port),
		compareFlags(a.Deleted, b.Deleted),
	)
}

func compareFlags(a bool, b bool) int {
	switch {
	case a == b:
		return 0
	case b:
		return -1
	default:
		return 1
	}
}

func exposed(ports []ListeningPort) []ListeningPort {
	slices.SortFunc(ports, comparePorts)
	return slices.Compact(ports)
}

func port(protocol inventory.Protocol, address netip.Addr, number int, owner sensor.Executable, deleted bool) (ListeningPort, bool) {
	if address.Unmap().IsLoopback() {
		return ListeningPort{}, false
	}
	return ListeningPort{
		Protocol:   string(protocol),
		Family:     family(address),
		Address:    address.String(),
		Port:       number,
		Executable: owner.Path,
		MountNS:    owner.MountNS,
		Deleted:    deleted,
	}, true
}

// SocketPorts gives each listening port the sensor saw once per program, sorted, without loopback addresses.
func SocketPorts(sockets []sensor.Socket) []ListeningPort {
	ports := []ListeningPort{}
	for _, socket := range sockets {
		if found, ok := port(socket.Protocol, socket.Address, int(socket.Port), socket.Executable, socket.Deleted); ok {
			ports = append(ports, found)
		}
	}
	return exposed(ports)
}

// ListenerPorts is SocketPorts for the procfs tables, which do not name the owner.
func ListenerPorts(listeners []inventory.Listener) []ListeningPort {
	ports := []ListeningPort{}
	for _, listener := range listeners {
		address, err := netip.ParseAddr(listener.Address)
		if err != nil {
			continue
		}
		if found, ok := port(listener.Protocol, address, listener.Port, sensor.Executable{}, false); ok {
			ports = append(ports, found)
		}
	}
	return exposed(ports)
}

func newestFirst(a RecentExecutable, b RecentExecutable) int {
	return cmp.Or(b.LastSeen.Compare(a.LastSeen), cmp.Compare(a.Path, b.Path), cmp.Compare(a.MountNS, b.MountNS))
}

func encodedLen(value any) int {
	data, err := json.Marshal(value)
	if err != nil {
		return math.MaxInt32
	}
	return len(data)
}

// fitting keeps the longest prefix of items whose JSON, comma separated, adds to size without passing budget.
func fitting[T any](items []T, size *int, budget int) []T {
	for i, item := range items {
		grows := encodedLen(item)
		if i > 0 {
			grows++
		}
		if *size+grows > budget {
			return items[:i]
		}
		*size += grows
	}
	return items
}

func clampCounter(value uint64) uint64 {
	return min(value, math.MaxInt64)
}

func comparePackages(a LoadedPackage, b LoadedPackage) int {
	return cmp.Or(cmp.Compare(a.Name, b.Name), cmp.Compare(a.Version, b.Version))
}

func compareUnloaded(a UnloadedPackage, b UnloadedPackage) int {
	return cmp.Or(cmp.Compare(a[0], b[0]), cmp.Compare(a[1], b[1]))
}

// fitRuntime cuts the facts to budget bytes of JSON, always the same way for the same facts: listening ports sorted
// and kept first, then loaded packages sorted, then unloaded ELF packages sorted, then executables newest first.
func fitRuntime(facts RuntimeFacts, budget int) map[string]any {
	runtime := map[string]any{truncatedKey: true}
	ports := slices.Clone(facts.Listening)
	slices.SortFunc(ports, comparePorts)
	packages := slices.Clone(facts.LoadedPackages)
	slices.SortFunc(packages, comparePackages)
	packages = slices.Compact(packages)
	unloaded := slices.Clone(facts.UnloadedELFPackages)
	slices.SortFunc(unloaded, compareUnloaded)
	unloaded = slices.Compact(unloaded)
	runs := make([]RecentExecutable, 0, len(facts.Executables))
	for _, run := range facts.Executables {
		runs = append(runs, RecentExecutable{Path: run.Path, MountNS: run.MountNS, LastSeen: run.LastSeen.UTC().Truncate(time.Second)})
	}
	slices.SortFunc(runs, newestFirst)
	cut := len(ports) > inventory.MaxListeners || len(runs) > sensor.MaxExecutables || len(packages) > MaxLoadedPackages ||
		len(unloaded) > MaxUnloadedELFPackages
	ports = ports[:min(len(ports), inventory.MaxListeners)]
	runs = runs[:min(len(runs), sensor.MaxExecutables)]
	packageCount := len(packages)
	packages = packages[:min(len(packages), MaxLoadedPackages)]
	unloadedCount := len(unloaded)
	unloaded = unloaded[:min(len(unloaded), MaxUnloadedELFPackages)]
	if facts.Listening != nil {
		runtime[listeningKey] = []ListeningPort{}
	}
	if facts.HostMountNS != 0 {
		runtime[hostMountNSKey] = facts.HostMountNS
	}
	if facts.Admins != nil {
		runtime[adminsKey] = facts.Admins
	}
	if facts.LoadedPackages != nil {
		runtime[loadedPackagesKey] = []LoadedPackage{}
		runtime[loadedPackageCountKey] = min(packageCount, MaxLoadedPackages)
	}
	if facts.UnloadedELFPackages != nil {
		runtime[unloadedELFPackagesKey] = []UnloadedPackage{}
		runtime[unloadedELFPackageCountKey] = min(unloadedCount, MaxUnloadedELFPackages)
	}
	if facts.Sensor != nil {
		runtime[mappingIteratorKey] = facts.MappingIterator
		if len(facts.Unavailable) > 0 {
			runtime[unavailableRulesKey] = facts.Unavailable
		}
		if facts.Window > 0 {
			runtime[windowSecondsKey] = int64(facts.Window / time.Second)
		}
		runtime[executablesKey] = []RecentExecutable{}
		runtime[executableCountKey] = min(len(facts.Executables), sensor.MaxExecutables)
		runtime[sensorKey] = SensorCounters{
			DroppedEvents:      clampCounter(facts.Sensor.DroppedEvents),
			EvictedExecutables: clampCounter(facts.Sensor.EvictedExecutables),
			CappedExecutables:  clampCounter(facts.Sensor.CappedExecutables),
			EvictedFiles:       clampCounter(facts.Sensor.EvictedFiles),
			CappedFiles:        clampCounter(facts.Sensor.CappedFiles),
			SkippedMappings:    clampCounter(facts.Sensor.SkippedMappings),
			DeletedFiles:       min(facts.Sensor.DeletedFiles, sensor.MaxMappingsPerScan),
		}
	}
	size := encodedLen(runtime)
	if size > budget {
		return map[string]any{}
	}
	keptPorts := fitting(ports, &size, budget)
	keptPackages := packages[:0]
	if len(keptPorts) == len(ports) {
		keptPackages = fitting(packages, &size, budget)
	}
	keptUnloaded := unloaded[:0]
	if len(keptPackages) == len(packages) && len(keptPorts) == len(ports) {
		keptUnloaded = fitting(unloaded, &size, budget)
	}
	keptRuns := runs[:0]
	if len(keptUnloaded) == len(unloaded) && len(keptPackages) == len(packages) && len(keptPorts) == len(ports) {
		keptRuns = fitting(runs, &size, budget)
	}
	if facts.Listening != nil {
		runtime[listeningKey] = keptPorts
	}
	if facts.LoadedPackages != nil {
		runtime[loadedPackagesKey] = keptPackages
	}
	if facts.UnloadedELFPackages != nil {
		runtime[unloadedELFPackagesKey] = keptUnloaded
	}
	if facts.Sensor != nil {
		runtime[executablesKey] = keptRuns
	}
	if !cut && len(keptPorts) == len(ports) && len(keptPackages) == len(packages) && len(keptUnloaded) == len(unloaded) &&
		len(keptRuns) == len(runs) {
		delete(runtime, truncatedKey)
	}
	return runtime
}

// FitCheckin sets the check-in's runtime to the facts cut so that runtime stays within RuntimeBytes and the whole body
// within CheckinBytes, whatever the identity document and the other fields take.
func FitCheckin(checkin Checkin, facts RuntimeFacts) Checkin {
	checkin.Runtime = map[string]any{}
	budget := RuntimeBytes
	if rest := encodedLen(checkin) - encodedLen(checkin.Runtime); rest < CheckinBytes {
		budget = min(budget, CheckinBytes-rest)
	} else {
		budget = 0
	}
	checkin.Runtime = fitRuntime(facts, budget)
	return checkin
}

func recentExecutables(runs []sensor.Run) []RecentExecutable {
	recent := make([]RecentExecutable, 0, len(runs))
	for _, run := range runs {
		recent = append(recent, RecentExecutable{Path: run.Path, MountNS: run.MountNS, LastSeen: run.LastSeen})
	}
	return recent
}
