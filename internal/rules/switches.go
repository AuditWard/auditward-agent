package rules

import (
	"path"
	"slices"
	"strings"
	"sync/atomic"
)

// Names lists the rules the agent runs; a config can turn off only these.
var Names = []string{ExecFromTemp, CryptoMiner, NetworkServiceShell, UnexpectedListener, CredentialFileWrite}

// Switches holds which rules the server turned off, one bit per rule of Names, and the exceptions it sent, so the
// detector worker reads them while the client goroutine sets them. A nil *Switches leaves every rule on.
type Switches struct {
	off        atomic.Uint32
	exceptions atomic.Pointer[exceptions]
}

// Set turns off the listed rules and turns the others back on, ignoring names the agent does not know, and answers
// whether that changed anything.
func (s *Switches) Set(disabled []string) bool {
	var mask uint32
	for bit, name := range Names {
		if slices.Contains(disabled, name) {
			mask |= 1 << bit
		}
	}
	return s.off.Swap(mask) != mask
}

func (s *Switches) On(rule string) bool {
	if s == nil {
		return true
	}
	bit := slices.Index(Names, rule)
	return bit < 0 || s.off.Load()&(1<<bit) == 0
}

// Off lists the rules turned off, in the order of Names.
func (s *Switches) Off() []string {
	var off []string
	for _, name := range Names {
		if !s.On(name) {
			off = append(off, name)
		}
	}
	return off
}

// Exception is one per-project exception the server sends: a path for exec_from_temp and unexpected_listener, the
// writing program's path for credential_file_write, a parent and a child path for network_service_shell. Paths match
// exactly.
type Exception struct {
	Rule   string `json:"rule"`
	Parent string `json:"parent,omitempty"`
	Path   string `json:"path"`
}

// exceptionParents names the rules that take exceptions and whether each needs a parent.
var exceptionParents = map[string]bool{
	ExecFromTemp: false, NetworkServiceShell: true, UnexpectedListener: false, CredentialFileWrite: false,
}

type exceptionKey struct {
	rule string
	path string
}

type exceptions struct {
	list    []Exception
	parents map[exceptionKey][]string
}

// Except replaces the exceptions with the valid ones of the list and answers whether the list changed and how many of
// its entries it ignored. A nil *Switches takes none.
func (s *Switches) Except(list []Exception) (bool, int) {
	if s == nil {
		return false, 0
	}
	next := &exceptions{list: slices.Clone(list), parents: map[exceptionKey][]string{}}
	ignored := 0
	for _, exception := range list {
		needsParent, known := exceptionParents[exception.Rule]
		if !known || needsParent != (exception.Parent != "") || !resolvedPath(exception.Path) ||
			needsParent && !resolvedPath(exception.Parent) {
			ignored++
			continue
		}
		key := exceptionKey{rule: exception.Rule, path: exception.Path}
		next.parents[key] = append(next.parents[key], exception.Parent)
	}
	var before []Exception
	if previous := s.exceptions.Swap(next); previous != nil {
		before = previous.list
	}
	return !slices.Equal(before, list), ignored
}

// Excepted answers whether an exception covers a rule's match on an executable; parent is asked for the parent's
// executable only when an exception for the rule and executable needs one.
func (s *Switches) Excepted(rule string, executable string, parent func() string) bool {
	if s == nil {
		return false
	}
	current := s.exceptions.Load()
	if current == nil {
		return false
	}
	parents, ok := current.parents[exceptionKey{rule: rule, path: executable}]
	if !ok {
		return false
	}
	return !exceptionParents[rule] || slices.Contains(parents, parent())
}

// resolvedPath answers whether a path can be one the kernel resolved: absolute and clean, not a memfd, and with no
// marker the agent adds to a deleted file or a path it could not read.
func resolvedPath(executable string) bool {
	return strings.HasPrefix(executable, "/") && path.Clean(executable) == executable &&
		!strings.HasPrefix(executable, memfdPrefix) && !strings.HasSuffix(executable, deletedSuffix) &&
		!strings.HasSuffix(executable, TruncatedMarker)
}
