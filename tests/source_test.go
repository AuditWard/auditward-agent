package tests

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/AuditWard/auditward-agent/internal/inventory"
)

type selectorUse struct {
	file string
	pkg  string
	name string
	call *ast.CallExpr
}

func agentSelectors(t *testing.T) []selectorUse {
	t.Helper()
	var uses []selectorUse
	files := token.NewFileSet()
	err := filepath.WalkDir("..", func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		parsed, err := parser.ParseFile(files, path, nil, 0)
		if err != nil {
			return err
		}
		calls := map[*ast.SelectorExpr]*ast.CallExpr{}
		ast.Inspect(parsed, func(node ast.Node) bool {
			if call, ok := node.(*ast.CallExpr); ok {
				if selector, ok := call.Fun.(*ast.SelectorExpr); ok {
					calls[selector] = call
				}
			}
			return true
		})
		ast.Inspect(parsed, func(node ast.Node) bool {
			selector, ok := node.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			if ident, ok := selector.X.(*ast.Ident); ok {
				uses = append(uses, selectorUse{filepath.ToSlash(path), ident.Name, selector.Sel.Name, calls[selector]})
			}
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(uses) == 0 {
		t.Fatal("found no agent code to check")
	}
	return uses
}

// AC-host-agent-skeleton-12
func TestTheAgentOpensNoListeningSocket(t *testing.T) {
	socketPackages := map[string]bool{"net": true, "http": true, "syscall": true, "unix": true}
	for _, use := range agentSelectors(t) {
		if !socketPackages[use.pkg] {
			continue
		}
		listens := strings.HasPrefix(use.name, "Listen") || strings.HasPrefix(use.name, "Serve")
		if listens || use.name == "Server" || use.name == "Socket" || use.name == "Bind" || use.name == "FileListener" {
			t.Errorf("%s uses %s.%s", use.file, use.pkg, use.name)
		}
	}
}

// AC-host-agent-skeleton-12
func TestTheOnlyProgramTheAgentRunsIsRpm(t *testing.T) {
	var commands, lookups []selectorUse
	for _, use := range agentSelectors(t) {
		switch {
		case use.pkg == "exec" && strings.HasPrefix(use.name, "Command"):
			commands = append(commands, use)
		case use.pkg == "exec" && use.name == "LookPath":
			lookups = append(lookups, use)
		case use.pkg == "os" && use.name == "StartProcess",
			use.pkg == "syscall" && (use.name == "Exec" || use.name == "ForkExec" || use.name == "StartProcess"),
			use.pkg == "unix" && use.name == "Exec":
			t.Errorf("%s starts a program through %s.%s", use.file, use.pkg, use.name)
		}
	}
	if len(lookups) != 0 {
		t.Errorf("%d exec.LookPath calls, want none: rpm is run from a fixed path, never found on the PATH", len(lookups))
	}
	if len(commands) != 1 {
		t.Fatalf("%d exec.Command calls, want the one that runs rpm", len(commands))
	}
	if !strings.HasSuffix(commands[0].file, "internal/inventory/rpm.go") {
		t.Errorf("exec.Command is in %s, want only the rpm query in internal/inventory/rpm.go", commands[0].file)
	}
	if want := []string{"/usr/bin/rpm", "/bin/rpm"}; !reflect.DeepEqual(inventory.RpmPaths(), want) {
		t.Errorf("rpm is looked for at %v, want %v", inventory.RpmPaths(), want)
	}
}
