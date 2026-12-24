package tests

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/AuditWard/auditward-agent/internal/inventory"
)

func dpkgStanza(source string) []byte {
	return []byte("Package: dmsetup\nStatus: install ok installed\nArchitecture: amd64\n" + source + "Version: 2:1.02.185-2\n")
}

// AC-setup-and-host-gaps-7
func TestDpkgSourceVersionIsSentWhenItDiffersFromTheBinarys(t *testing.T) {
	cases := map[string]struct {
		source string
		want   string
	}{
		"differs":          {"Source: lvm2 (2.03.16-2)\n", "2.03.16-2"},
		"same":             {"Source: lvm2 (2:1.02.185-2)\n", ""},
		"no version":       {"Source: lvm2\n", ""},
		"no source":        {"", ""},
		"empty":            {"Source: lvm2 ()\n", ""},
		"open parenthesis": {"Source: lvm2 (2.03.16-2\n", ""},
		"too long":         {"Source: lvm2 (" + strings.Repeat("9", 256) + ")\n", ""},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			packages := inventory.ParseDpkgStatus(dpkgStanza(tc.source))
			if len(packages) != 1 {
				t.Fatalf("%d packages, want 1", len(packages))
			}
			raw, err := json.Marshal(packages[0])
			if err != nil {
				t.Fatal(err)
			}
			var sent map[string]string
			if err := json.Unmarshal(raw, &sent); err != nil {
				t.Fatal(err)
			}
			got, present := sent["source_version"]
			if got != tc.want || present != (tc.want != "") {
				t.Errorf("source_version %q (present %t), want %q", got, present, tc.want)
			}
			if sent["version"] != "2:1.02.185-2" {
				t.Errorf("version %q", sent["version"])
			}
		})
	}
}

// AC-setup-and-host-gaps-7
func TestAnInventoryWithoutSourceVersionsKeepsItsKeys(t *testing.T) {
	raw, err := json.Marshal(pkg("openssl", "3.0.13-0ubuntu3.4", "openssl", "amd64"))
	if err != nil {
		t.Fatal(err)
	}
	if got := jsonKeys(t, raw); !reflect.DeepEqual(got, []string{"architecture", "name", "source", "version"}) {
		t.Errorf("package keys %v", got)
	}
}
