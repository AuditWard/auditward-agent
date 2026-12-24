package tests

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/AuditWard/auditward-agent/internal/client"
	"github.com/AuditWard/auditward-agent/internal/inventory"
)

// Addresses in /proc/net are host-order words; these fixtures are what a little-endian machine (amd64, arm64) prints.
const (
	procTCP = `  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 18742 1 0000000000000000 100 0 0 10 0
   1: 0100007F:0CEA 00000000:0000 0A 00000000:00000000 00:00000000 00000000   112        0 21300 1 0000000000000000 100 0 0 10 0
   2: 0100007F:0CEA 00000000:0000 0A 00000000:00000000 00:00000000 00000000   112        0 21301 1 0000000000000000 100 0 0 10 0
   3: 0A00020F:0016 0B00020F:D2F0 01 00000000:00000000 02:000A7B5C 00000000     0        0 30411 4 0000000000000000 20 4 30 10 -1
`
	procTCP6 = `  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000000000000000000000000000:01BB 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000    33        0 19001 1 0000000000000000 100 0 0 10 0
   1: 00000000000000000000000001000000:0277 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 19002 1 0000000000000000 100 0 0 10 0
`
	procUDP = `   sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops
  100: 3500007F:0035 00000000:0000 07 00000000:00000000 00:00000000 00000000   101        0 17400 2 0000000000000000 0
  101: 00000000:0044 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 17500 2 0000000000000000 0
  102: 0F02000A:A1B2 08080808:0035 01 00000000:00000000 00:00000000 00000000  1000        0 17600 2 0000000000000000 0
`
	procUDP6 = `  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops
  200: 00000000000000000000000000000000:14E9 00000000000000000000000000000000:0000 07 00000000:00000000 00:00000000 00000000   104        0 18100 2 0000000000000000 0
`
)

func procNetRoot(t *testing.T, files map[string]string) string {
	t.Helper()
	root := ubuntuRoot(t)
	for name, content := range files {
		writeFile(t, filepath.Join(root, "proc/net", name), content)
	}
	return root
}

func allProcNet() map[string]string {
	return map[string]string{"tcp": procTCP, "tcp6": procTCP6, "udp": procUDP, "udp6": procUDP6}
}

// AC-agent-install-unit-3
func TestParseProcNetKeepsListeningTCPAndUnconnectedUDP(t *testing.T) {
	cases := []struct {
		name     string
		data     string
		protocol inventory.Protocol
		want     []inventory.Listener
	}{
		{"tcp", procTCP, inventory.TCP, []inventory.Listener{
			{Protocol: inventory.TCP, Address: "0.0.0.0", Port: 22},
			{Protocol: inventory.TCP, Address: "127.0.0.1", Port: 3306},
			{Protocol: inventory.TCP, Address: "127.0.0.1", Port: 3306},
		}},
		{"tcp6", procTCP6, inventory.TCP, []inventory.Listener{
			{Protocol: inventory.TCP, Address: "::", Port: 443},
			{Protocol: inventory.TCP, Address: "::1", Port: 631},
		}},
		{"udp", procUDP, inventory.UDP, []inventory.Listener{
			{Protocol: inventory.UDP, Address: "127.0.0.53", Port: 53},
			{Protocol: inventory.UDP, Address: "0.0.0.0", Port: 68},
		}},
		{"udp6", procUDP6, inventory.UDP, []inventory.Listener{
			{Protocol: inventory.UDP, Address: "::", Port: 5353},
		}},
		{"header only", "  sl  local_address rem_address   st\n", inventory.TCP, nil},
		{"empty", "", inventory.UDP, nil},
		{"malformed lines", strings.Join([]string{
			"   0: 00000000:0016",
			"   1: 0000000:0016 00000000:0000 0A 00000000:00000000",
			"   2: 0000000G:0016 00000000:0000 0A 00000000:00000000",
			"   3: 00000000:XYZW 00000000:0000 0A 00000000:00000000",
			"   4: 00000000:0000 00000000:0000 0A 00000000:00000000",
			"   5: 00000000 00000000:0000 0A 00000000:00000000",
			"   6: 00000000:10016 00000000:0000 0A 00000000:00000000",
			"   7: 00000000:0050 00000000:0000 0A 00000000:00000000",
		}, "\n"), inventory.TCP, []inventory.Listener{{Protocol: inventory.TCP, Address: "0.0.0.0", Port: 80}}},
		{"udp ignores the tcp listen state", "   0: 00000000:0016 00000000:0000 0A 0:0\n", inventory.UDP, nil},
		{"tcp ignores the udp unconnected state", "   0: 00000000:0016 00000000:0000 07 0:0\n", inventory.TCP, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := inventory.ParseProcNet([]byte(tc.data), tc.protocol)
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("got %+v, want %+v", got, tc.want)
			}
		})
	}
}

// AC-agent-install-unit-3
func TestListeningMergesSortsAndDeduplicatesTheFourFiles(t *testing.T) {
	collector := inventory.Collector{Root: procNetRoot(t, allProcNet()), Rpm: noRpm}

	got, err := collector.Listening()

	if err != nil {
		t.Fatal(err)
	}
	want := []inventory.Listener{
		{Protocol: inventory.TCP, Address: "0.0.0.0", Port: 22},
		{Protocol: inventory.TCP, Address: "127.0.0.1", Port: 3306},
		{Protocol: inventory.TCP, Address: "::", Port: 443},
		{Protocol: inventory.TCP, Address: "::1", Port: 631},
		{Protocol: inventory.UDP, Address: "0.0.0.0", Port: 68},
		{Protocol: inventory.UDP, Address: "127.0.0.53", Port: 53},
		{Protocol: inventory.UDP, Address: "::", Port: 5353},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v\nwant %+v", got, want)
	}
}

// AC-agent-install-unit-3
func TestListeningSkipsMissingFilesAndFailsWhenNoneCanBeRead(t *testing.T) {
	only := inventory.Collector{Root: procNetRoot(t, map[string]string{"tcp": procTCP}), Rpm: noRpm}
	got, err := only.Listening()
	if err != nil {
		t.Fatalf("a host without IPv6 or UDP files: %v", err)
	}
	if len(got) != 2 {
		t.Errorf("got %+v, want the two TCP listeners", got)
	}

	none := inventory.Collector{Root: ubuntuRoot(t), Rpm: noRpm}
	if got, err := none.Listening(); err == nil {
		t.Errorf("no /proc/net files gave %+v and no error", got)
	}
}

// AC-agent-install-unit-3
func TestListeningStopsAtTheCap(t *testing.T) {
	var lines strings.Builder
	lines.WriteString("  sl  local_address rem_address   st\n")
	for i := range inventory.MaxListeners + 100 {
		fmt.Fprintf(&lines, "%4d: 00000000:%04X 00000000:0000 0A 00000000:00000000\n", i, 1000+i)
	}
	collector := inventory.Collector{Root: procNetRoot(t, map[string]string{"tcp": lines.String()}), Rpm: noRpm}

	got, err := collector.Listening()

	if err != nil {
		t.Fatal(err)
	}
	if inventory.MaxListeners != 512 || len(got) != 512 {
		t.Fatalf("%d listeners with a cap of %d, want 512", len(got), inventory.MaxListeners)
	}
	if got[0].Port != 1000 || got[511].Port != 1511 {
		t.Errorf("kept ports %d to %d, want the lowest 512", got[0].Port, got[511].Port)
	}
}

// AC-agent-install-unit-3 AC-host-runtime-facts-5
func TestCheckinCarriesTheListeningSockets(t *testing.T) {
	h := enrolledHarness(t, procNetRoot(t, allProcNet()), 1)
	h.api.on(client.CheckinPath, reply{Status: http.StatusOK, Body: checkinOK})
	h.api.on(client.InventoryPath, reply{Status: http.StatusCreated, Body: inventoryOK})

	if err := h.run(); !errors.Is(err, context.Canceled) {
		t.Fatalf("Run returned %v", err)
	}

	checkins := h.api.callsTo(client.CheckinPath)
	if len(checkins) != 1 {
		t.Fatalf("%d check-ins, want 1", len(checkins))
	}
	var body struct {
		Runtime map[string]json.RawMessage `json:"runtime"`
	}
	if err := json.Unmarshal(checkins[0].Body, &body); err != nil {
		t.Fatal(err)
	}
	if got := jsonKeys(t, mustJSON(t, body.Runtime)); !reflect.DeepEqual(got, []string{"listening"}) {
		t.Fatalf("runtime keys %v, want listening", got)
	}
	var entries []json.RawMessage
	if err := json.Unmarshal(body.Runtime["listening"], &entries); err != nil {
		t.Fatal(err)
	}
	if len(entries) != 4 {
		t.Fatalf("%d listening entries, want the 4 outside loopback: %s", len(entries), body.Runtime["listening"])
	}
	for _, entry := range entries {
		if got := jsonKeys(t, entry); !reflect.DeepEqual(got, []string{"address", "executable", "family", "mount_ns", "port", "protocol"}) {
			t.Errorf("entry keys %v", got)
		}
	}
	var first struct {
		Protocol string `json:"protocol"`
		Address  string `json:"address"`
		Port     int    `json:"port"`
	}
	if err := json.Unmarshal(entries[0], &first); err != nil {
		t.Fatal(err)
	}
	if first.Protocol != "tcp" || first.Address != "0.0.0.0" || first.Port != 22 {
		t.Errorf("first entry %+v, want tcp 0.0.0.0 22", first)
	}
}

// AC-agent-install-unit-3
func TestCheckinLeavesListeningOutWhenProcNetCannotBeRead(t *testing.T) {
	h := enrolledHarness(t, ubuntuRoot(t), 1)
	h.api.on(client.CheckinPath, reply{Status: http.StatusOK, Body: checkinOK})
	h.api.on(client.InventoryPath, reply{Status: http.StatusCreated, Body: inventoryOK})

	if err := h.run(); !errors.Is(err, context.Canceled) {
		t.Fatalf("Run returned %v", err)
	}

	checkins := h.api.callsTo(client.CheckinPath)
	if len(checkins) != 1 {
		t.Fatalf("%d check-ins, want 1", len(checkins))
	}
	var body struct {
		Runtime map[string]any `json:"runtime"`
	}
	if err := json.Unmarshal(checkins[0].Body, &body); err != nil {
		t.Fatal(err)
	}
	if body.Runtime == nil || len(body.Runtime) != 0 {
		t.Errorf("runtime %v, want an empty object", body.Runtime)
	}
	assertNoWarnings(t, h.logs.String())
}

func mustJSON(t *testing.T, value any) []byte {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return data
}
