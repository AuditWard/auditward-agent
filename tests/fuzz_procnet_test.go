package tests

import (
	"net/netip"
	"testing"

	"github.com/AuditWard/auditward-agent/internal/inventory"
)

// AC-agent-install-unit-3
func FuzzParseProcNet(f *testing.F) {
	for _, seed := range []string{procTCP, procTCP6, procUDP, procUDP6, "", "0: :\n", "0: 00000000:0016 0 0A\n"} {
		f.Add([]byte(seed), true)
		f.Add([]byte(seed), false)
	}
	f.Fuzz(func(t *testing.T, data []byte, tcp bool) {
		protocol := inventory.UDP
		if tcp {
			protocol = inventory.TCP
		}
		for _, listener := range inventory.ParseProcNet(data, protocol) {
			if listener.Protocol != protocol {
				t.Errorf("protocol %q from a %q file", listener.Protocol, protocol)
			}
			if listener.Port < 1 || listener.Port > 65535 {
				t.Errorf("port %d", listener.Port)
			}
			address, err := netip.ParseAddr(listener.Address)
			if err != nil || address.String() != listener.Address {
				t.Errorf("address %q is not a canonical IP address", listener.Address)
			}
		}
	})
}
