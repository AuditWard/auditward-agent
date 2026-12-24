package rules

import (
	"net/netip"
	"slices"

	"github.com/AuditWard/auditward-agent/internal/sensor"
)

// PoolPorts are the remote ports of crypto_miner's connection match: ports that mining pools publish and other
// server software rarely uses. The common ones pools also take (80, 443, 3333, 4444, 5555, 7777, 8080, 9000, 9999)
// are left out, so a miner on those is caught by its name or flags only.
var PoolPorts = []uint16{
	// MoneroOcean, plain and TLS.
	10016, 10032, 10064, 10128, 10512, 11024, 12048, 14096, 18192,
	20004, 20008, 20016, 20032, 20064, 20128, 20256, 20512, 21024, 22048, 24096, 28192,
	// C3Pool.
	13333, 14444, 15555, 23333,
	// SupportXMR.
	14445, 14446,
}

// PublicAddress is the default destination check of the connection match: a pool is never on a loopback, private,
// link-local or unspecified address.
func PublicAddress(address netip.Addr) bool {
	address = address.Unmap()
	return address.IsValid() && !address.IsLoopback() && !address.IsPrivate() && !address.IsLinkLocalUnicast() &&
		!address.IsUnspecified()
}

// connect is the crypto_miner connection match. The kernel already reports only the pool ports; the port check keeps
// the rule right on its own.
func (d *Detector) connect(event sensor.Event) {
	if !d.Switches.On(CryptoMiner) {
		return
	}
	if d.fromAgent(event) {
		return
	}
	if !slices.Contains(PoolPorts, event.Remote.Port()) {
		return
	}
	destination := d.PoolDestination
	if destination == nil {
		destination = PublicAddress
	}
	address := event.Remote.Addr().Unmap()
	if !destination(address) {
		return
	}
	chain, _ := d.chain(d.named(event), false)
	d.report(CryptoMiner, chain, d.commandLine(event.PID), &Remote{IP: address.String(), Port: event.Remote.Port()}, nil)
}
