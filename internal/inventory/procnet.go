package inventory

import (
	"bytes"
	"cmp"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"net/netip"
	"slices"
	"strconv"
)

type Protocol string

const (
	TCP            Protocol = "tcp"
	UDP            Protocol = "udp"
	MaxListeners            = 512
	procNetBytes            = 32 << 20
	tcpListen               = "0A"
	udpUnconnected          = "07"
)

var procNetFiles = []struct {
	name     string
	protocol Protocol
}{
	{"proc/net/tcp", TCP},
	{"proc/net/tcp6", TCP},
	{"proc/net/udp", UDP},
	{"proc/net/udp6", UDP},
}

var ErrNoProcNet = errors.New("none of the /proc/net socket tables could be read")

// Listener is a TCP socket in the LISTEN state or a bound, unconnected UDP socket.
type Listener struct {
	Protocol Protocol `json:"protocol"`
	Address  string   `json:"address"`
	Port     int      `json:"port"`
}

// procAddress reads the kernel's hex address: one host-order 32-bit word for IPv4, four for IPv6.
func procAddress(text []byte) (netip.Addr, bool) {
	if len(text) != 8 && len(text) != 32 {
		return netip.Addr{}, false
	}
	raw := make([]byte, len(text)/2)
	if _, err := hex.Decode(raw, text); err != nil {
		return netip.Addr{}, false
	}
	for i := 0; i < len(raw); i += 4 {
		binary.NativeEndian.PutUint32(raw[i:], binary.BigEndian.Uint32(raw[i:]))
	}
	address, ok := netip.AddrFromSlice(raw)
	return address, ok
}

// ProcEndpoint reads an `address:port` field of a /proc/net socket table; a port of 0 does not count.
func ProcEndpoint(field []byte) (netip.Addr, int, bool) {
	host, port, found := bytes.Cut(field, []byte(":"))
	if !found || len(port) != 4 {
		return netip.Addr{}, 0, false
	}
	number, err := strconv.ParseUint(string(port), 16, 16)
	if err != nil || number == 0 {
		return netip.Addr{}, 0, false
	}
	address, ok := procAddress(host)
	return address, int(number), ok
}

// ParseProcNet lists the listening sockets in one /proc/net/{tcp,tcp6,udp,udp6} table, in file order. Lines it
// cannot read are skipped.
func ParseProcNet(data []byte, protocol Protocol) []Listener {
	state := tcpListen
	if protocol == UDP {
		state = udpUnconnected
	}
	var found []Listener
	for line := range bytes.SplitSeq(data, []byte("\n")) {
		fields := bytes.Fields(line)
		if len(fields) < 4 || string(fields[3]) != state {
			continue
		}
		address, port, ok := ProcEndpoint(fields[1])
		if !ok {
			continue
		}
		found = append(found, Listener{Protocol: protocol, Address: address.String(), Port: port})
	}
	return found
}

func compareListeners(a Listener, b Listener) int {
	return cmp.Or(cmp.Compare(a.Protocol, b.Protocol), cmp.Compare(a.Address, b.Address), cmp.Compare(a.Port, b.Port))
}

// Listening reads the four socket tables, skipping any that is missing (a host without IPv6), and answers the
// listeners sorted, without duplicates and cut to MaxListeners.
func (c Collector) Listening() ([]Listener, error) {
	read := 0
	all := []Listener{}
	for _, file := range procNetFiles {
		data, err := readBounded(c.path(file.name), procNetBytes)
		if err != nil {
			continue
		}
		read++
		all = append(all, ParseProcNet(data, file.protocol)...)
	}
	if read == 0 {
		return nil, ErrNoProcNet
	}
	slices.SortFunc(all, compareListeners)
	all = slices.Compact(all)
	if len(all) > MaxListeners {
		all = all[:MaxListeners]
	}
	return all, nil
}
