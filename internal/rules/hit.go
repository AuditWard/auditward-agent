// Package rules runs the detection rules of design section 8 on the sensor's events and builds the hits the agent
// sends.
package rules

import (
	"time"
)

const (
	ExecFromTemp = "exec_from_temp"
	CryptoMiner  = "crypto_miner"
	// NetworkServiceShell is a shell or interpreter started by a listening service, or with a socket on stdin or stdout.
	NetworkServiceShell = "network_service_shell"
	// UnexpectedListener is a program listening on a TCP port it did not listen on before.
	UnexpectedListener = "unexpected_listener"
	// CredentialFileWrite is a process writing a password, sudo or SSH key file.
	CredentialFileWrite = "credential_file_write"
	MaxChain            = 8
	// The server's caps: PATH_MAX for an executable and 64 characters for a user.
	MaxExecutable = 4096
	MaxUser       = 64
)

// Step is one process of a hit's chain.
type Step struct {
	PID        uint32 `json:"pid"`
	Executable string `json:"executable"`
	User       string `json:"user"`
}

// Remote is an address and port: the other end of a connection, or the address a listener is bound to.
type Remote struct {
	IP   string `json:"ip"`
	Port uint16 `json:"port"`
}

// Hit is what the agent sends for a rule that fired: the detected process first in Chain, and no environment or file
// contents, only the redacted command line. File is the path a credential_file_write hit's process wrote.
type Hit struct {
	Rule        string    `json:"rule"`
	ObservedAt  time.Time `json:"observed_at"`
	Count       int       `json:"count"`
	Chain       []Step    `json:"chain"`
	Remote      *Remote   `json:"remote,omitempty"`
	Listen      *Remote   `json:"listen,omitempty"`
	File        string    `json:"file,omitempty"`
	CommandLine string    `json:"command_line"`
}
