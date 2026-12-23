// Package decide is how brig asks what a sandbox may do: for each operation, brig asks a Decider, waits for its decision, carries it out, then tells the Decider what came of it.
//
// brig decodes the sandbox's traffic into operations, and enforces and logs the decisions; a Decider only decides.
// A Decider may keep state, such as allowing an operation once: Decide can reserve, and Done confirm or release, since it learns whether the operation happened and how it went.
package decide

import (
	"context"
	"time"
)

// Kinds of operations.
const (
	// KindDNS is a name the sandbox looks up: allowed, it resolves, and otherwise it doesn't exist.
	KindDNS = "dns"
	// KindTCP is a connection the sandbox opens: allowed, it passes as it is.
	KindTCP = "tcp"
)

// Op is an operation of the sandbox's.
type Op struct {
	// ID is the operation's ID, unique in its sandbox, which Done names.
	ID string `json:"id"`
	// Sandbox is the sandbox's ID.
	Sandbox string `json:"sandbox"`
	Kind    string `json:"kind"`
	// Host is the name the sandbox resolved, in lower case and without a final dot, or the IP address it dialed; for DNS, the name it looks up.
	Host string `json:"host"`
	// Port is the port the sandbox connects to; 0 for DNS.
	Port uint16 `json:"port,omitempty"`
}

// Decision is a Decider's answer.
type Decision struct {
	Allow bool `json:"allow"`
	// Reason says why, for the log.
	Reason string `json:"reason,omitempty"`
	// Local, for a TCP connection, lets brig connect to the host at a local address: loopback, private, link-local, and other addresses that aren't the internet's.
	Local bool `json:"local,omitempty"`
}

// Result is what came of an operation brig carried out.
type Result struct {
	// Sent and Received are the bytes the sandbox sent and received.
	Sent     int64 `json:"sent"`
	Received int64 `json:"received"`
	// Duration is how long the operation took, in milliseconds.
	Duration int64 `json:"duration_ms"`
	// Error is why the operation failed, if it did.
	Error string `json:"error,omitempty"`
}

// Decider decides on a sandbox's operations.
type Decider interface {
	// Decide decides on op.
	// An error refuses op.
	Decide(ctx context.Context, op Op) (Decision, error)
	// Done tells what came of an allowed op, once it ended: for a TCP connection.
	Done(op Op, r Result)
}

// Since is the duration since start, as Result.Duration has it.
func Since(start time.Time) int64 {
	return time.Since(start).Milliseconds()
}
