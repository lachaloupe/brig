// Package decide is how brig asks what a sandbox may do: for each operation, brig asks a Decider, waits for its decision, carries it out, then tells the Decider what came of it.
//
// brig decodes the sandbox's traffic into operations, and enforces and logs the decisions; a Decider only decides.
// A Decider may keep state, such as allowing an operation once: Decide can reserve, and Done confirm or release, since it learns whether the operation happened and how it went.
package decide

import (
	"context"
	"encoding/json"
	"time"
)

// Kinds of operations.
const (
	// KindDNS is a name the sandbox looks up: allowed, it resolves, and otherwise it doesn't exist.
	KindDNS = "dns"
	// KindTCP is a connection the sandbox opens: allowed, it passes as it is, or brig inspects it as Decision.Inspect says.
	KindTCP = "tcp"
	// KindHTTP is a request on a connection brig inspects as HTTP or HTTPS.
	KindHTTP = "http"
	// KindSSH is a request on a connection brig inspects as SSH.
	KindSSH = "ssh"
	// KindAction is an action the sandbox calls: allowed, brig does it.
	KindAction = "action"
	// KindSandbox is a sandbox the sandbox starts, which may do no more than it.
	KindSandbox = "sandbox"
)

// Op is an operation of the sandbox's.
type Op struct {
	// ID is the operation's ID, unique among those of the sandbox, the ones it started, and theirs, which Done names.
	ID string `json:"id"`
	// Sandbox is the sandbox's ID.
	Sandbox string `json:"sandbox"`
	// Parents are, for a sandbox that another started, that one's ID, then the ID of the one that started it, and so on: the last is brig run's own, which a Decider that counts should count by.
	Parents []string `json:"parents,omitempty"`
	Kind    string   `json:"kind"`
	// Host is the name the sandbox resolved, in lower case and without a final dot, or the IP address it dialed; for DNS, the name it looks up.
	Host string `json:"host"`
	// Port is the port the sandbox connects to; 0 for DNS, actions and sandboxes.
	Port uint16  `json:"port"`
	HTTP *HTTPOp `json:"http,omitempty"`
	// API is what an HTTP or SSH request is, as brig's plugins tell, and who signs it: its fields are empty if none does.
	API *APIOp `json:"api,omitempty"`
	SSH *SSHOp `json:"ssh,omitempty"`
	// Action is the action the sandbox calls: Host is then where brig does it.
	Action *ActionOp `json:"action,omitempty"`
	// Child is the sandbox the sandbox starts.
	Child *ChildOp `json:"child,omitempty"`
}

// ChildOp is a sandbox that a sandbox starts.
type ChildOp struct {
	// Command is what it runs, and Dir where.
	Command []string `json:"command"`
	Dir     string   `json:"dir,omitempty"`
	// Env are variables, as NAME=VALUE, besides those of the sandbox that starts it.
	Env   []string `json:"env,omitempty"`
	Stdin string   `json:"stdin,omitempty"`
	// Mounts are its mounts, some of those of the sandbox that starts it: their paths there, with :ro for a read-only one.
	Mounts []string `json:"mounts,omitempty"`
	// Background says that the sandbox that starts it doesn't wait for it.
	Background bool `json:"background,omitempty"`
	// Default, AllowTCP, AllowHTTP and AllowSSH are rules of its own, as brig run's flags, that must allow what it does too.
	// Default is allow or deny.
	Default   string   `json:"default,omitempty"`
	AllowTCP  []string `json:"allow_tcp,omitempty"`
	AllowHTTP []string `json:"allow_http,omitempty"`
	AllowSSH  []string `json:"allow_ssh,omitempty"`
}

// ActionOp is a call of an action.
type ActionOp struct {
	Name string `json:"name"`
	// Args are the arguments, as the action's parameters allow them.
	Args map[string]any `json:"args"`
}

// HTTPOp is an HTTP request.
type HTTPOp struct {
	Method string `json:"method"`
	// Scheme is http or https.
	Scheme string `json:"scheme"`
	// Path is the path, escaped, as brig sends it to the server: as the sandbox sent it, but for the unreserved characters (RFC 3986), whose escapes brig takes off.
	// brig refuses a path with a dot segment, even escaped.
	Path string `json:"path"`
	// Query is the query as the sandbox sent it, without "?".
	Query string `json:"query"`
	// Header is the header, by canonical names, as brig sends it to the server.
	Header map[string][]string `json:"header"`
	// JSON is the request's body, if brig reads bodies for the decider (HTTP rules that look at op.http.json have it do so).
	// A body that brig can't give as JSON has JSONError say why instead: one over 1 MiB, that isn't JSON, or that servers may read in more than one way.
	JSON      json.RawMessage `json:"json,omitempty"`
	JSONError string          `json:"json_error,omitempty"`
}

// APIOp is a request as an operation of an API or a protocol that a plugin knows.
type APIOp struct {
	// Plugin is the name of the plugin that says what the operation is.
	Plugin string `json:"plugin"`
	// Service is the API's service, such as s3, and Region where it is, such as us-east-1.
	Service string `json:"service"`
	Region  string `json:"region"`
	// Action is the operation's name, such as GetObject.
	Action string `json:"action"`
	// Resource is what the operation is on, such as arn:aws:s3:::bucket/key.
	Resource string `json:"resource"`
	// Data is anything else the plugin tells.
	Data any `json:"data,omitempty"`
	// Signer is the name of the plugin that signs the request with brig's credentials, if the decider allows it: empty, it goes as it is.
	Signer string `json:"signer"`
}

// What an SSH client asks of a server.
const (
	// SSHExec runs a command.
	SSHExec = "exec"
	// SSHShell starts the user's login shell, which can run anything.
	SSHShell = "shell"
	// SSHSubsystem starts a subsystem, such as sftp.
	SSHSubsystem = "subsystem"
	// SSHForward opens a TCP connection from the server.
	SSHForward = "forward"
)

// SSHOp is an SSH request.
type SSHOp struct {
	// User is the user the sandbox logs in as, and brig with it.
	User string `json:"user"`
	// Request is exec, shell, subsystem or forward.
	Request string `json:"request"`
	// TTY says the sandbox asked for a terminal, on which a command may do more than its words say: a pager runs other commands.
	TTY bool `json:"tty"`
	// Command is an exec's command, as brig sends it to the server.
	Command string `json:"command"`
	// Argv is the command's words, if it is plain words that a POSIX shell runs as they are: brig then quotes them again in Command.
	// If it has anything a shell would expand or interpret, Argv is empty, and ArgvError says why: Command is then as the sandbox sent it.
	Argv      []string `json:"argv"`
	ArgvError string   `json:"argv_error"`
	// Name is a subsystem's name.
	Name string `json:"name"`
	// ToHost and ToPort are where a forward connects, from the server.
	ToHost string `json:"to_host"`
	ToPort uint16 `json:"to_port"`
}

// How brig inspects a connection: it serves the connection itself, asks about each request on it, and makes the allowed ones.
const (
	InspectHTTP  = "http"
	InspectHTTPS = "https"
	InspectSSH   = "ssh"
)

// Decision is a Decider's answer.
type Decision struct {
	Allow bool `json:"allow"`
	// Reason says why, for the log, and for the sandbox when an HTTP or SSH request, or an action, is refused.
	Reason string `json:"reason,omitempty"`
	// Inspect, for a TCP connection, is how brig inspects it; empty, the connection passes as it is.
	Inspect string `json:"inspect,omitempty"`
	// Local, for a TCP connection that passes, or an HTTP or SSH request, lets brig connect to the host at a local address: loopback, private, link-local, and other addresses that aren't the internet's.
	Local bool `json:"local,omitempty"`
}

// Result is what came of an operation brig carried out.
type Result struct {
	// Status is an HTTP request's status, or an SSH command's exit status, -1 if it had none; an action's is that of what it does.
	Status int `json:"status,omitempty"`
	// Sent and Received are the bytes the sandbox sent and received: a connection's, an HTTP request's and its response's bodies, or an SSH command's input and output.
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
	// Done tells what came of an allowed op, once it ended: a TCP connection that passed, an HTTP or SSH request, or an action.
	Done(op Op, r Result)
}

// Since is the duration since start, as Result.Duration has it.
func Since(start time.Time) int64 {
	return time.Since(start).Milliseconds()
}
