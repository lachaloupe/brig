// Package plugin is the protocol of plugins, the processes that know APIs and protocols for brig.
//
// A plugin says what an HTTP request is, or an SSH command, for the decider (Classify): it may read some of the body first, or of the command's input.
// It may also sign the requests to its hosts, with credentials that only it holds (Sign), and give the sandbox placeholders of them (Info.Env).
//
// The protocol is JSON, one message per line: brig calls on the plugin's stdin, and the plugin answers on its stdout, in any order.
//
//	brig   → {"id":1,"method":"hello","params":{"version":1}}
//	plugin → {"id":1,"result":{"version":1,"name":"aws","hosts":["*.amazonaws.com"],"sign":true,"env":[...]}}
//	brig   → {"id":2,"method":"classify","params":{...}}         (Classify)
//	plugin → {"id":2,"result":{...}}                             (Classification, or null: nothing to say)
//	brig   → {"id":3,"method":"sign","params":{...}}             (Sign)
//	plugin → {"id":3,"result":{...}}                             (Signature)
//	plugin → {"id":4,"error":"why it can't"}
//	brig   → {"id":5,"method":"cancel"}                          (no answer: brig gave up on call 5)
//
// brig logs what a plugin writes to its stderr, and refuses a request that a plugin fails on.
// A plugin has brig's environment, where it finds its credentials and settings, and ends when its stdin does.
package plugin

import (
	"encoding/json"
	"net/http"

	"github.com/lachaloupe/brig/api/decide"
)

// Version is the protocol's version.
const Version = 1

// Methods of calls.
const (
	MethodHello    = "hello"
	MethodClassify = "classify"
	MethodSign     = "sign"
	MethodCancel   = "cancel"
)

// Call is a call of brig's.
type Call struct {
	ID     uint64          `json:"id"`
	Method string          `json:"method"`
	Params json.RawMessage `json:"params,omitempty"`
}

// Reply is a plugin's answer to a Call.
type Reply struct {
	ID     uint64          `json:"id"`
	Result json.RawMessage `json:"result,omitempty"`
	Error  string          `json:"error,omitempty"`
}

// Hello is brig's first call.
type Hello struct {
	Version int `json:"version"`
}

// Info is what a plugin says of itself.
type Info struct {
	// Version is the protocol's that the plugin speaks: brig refuses another.
	Version int    `json:"version"`
	Name    string `json:"name"`
	// Hosts are the hosts the plugin is about: names, *.name for the names under it, or * for any.
	Hosts []string `json:"hosts"`
	// Sign says the plugin signs the requests to its hosts.
	Sign bool `json:"sign,omitempty"`
	// SSH says the plugin knows SSH commands too, not only HTTP requests.
	SSH bool `json:"ssh,omitempty"`
	// Env are variables for the sandbox, NAME=VALUE, such as placeholder credentials for its tools.
	Env []string `json:"env,omitempty"`
}

// Request is an HTTP request, without its body.
type Request struct {
	Method string      `json:"method"`
	URL    string      `json:"url"`
	Header http.Header `json:"header"`
}

// Classify asks what an HTTP request, or an SSH command, shell or subsystem, is.
type Classify struct {
	Host string        `json:"host"`
	Port uint16        `json:"port"`
	HTTP *Request      `json:"http,omitempty"`
	SSH  *decide.SSHOp `json:"ssh,omitempty"`
	// Body is the start of the request's body, or of the command's input, as far as the plugin asked for it: nothing at first.
	Body []byte `json:"body,omitempty"`
	// EOF says Body is all of it.
	EOF bool `json:"eof,omitempty"`
}

// Classification is what a request is: the fields of decide.APIOp that a plugin tells.
type Classification struct {
	Service  string `json:"service,omitempty"`
	Region   string `json:"region,omitempty"`
	Action   string `json:"action,omitempty"`
	Resource string `json:"resource,omitempty"`
	Data     any    `json:"data,omitempty"`
	// More asks for more of the body: brig asks again with it, and refuses the request if there is no more, or over 1 MiB.
	// An SSH command's input only comes once it runs: brig asks the decider about what the plugin says at first, and, before the server gets any input, about what it says once it has enough.
	More bool `json:"more,omitempty"`
	// NoSign says the plugin doesn't sign this request, though it signs those to its host.
	NoSign bool `json:"no_sign,omitempty"`
}

// Sign asks to sign a request, as it goes to the server.
type Sign struct {
	Request Request `json:"request"`
	// API is what the decider saw of the request.
	API *decide.APIOp `json:"api"`
	// BodySHA256 is the SHA-256 of the request's body, in hex, if the plugin asked for it.
	BodySHA256 string `json:"body_sha256,omitempty"`
}

// Signature is how to sign a request.
type Signature struct {
	// Header has the headers to set, instead of the request's.
	Header http.Header `json:"header,omitempty"`
	// Del are the headers to remove.
	Del []string `json:"del,omitempty"`
	// NeedBodySHA256 asks for Sign.BodySHA256, instead: brig asks again with it.
	NeedBodySHA256 bool `json:"need_body_sha256,omitempty"`
}
