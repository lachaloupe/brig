package main

import (
	"fmt"
	"net"
	"os"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
	"golang.org/x/crypto/ssh/knownhosts"
)

// sshCredentials are brig's on SSH servers, and how it checks theirs.
type sshCredentials struct {
	auth     []ssh.AuthMethod
	hostKeys ssh.HostKeyCallback
	// agent is the connection to the SSH agent, if there is one.
	agent net.Conn
}

func (c sshCredentials) close() {
	if c.agent != nil {
		c.agent.Close()
	}
}

// loadSSH reads the keys and the known hosts args names, and connects to its agent.
func loadSSH(args RunArgs) (c sshCredentials, err error) {
	if c.hostKeys, err = knownhosts.New(args.SSHKnownHosts...); err != nil {
		return sshCredentials{}, fmt.Errorf("known hosts: %w", err)
	}
	var signers []ssh.Signer
	for _, path := range args.SSHKey {
		b, err := os.ReadFile(path)
		if err != nil {
			return sshCredentials{}, err
		}
		s, err := ssh.ParsePrivateKey(b)
		if err != nil {
			return sshCredentials{}, fmt.Errorf("%s: %w", path, err)
		}
		signers = append(signers, s)
	}
	keys := func() ([]ssh.Signer, error) { return signers, nil }
	if args.SSHAgent != "" {
		if c.agent, err = net.Dial("unix", args.SSHAgent); err != nil {
			return sshCredentials{}, fmt.Errorf("SSH agent: %w", err)
		}
		// A client tries each kind of authentication once: the keys and the agent's are one.
		held := agent.NewClient(c.agent)
		keys = func() ([]ssh.Signer, error) {
			more, err := held.Signers()
			return append(signers[:len(signers):len(signers)], more...), err
		}
	}
	c.auth = []ssh.AuthMethod{ssh.PublicKeysCallback(keys)}
	return c, nil
}
