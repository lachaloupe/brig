package proxy

import (
	"crypto/ed25519"
	"crypto/rand"
	"time"

	"golang.org/x/crypto/ssh"
)

// SSHCA is a sandbox's SSH host certificate authority: the sandbox trusts it for every host, and it signs a certificate for each connection brig takes as SSH.
// Its keys exist only in brig's memory, for as long as the sandbox runs.
type SSHCA struct {
	ca, host ssh.Signer
}

// NewSSHCA makes a new SSH CA.
func NewSSHCA() (*SSHCA, error) {
	ca, err := newSigner()
	if err != nil {
		return nil, err
	}
	host, err := newSigner()
	if err != nil {
		return nil, err
	}
	return &SSHCA{ca, host}, nil
}

func newSigner() (ssh.Signer, error) {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return ssh.NewSignerFromKey(key)
}

// KnownHosts is the known_hosts line that trusts the CA for every host.
func (ca *SSHCA) KnownHosts() []byte {
	return append([]byte("@cert-authority * "), ssh.MarshalAuthorizedKey(ca.ca.PublicKey())...)
}

// signer is a host key with a certificate for host.
func (ca *SSHCA) signer(host string) (ssh.Signer, error) {
	now := time.Now()
	cert := &ssh.Certificate{
		Key:             ca.host.PublicKey(),
		CertType:        ssh.HostCert,
		KeyId:           host,
		ValidPrincipals: []string{host},
		ValidAfter:      uint64(now.Add(-time.Hour).Unix()),
		ValidBefore:     uint64(now.Add(24 * time.Hour).Unix()),
	}
	if err := cert.SignCert(rand.Reader, ca.ca); err != nil {
		return nil, err
	}
	return ssh.NewCertSigner(cert, ca.host)
}
