// Package proto holds what the relay, the machine client and the CLI share:
// the token format, the relay API types, and the connection helpers.
package proto

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/WarrDoge/OctOps/internal/rules"
)

// MachinePort is the TCP port on a machine's private address where the client
// offers the Docker socket to the relay.
const MachinePort = 9523

const (
	KindAccess = "access"
	KindJoin   = "join"
)

// Token is everything a computer needs to find and trust the relay.
type Token struct {
	Kind   string `json:"k"`
	Relay  string `json:"r"` // host:port of the relay's TCP port
	CA     string `json:"f"` // SHA-256 of the relay's CA certificate
	Name   string `json:"n"` // token name (access) or machine name (join)
	Secret string `json:"s"`
}

const tokenPrefix = "oct_"

func (t Token) String() string {
	b, _ := json.Marshal(t) // a struct of strings always marshals
	return tokenPrefix + base64.RawURLEncoding.EncodeToString(b)
}

func ParseToken(s, kind string) (Token, error) {
	var t Token
	raw, ok := strings.CutPrefix(strings.TrimSpace(s), tokenPrefix)
	if !ok {
		return t, errors.New("not an oct token")
	}
	b, err := base64.RawURLEncoding.DecodeString(raw)
	if err != nil {
		return t, fmt.Errorf("damaged token: %w", err)
	}
	if err := json.Unmarshal(b, &t); err != nil {
		return t, fmt.Errorf("damaged token: %w", err)
	}
	if t.Kind != kind {
		return t, fmt.Errorf("this is a %s token, but a %s token is needed", t.Kind, kind)
	}
	return t, nil
}

var reserved = map[string]bool{
	"default": true, "relay": true, "invite": true, "join": true, "machine": true,
	"login": true, "ls": true, "skill": true, "version": true, "help": true,
}

// ValidName checks a machine or token name. A machine name is also a Docker
// context name and an oct argument, so it must not collide with either.
func ValidName(s string) error {
	if !rules.ValidName(s) {
		return fmt.Errorf("name %q: use a lowercase letter, then up to 31 lowercase letters, digits or dashes", s)
	}
	if reserved[s] {
		return fmt.Errorf("name %q is reserved", s)
	}
	return nil
}

func Fingerprint(certDER []byte) string {
	sum := sha256.Sum256(certDER)
	return hex.EncodeToString(sum[:])
}

// TLSConfig trusts exactly the CA whose fingerprint is in the token.
func TLSConfig(t Token) *tls.Config {
	host, _, _ := net.SplitHostPort(t.Relay)
	return &tls.Config{
		MinVersion:         tls.VersionTLS13,
		InsecureSkipVerify: true, //nolint:gosec // VerifyConnection below checks the chain against the pinned CA
		// VerifyConnection also runs on a resumed session; VerifyPeerCertificate does not.
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return errors.New("the relay sent no certificate")
			}
			roots := x509.NewCertPool()
			for _, c := range cs.PeerCertificates {
				if Fingerprint(c.Raw) == t.CA {
					roots.AddCert(c)
				}
			}
			_, err := cs.PeerCertificates[0].Verify(x509.VerifyOptions{Roots: roots, DNSName: host})
			return err
		},
	}
}

// Call posts one JSON request to the relay API, authenticated by the token.
func Call(t Token, path string, in, out any) error {
	body, err := json.Marshal(in)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+t.Relay+path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+t.Name+":"+t.Secret)
	tr := &http.Transport{TLSClientConfig: TLSConfig(t)}
	defer tr.CloseIdleConnections()
	resp, err := (&http.Client{Transport: tr}).Do(req)
	if err != nil {
		return fmt.Errorf("cannot reach the relay at %s: %w", t.Relay, err)
	}
	defer resp.Body.Close()
	reply, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("relay: %s", strings.TrimSpace(string(reply)))
	}
	return json.Unmarshal(reply, out)
}

// Pipe copies bytes both ways until the backend ends. When the client only
// stops sending, Pipe passes that on as a half-close and keeps the other
// direction open: `docker run` and `docker exec` without a terminal half-close
// at once and then wait for the output.
func Pipe(client, backend net.Conn) {
	go func() {
		_, err := io.Copy(backend, client)
		if hc, ok := backend.(interface{ CloseWrite() error }); ok && err == nil {
			_ = hc.CloseWrite()
			return
		}
		_ = backend.Close()
	}()
	_, _ = io.Copy(client, backend)
}

// Relay API. Every request is a POST with a JSON body.

type CertsRequest struct {
	PublicKey []byte `json:"public_key"` // PKIX, DER
}

type Machine struct {
	Name string    `json:"name"`
	IP   string    `json:"ip"`
	Seen time.Time `json:"seen"` // last WireGuard handshake; zero when never
	Cert []byte    `json:"cert"` // PEM client certificate for this machine
}

type CertsResponse struct {
	CA       []byte    `json:"ca"` // PEM
	Machines []Machine `json:"machines"`
}

type InviteRequest struct {
	Machine string `json:"machine"`
}

type InviteResponse struct {
	Token string `json:"token"`
}

type JoinRequest struct {
	PublicKey string `json:"public_key"` // WireGuard, base64
}

type JoinResponse struct {
	Address  string `json:"address"`   // this machine's private address with prefix, e.g. 10.99.0.2/24
	RelayIP  string `json:"relay_ip"`  // the relay's private address
	RelayKey string `json:"relay_key"` // the relay's WireGuard public key
	Endpoint string `json:"endpoint"`  // host:port of the relay's WireGuard port
	Secret   string `json:"secret"`    // the relay sends this before each Docker connection
}
