// Package machine is the OctOps client on a machine: it joins the relay over
// WireGuard and offers the local Docker socket to the relay only.
package machine

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/WarrDoge/OctOps/internal/host"
	"github.com/WarrDoge/OctOps/internal/proto"
)

// Config is what a machine keeps after it joined.
type Config struct {
	Name       string `json:"name"`
	PrivateKey string `json:"private_key"`
	proto.JoinResponse
}

func configFile(dir string) string { return filepath.Join(dir, "machine.json") }

// Join uses a join token once: it creates this machine's WireGuard key, sends
// the public half to the relay and stores the answer. The private key never
// leaves the machine.
func Join(token, dir string, service bool) error {
	t, err := proto.ParseToken(token, proto.KindJoin)
	if err != nil {
		return err
	}
	if err := host.CheckDocker(); err != nil {
		return err
	}
	key, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		return err
	}
	cfg := Config{Name: t.Name, PrivateKey: key.String()}
	if err := proto.Call(t, "/v1/join", proto.JoinRequest{PublicKey: key.PublicKey().String()}, &cfg.JoinResponse); err != nil {
		return err
	}
	b, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := os.WriteFile(configFile(dir), b, 0o600); err != nil {
		return err
	}
	fmt.Printf("joined as %s with private address %s\n", cfg.Name, cfg.Address)
	if !service {
		fmt.Println("start the client with: oct machine")
		return nil
	}
	return host.InstallService("oct", "machine")
}

// Run brings WireGuard up and serves the Docker socket until an error.
func Run(dir string) error {
	b, err := os.ReadFile(configFile(dir))
	if err != nil {
		return fmt.Errorf("this machine has not joined a relay: %w", err)
	}
	var cfg Config
	if err := json.Unmarshal(b, &cfg); err != nil {
		return err
	}
	key, err := wgtypes.ParseKey(cfg.PrivateKey)
	if err != nil {
		return err
	}
	relayKey, err := wgtypes.ParseKey(cfg.RelayKey)
	if err != nil {
		return err
	}
	ip, subnet, err := net.ParseCIDR(cfg.Address)
	if err != nil {
		return err
	}
	// The address comes first and needs no network. Docker may start
	// containers that publish ports on it before the relay's name resolves.
	if err := host.WireGuardUp(cfg.Address, wgtypes.Config{PrivateKey: &key}); err != nil {
		return err
	}
	endpoint, err := net.ResolveUDPAddr("udp", cfg.Endpoint)
	if err != nil {
		return err
	}
	// Machines sit behind NAT, so they keep the path to the relay open.
	keepalive := 25 * time.Second
	err = host.Configure(wgtypes.Config{
		ReplacePeers: true,
		Peers: []wgtypes.PeerConfig{{
			PublicKey: relayKey, Endpoint: endpoint, PersistentKeepaliveInterval: &keepalive,
			ReplaceAllowedIPs: true, AllowedIPs: []net.IPNet{*subnet},
		}},
	})
	if err != nil {
		return err
	}
	go followEndpoint(cfg.Endpoint, relayKey)
	ln, err := net.Listen("tcp", net.JoinHostPort(ip.String(), strconv.Itoa(proto.MachinePort)))
	if err != nil {
		return err
	}
	log.Printf("machine %s: private address %s, relay %s", cfg.Name, cfg.Address, cfg.Endpoint)
	host.ServiceReady("oct", "machine")
	return Serve(ln, cfg.RelayIP, cfg.Secret, host.DockerSocket)
}

// followEndpoint resolves the relay's name again when the tunnel is silent.
// The kernel resolves a name only once, so a relay that got a new address
// behind the same DNS name would otherwise stay lost.
func followEndpoint(endpoint string, relayKey wgtypes.Key) {
	for range time.Tick(30 * time.Second) {
		seen, err := host.Handshakes()
		if err != nil || time.Since(seen[relayKey.String()]) < 3*time.Minute {
			continue
		}
		addr, err := net.ResolveUDPAddr("udp", endpoint)
		if err != nil {
			continue
		}
		err = host.Configure(wgtypes.Config{Peers: []wgtypes.PeerConfig{{PublicKey: relayKey, UpdateOnly: true, Endpoint: addr}}})
		if err != nil {
			log.Print(err)
		}
	}
}

// Serve copies each connection from the relay to the Docker socket. It accepts
// a connection only from the relay's private address and only after the
// relay sent this machine's secret as the first line.
func Serve(ln net.Listener, relayIP, secret, socket string) error {
	for {
		c, err := ln.Accept()
		if err != nil {
			return err
		}
		go func() {
			defer c.Close()
			if from, _, _ := net.SplitHostPort(c.RemoteAddr().String()); from != relayIP {
				log.Printf("refused a connection from %s: only the relay may connect", from)
				return
			}
			_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
			line, err := readLine(c, 128)
			if err != nil || subtle.ConstantTimeCompare(line, []byte(secret)) != 1 {
				log.Printf("refused a connection from %s: wrong secret", relayIP)
				return
			}
			_ = c.SetReadDeadline(time.Time{})
			docker, err := net.Dial("unix", socket)
			if err != nil {
				log.Printf("cannot reach Docker: %v", err)
				return
			}
			defer docker.Close()
			proto.Pipe(c, docker)
		}()
	}
}

// readLine reads up to a newline one byte at a time, so that it takes nothing
// from the Docker traffic that follows.
func readLine(c net.Conn, limit int) ([]byte, error) {
	var line []byte
	b := make([]byte, 1)
	for len(line) <= limit {
		if _, err := c.Read(b); err != nil {
			return nil, err
		}
		if b[0] == '\n' {
			return line, nil
		}
		line = append(line, b[0])
	}
	return nil, errors.New("line too long")
}
