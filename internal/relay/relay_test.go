package relay

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/WarrDoge/OctOps/internal/machine"
	"github.com/WarrDoge/OctOps/internal/proto"
)

// fakeDocker answers only after the client stopped sending. `docker run`
// without a terminal behaves like that client, so this catches a relay that
// drops the connection on a half-close.
func fakeDocker(t *testing.T, name string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "docker.sock")
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				in, _ := io.ReadAll(c)
				_, _ = c.Write(append([]byte(name+":"), in...))
			}()
		}
	}()
	return path
}

func listen(t *testing.T) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	return ln
}

// dockerCall does what a Docker client does: connect with the client
// certificate, send, half-close, read the answer.
func dockerCall(access proto.Token, cert tls.Certificate) (string, error) {
	cfg := proto.TLSConfig(access)
	cfg.Certificates = []tls.Certificate{cert}
	c, err := tls.Dial("tcp", access.Relay, cfg)
	if err != nil {
		return "", err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Write([]byte("hello")); err != nil {
		return "", err
	}
	if err := c.CloseWrite(); err != nil {
		return "", err
	}
	out, err := io.ReadAll(c)
	return string(out), err
}

func TestRelayEndToEnd(t *testing.T) {
	dir := t.TempDir()
	relayLn, machineLn := listen(t), listen(t)
	port := relayLn.Addr().(*net.TCPAddr).Port
	if err := Init(dir, "127.0.0.1", "10.99.0.0/24", port, 51820); err != nil {
		t.Fatal(err)
	}
	synced := 0
	srv := &Server{
		Store:  Store{dir},
		Docker: fakeDocker(t, "hub"),
		Dial:   func(string) (net.Conn, error) { return net.Dial("tcp", machineLn.Addr().String()) },
		Seen:   func() (map[string]time.Time, error) { return nil, nil },
		Sync:   func(*State) error { synced++; return nil },
	}
	go func() { _ = srv.Serve(relayLn) }()

	text, err := TokenAdd(dir, "tester")
	if err != nil {
		t.Fatal(err)
	}
	access, err := proto.ParseToken(text, proto.KindAccess)
	if err != nil {
		t.Fatal(err)
	}

	// A machine joins with a join token, and the token works only once.
	var inv proto.InviteResponse
	if err := proto.Call(access, "/v1/invite", proto.InviteRequest{Machine: "vm1"}, &inv); err != nil {
		t.Fatal(err)
	}
	join, err := proto.ParseToken(inv.Token, proto.KindJoin)
	if err != nil {
		t.Fatal(err)
	}
	wgKey, _ := wgtypes.GeneratePrivateKey()
	req := proto.JoinRequest{PublicKey: wgKey.PublicKey().String()}
	var joined proto.JoinResponse
	if err := proto.Call(join, "/v1/join", req, &joined); err != nil {
		t.Fatal(err)
	}
	if joined.Address != "10.99.0.2/24" || joined.RelayIP != "10.99.0.1" || synced != 1 {
		t.Fatalf("join gave %+v, synced %d times", joined, synced)
	}
	if err := proto.Call(join, "/v1/join", req, &joined); err == nil || !strings.Contains(err.Error(), "used") {
		t.Fatalf("second use of a join token: %v", err)
	}
	go func() { _ = machine.Serve(machineLn, "127.0.0.1", joined.Secret, fakeDocker(t, "vm1")) }()

	// The CLI gets one client certificate per machine.
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	pub, _ := x509.MarshalPKIXPublicKey(&key.PublicKey)
	var certs proto.CertsResponse
	if err := proto.Call(access, "/v1/certs", proto.CertsRequest{PublicKey: pub}, &certs); err != nil {
		t.Fatal(err)
	}
	if len(certs.Machines) != 1 || certs.Machines[0].Name != "vm1" || certs.Machines[0].IP != "10.99.0.2" {
		t.Fatalf("machines: %+v", certs.Machines)
	}
	block, _ := pem.Decode(certs.Machines[0].Cert)
	cert := tls.Certificate{Certificate: [][]byte{block.Bytes}, PrivateKey: key}

	// Docker traffic reaches the machine's socket, and the answer comes back
	// after the client's half-close.
	if out, err := dockerCall(access, cert); err != nil || out != "vm1:hello" {
		t.Fatalf("relay: %q, %v", out, err)
	}

	// The relay's own Docker is reachable only between Self and MachineRm.
	if err := Self(dir, "vm1"); err == nil {
		t.Fatal("the relay took the name of a machine")
	}
	if err := Self(dir, "hub"); err != nil {
		t.Fatal(err)
	}
	if err := proto.Call(access, "/v1/invite", proto.InviteRequest{Machine: "hub"}, &inv); err == nil {
		t.Fatal("an invite for the relay's own name was accepted")
	}
	if err := proto.Call(access, "/v1/certs", proto.CertsRequest{PublicKey: pub}, &certs); err != nil {
		t.Fatal(err)
	}
	if len(certs.Machines) != 2 || certs.Machines[0].Name != "hub" || certs.Machines[0].IP != "10.99.0.1" {
		t.Fatalf("machines: %+v", certs.Machines)
	}
	block, _ = pem.Decode(certs.Machines[0].Cert)
	hub := tls.Certificate{Certificate: [][]byte{block.Bytes}, PrivateKey: key}
	if out, err := dockerCall(access, hub); err != nil || out != "hub:hello" {
		t.Fatalf("the relay's own Docker: %q, %v", out, err)
	}
	if err := MachineRm(dir, "hub"); err != nil {
		t.Fatal(err)
	}
	if out, _ := dockerCall(access, hub); out != "" {
		t.Fatalf("the relay's own Docker stayed open: %q", out)
	}

	// A token for the wrong relay CA does not connect.
	wrong := access
	wrong.CA = strings.Repeat("0", 64)
	if err := proto.Call(wrong, "/v1/certs", proto.CertsRequest{PublicKey: pub}, &certs); err == nil {
		t.Fatal("a wrong CA fingerprint was accepted")
	}
	// A wrong secret gets nothing.
	bad := access
	bad.Secret = "guess"
	if err := proto.Call(bad, "/v1/certs", proto.CertsRequest{PublicKey: pub}, &certs); err == nil {
		t.Fatal("a wrong token secret was accepted")
	}

	// Removing the token ends access at once, also for an issued certificate,
	// and a new token with the same name does not revive it.
	if err := TokenRm(dir, "tester"); err != nil {
		t.Fatal(err)
	}
	if _, err := TokenAdd(dir, "tester"); err != nil {
		t.Fatal(err)
	}
	if out, _ := dockerCall(access, cert); out != "" {
		t.Fatalf("a removed token still reached the machine: %q", out)
	}
}

func TestFreeIP(t *testing.T) {
	st := &State{Subnet: "10.99.0.0/30", Machines: map[string]*Machine{}}
	ip, err := st.freeIP()
	if err != nil || ip != "10.99.0.2" {
		t.Fatalf("first address: %q, %v", ip, err)
	}
	st.Machines["a"] = &Machine{IP: ip}
	if ip, err := st.freeIP(); err == nil {
		t.Fatalf("a /30 has one machine address, got a second: %q", ip)
	}
}

// fakeEchoDocker keeps a connection open and echoes each chunk back, like an
// HTTP/1.1 keep-alive connection to the Docker daemon.
func fakeEchoDocker(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "echo.sock")
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}()
		}
	}()
	return path
}

func dialRelayed(t *testing.T, access proto.Token, cert tls.Certificate) *tls.Conn {
	t.Helper()
	cfg := proto.TLSConfig(access)
	cfg.Certificates = []tls.Certificate{cert}
	c, err := tls.Dial("tcp", access.Relay, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

func assertEcho(t *testing.T, c net.Conn, msg string) {
	t.Helper()
	_ = c.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := c.Write([]byte(msg)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, len(msg))
	if _, err := io.ReadFull(c, buf); err != nil {
		t.Fatal(err)
	}
	if string(buf) != msg {
		t.Fatalf("echo: got %q, want %q", buf, msg)
	}
}

func assertClosed(t *testing.T, c net.Conn) {
	t.Helper()
	_ = c.SetDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 1)
	if n, err := c.Read(buf); err == nil {
		t.Fatalf("expected closed connection, read %d byte(s)", n)
	}
}

func TestRevocationClosesOpenConnectionsAndInvites(t *testing.T) {
	dir := t.TempDir()
	relayLn, machineLn := listen(t), listen(t)
	port := relayLn.Addr().(*net.TCPAddr).Port
	if err := Init(dir, "127.0.0.1", "10.99.0.0/24", port, 51820); err != nil {
		t.Fatal(err)
	}
	srv := &Server{
		Store:         Store{dir},
		Docker:        fakeEchoDocker(t),
		Dial:          func(string) (net.Conn, error) { return net.Dial("tcp", machineLn.Addr().String()) },
		Seen:          func() (map[string]time.Time, error) { return nil, nil },
		Sync:          func(*State) error { return nil },
		pruneInterval: 20 * time.Millisecond,
	}
	go func() { _ = srv.Serve(relayLn) }()

	text, err := TokenAdd(dir, "tester")
	if err != nil {
		t.Fatal(err)
	}
	access, err := proto.ParseToken(text, proto.KindAccess)
	if err != nil {
		t.Fatal(err)
	}

	// Join vm1 and also expose the relay's own Docker as hub.
	var inv proto.InviteResponse
	if err := proto.Call(access, "/v1/invite", proto.InviteRequest{Machine: "vm1"}, &inv); err != nil {
		t.Fatal(err)
	}
	joinTok, err := proto.ParseToken(inv.Token, proto.KindJoin)
	if err != nil {
		t.Fatal(err)
	}
	wgKey, _ := wgtypes.GeneratePrivateKey()
	var joined proto.JoinResponse
	if err := proto.Call(joinTok, "/v1/join", proto.JoinRequest{PublicKey: wgKey.PublicKey().String()}, &joined); err != nil {
		t.Fatal(err)
	}
	go func() { _ = machine.Serve(machineLn, "127.0.0.1", joined.Secret, fakeEchoDocker(t)) }()
	if err := Self(dir, "hub"); err != nil {
		t.Fatal(err)
	}

	// Create a second invite that will stay unused until the access token is removed.
	var pendingInv proto.InviteResponse
	if err := proto.Call(access, "/v1/invite", proto.InviteRequest{Machine: "vm2"}, &pendingInv); err != nil {
		t.Fatal(err)
	}
	pendingJoin, err := proto.ParseToken(pendingInv.Token, proto.KindJoin)
	if err != nil {
		t.Fatal(err)
	}

	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	pub, _ := x509.MarshalPKIXPublicKey(&key.PublicKey)
	var certs proto.CertsResponse
	if err := proto.Call(access, "/v1/certs", proto.CertsRequest{PublicKey: pub}, &certs); err != nil {
		t.Fatal(err)
	}
	certByName := map[string]tls.Certificate{}
	for _, m := range certs.Machines {
		block, _ := pem.Decode(m.Cert)
		certByName[m.Name] = tls.Certificate{Certificate: [][]byte{block.Bytes}, PrivateKey: key}
	}

	hubConn := dialRelayed(t, access, certByName["hub"])
	vm1Conn := dialRelayed(t, access, certByName["vm1"])
	assertEcho(t, hubConn, "ping-hub")
	assertEcho(t, vm1Conn, "ping-vm1")

	// Turning off the relay's own machine cuts its open connection, leaving vm1 up.
	if err := MachineRm(dir, "hub"); err != nil {
		t.Fatal(err)
	}
	assertClosed(t, hubConn)
	assertEcho(t, vm1Conn, "still-open")

	// Removing the access token cuts open connections and invalidates its pending invite.
	if err := TokenRm(dir, "tester"); err != nil {
		t.Fatal(err)
	}
	assertClosed(t, vm1Conn)
	wgKey2, _ := wgtypes.GeneratePrivateKey()
	if err := proto.Call(pendingJoin, "/v1/join", proto.JoinRequest{PublicKey: wgKey2.PublicKey().String()}, &joined); err == nil {
		t.Fatal("invite created by a removed token was still accepted")
	}
}

type flakyListener struct {
	net.Listener
	failed atomic.Bool
}

func (l *flakyListener) Accept() (net.Conn, error) {
	if l.failed.CompareAndSwap(false, true) {
		return nil, syscall.EMFILE
	}
	return l.Listener.Accept()
}

func TestServeRetriesTemporaryAcceptError(t *testing.T) {
	dir := t.TempDir()
	rawLn := listen(t)
	ln := &flakyListener{Listener: rawLn}
	port := rawLn.Addr().(*net.TCPAddr).Port
	if err := Init(dir, "127.0.0.1", "10.99.0.0/24", port, 51820); err != nil {
		t.Fatal(err)
	}
	srv := &Server{
		Store: Store{dir},
		Seen:  func() (map[string]time.Time, error) { return nil, nil },
		Sync:  func(*State) error { return nil },
	}
	serveErr := make(chan error, 1)
	go func() { serveErr <- srv.Serve(ln) }()

	text, err := TokenAdd(dir, "tester")
	if err != nil {
		t.Fatal(err)
	}
	access, err := proto.ParseToken(text, proto.KindAccess)
	if err != nil {
		t.Fatal(err)
	}
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	pub, _ := x509.MarshalPKIXPublicKey(&key.PublicKey)
	var certs proto.CertsResponse
	if err := proto.Call(access, "/v1/certs", proto.CertsRequest{PublicKey: pub}, &certs); err != nil {
		t.Fatalf("API call after transient accept error: %v", err)
	}
	_ = rawLn.Close()
	if err := <-serveErr; !errors.Is(err, net.ErrClosed) {
		t.Fatalf("Serve returned %v, want net.ErrClosed", err)
	}
}
