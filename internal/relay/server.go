package relay

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/WarrDoge/OctOps/internal/host"
	"github.com/WarrDoge/OctOps/internal/proto"
)

const inviteLifetime = time.Hour

// Server serves the relay's one TCP port. A connection that shows a client
// certificate is a Docker connection and is copied to a machine. A connection
// without one talks to the small JSON API. The three functions reach the
// WireGuard side; tests replace them.
type Server struct {
	Store         Store
	Docker        string // this host's Docker socket, for the relay's own machine
	Dial          func(ip string) (net.Conn, error)
	Seen          func() (map[string]time.Time, error)
	Sync          func(*State) error
	pruneInterval time.Duration // tests shorten this; zero defaults to one second

	mu     sync.Mutex
	closed bool
	active map[*activeConn]struct{}
}

type activeConn struct {
	token   string
	tokenID string
	machine string
	secret  string // empty for the relay's own machine
	isSelf  bool
	client  net.Conn
	back    net.Conn
}

func (ac *activeConn) allowed(st *State) bool {
	if t := st.Tokens[ac.token]; t == nil || t.ID != ac.tokenID {
		return false
	}
	if ac.isSelf {
		return st.Self == ac.machine
	}
	m := st.Machines[ac.machine]
	return m != nil && m.Secret == ac.secret
}

func (s *Server) track(ac *activeConn) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return false
	}
	if s.active == nil {
		s.active = map[*activeConn]struct{}{}
	}
	s.active[ac] = struct{}{}
	return true
}

func (s *Server) untrack(ac *activeConn) {
	s.mu.Lock()
	delete(s.active, ac)
	s.mu.Unlock()
}

func (s *Server) hasActive() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.active) > 0
}

func (s *Server) prune(st *State) {
	var drop []*activeConn
	s.mu.Lock()
	for ac := range s.active {
		if !ac.allowed(st) {
			delete(s.active, ac)
			drop = append(drop, ac)
		}
	}
	s.mu.Unlock()
	for _, ac := range drop {
		log.Printf("disconnect: token %q from machine %q", ac.token, ac.machine)
		_ = ac.client.Close()
		_ = ac.back.Close()
	}
}

func (s *Server) closeActive() {
	var drop []*activeConn
	s.mu.Lock()
	s.closed = true
	for ac := range s.active {
		delete(s.active, ac)
		drop = append(drop, ac)
	}
	s.mu.Unlock()
	for _, ac := range drop {
		_ = ac.client.Close()
		_ = ac.back.Close()
	}
}

func (s *Server) watchActive(done <-chan struct{}) {
	interval := s.pruneInterval
	if interval <= 0 {
		interval = time.Second
	}
	tick := time.NewTicker(interval)
	defer tick.Stop()
	for {
		select {
		case <-done:
			return
		case <-tick.C:
			if !s.hasActive() {
				continue
			}
			st, err := s.Store.Load()
			if err != nil {
				log.Print(err)
				continue
			}
			s.prune(st)
		}
	}
}

func isTemporaryAcceptError(err error) bool {
	if errors.Is(err, net.ErrClosed) {
		return false
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return true
	}
	return errors.Is(err, syscall.EMFILE) ||
		errors.Is(err, syscall.ENFILE) ||
		errors.Is(err, syscall.ECONNABORTED) ||
		errors.Is(err, syscall.EAGAIN) ||
		errors.Is(err, syscall.EINTR) ||
		errors.Is(err, syscall.ENOBUFS) ||
		errors.Is(err, syscall.ENOMEM)
}

// Run starts WireGuard and serves until an error.
func Run(dir string) error {
	store := Store{dir}
	st, err := store.Load()
	if err != nil {
		return err
	}
	key, err := wgtypes.ParseKey(st.WGKey)
	if err != nil {
		return err
	}
	relayIP, prefix, err := st.relayIP()
	if err != nil {
		return err
	}
	address := fmt.Sprintf("%s/%d", relayIP, prefix.Bits())
	if err := host.WireGuardUp(address, wgtypes.Config{PrivateKey: &key, ListenPort: &st.WGPort}); err != nil {
		return err
	}
	// Machines talk to each other through this host.
	if err := os.WriteFile("/proc/sys/net/ipv4/ip_forward", []byte("1"), 0o644); err != nil { //nolint:gosec // a kernel setting, not a file
		return err
	}
	if err := host.AllowForward(); err != nil {
		log.Printf("machines may not reach each other through this host: %v", err)
	}
	if err := syncPeers(st); err != nil {
		return err
	}
	// `oct relay rm` changes the state from another process.
	go func() {
		for range time.Tick(10 * time.Second) {
			if st, err := store.Load(); err != nil {
				log.Print(err)
			} else if err := syncPeers(st); err != nil {
				log.Print(err)
			}
		}
	}()
	ln, err := net.Listen("tcp", fmt.Sprintf(":%d", st.Port))
	if err != nil {
		return err
	}
	log.Printf("relay %s: TCP port %d, WireGuard UDP port %d, private address %s", st.Addr, st.Port, st.WGPort, address)
	host.ServiceReady("oct-relay", "relay")
	s := &Server{
		Store:  store,
		Docker: host.DockerSocket,
		Dial: func(ip string) (net.Conn, error) {
			return net.DialTimeout("tcp", net.JoinHostPort(ip, strconv.Itoa(proto.MachinePort)), 10*time.Second)
		},
		Seen: host.Handshakes,
		Sync: syncPeers,
	}
	return s.Serve(ln)
}

// syncPeers makes the WireGuard peers equal to the machines in the state.
// It never replaces a peer that stays, so live sessions survive.
func syncPeers(st *State) error {
	current, err := host.Handshakes()
	if err != nil {
		return err
	}
	var peers []wgtypes.PeerConfig
	for _, m := range st.Machines {
		key, err := wgtypes.ParseKey(m.PublicKey)
		if err != nil {
			return err
		}
		delete(current, m.PublicKey)
		peers = append(peers, wgtypes.PeerConfig{
			PublicKey: key, ReplaceAllowedIPs: true,
			AllowedIPs: []net.IPNet{{IP: net.ParseIP(m.IP), Mask: net.CIDRMask(32, 32)}},
		})
	}
	for gone := range current {
		key, err := wgtypes.ParseKey(gone)
		if err != nil {
			return err
		}
		peers = append(peers, wgtypes.PeerConfig{PublicKey: key, Remove: true})
	}
	return host.Configure(wgtypes.Config{Peers: peers})
}

func (s *Server) Serve(ln net.Listener) error {
	st, err := s.Store.Load()
	if err != nil {
		return err
	}
	// The chain includes the CA certificate, because clients pin its fingerprint.
	pair, err := tls.X509KeyPair(slices.Concat(st.Cert, st.CACert), st.Key)
	if err != nil {
		return err
	}
	clients := x509.NewCertPool()
	clients.AppendCertsFromPEM(st.CACert)
	cfg := &tls.Config{
		Certificates: []tls.Certificate{pair},
		ClientAuth:   tls.VerifyClientCertIfGiven,
		ClientCAs:    clients,
		MinVersion:   tls.VersionTLS13,
		// Docker's interactive commands upgrade the connection, which HTTP/2 cannot do.
		NextProtos: []string{"http/1.1"},
	}
	api := &chanListener{conns: make(chan net.Conn), done: make(chan struct{}), addr: ln.Addr()}
	srv := &http.Server{
		Handler:           s.routes(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	go func() { _ = srv.Serve(api) }()
	defer srv.Close()
	done := make(chan struct{})
	defer func() {
		close(done)
		s.closeActive()
	}()
	go s.watchActive(done)
	var tempDelay time.Duration
	for {
		raw, err := ln.Accept()
		if err != nil {
			if isTemporaryAcceptError(err) {
				if tempDelay == 0 {
					tempDelay = 5 * time.Millisecond
				} else {
					tempDelay = min(tempDelay*2, time.Second)
				}
				log.Printf("accept error: %v; retrying in %v", err, tempDelay)
				time.Sleep(tempDelay)
				continue
			}
			return err
		}
		tempDelay = 0
		go func() {
			c := tls.Server(raw, cfg)
			_ = c.SetDeadline(time.Now().Add(10 * time.Second))
			if err := c.Handshake(); err != nil {
				_ = c.Close()
				return
			}
			_ = c.SetDeadline(time.Time{})
			if certs := c.ConnectionState().PeerCertificates; len(certs) > 0 {
				s.relay(c, certs[0])
				return
			}
			select {
			case api.conns <- c:
			case <-api.done:
				_ = c.Close()
			}
		}()
	}
}

// relay copies one Docker connection to the machine named in the certificate.
func (s *Server) relay(c net.Conn, cert *x509.Certificate) {
	defer c.Close()
	token, machine := cert.Subject.CommonName, strings.Join(cert.Subject.Organization, "")
	st, err := s.Store.Load()
	if err != nil {
		log.Print(err)
		return
	}
	if t := st.Tokens[token]; t == nil || t.ID != cert.Subject.SerialNumber {
		log.Printf("refused: token %q was removed (machine %q, from %s)", token, machine, c.RemoteAddr())
		return
	}
	back, isSelf, secret, err := s.backend(st, machine)
	if err != nil {
		log.Printf("refused: machine %q (token %q): %v", machine, token, err)
		return
	}
	defer back.Close()
	ac := &activeConn{
		token: token, tokenID: cert.Subject.SerialNumber,
		machine: machine, secret: secret, isSelf: isSelf,
		client: c, back: back,
	}
	if !s.track(ac) {
		return
	}
	defer s.untrack(ac)
	log.Printf("connect: token %q to machine %q from %s", token, machine, c.RemoteAddr())
	proto.Pipe(c, back)
}

// backend opens the Docker connection for a machine: this host's own socket
// for the relay's own machine, and the client over WireGuard for any other.
func (s *Server) backend(st *State, machine string) (conn net.Conn, isSelf bool, secret string, err error) {
	if st.Self != "" && machine == st.Self {
		c, err := net.Dial("unix", s.Docker)
		return c, true, "", err
	}
	m := st.Machines[machine]
	if m == nil {
		return nil, false, "", errors.New("it does not exist")
	}
	back, err := s.Dial(m.IP)
	if err != nil {
		return nil, false, "", err
	}
	if _, err := fmt.Fprintln(back, m.Secret); err != nil {
		back.Close()
		return nil, false, "", err
	}
	return back, false, m.Secret, nil
}

type httpError struct {
	code int
	msg  string
}

func (e httpError) Error() string { return e.msg }

// api wraps a handler: it reads the bearer credentials and the JSON body, and
// writes the JSON reply or the error text.
func api[In any](fn func(name, secret string, in In) (any, error)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		name, secret, _ := strings.Cut(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "), ":")
		var in In
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&in); err != nil {
			http.Error(w, "bad request: "+err.Error(), http.StatusBadRequest)
			return
		}
		out, err := fn(name, secret, in)
		if err != nil {
			code := http.StatusInternalServerError
			var he httpError
			if errors.As(err, &he) {
				code = he.code
			}
			http.Error(w, err.Error(), code)
			return
		}
		_ = json.NewEncoder(w).Encode(out)
	}
}

func (s *Server) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/certs", api(s.certs))
	mux.HandleFunc("POST /v1/invite", api(s.invite))
	mux.HandleFunc("POST /v1/join", api(s.join))
	return mux
}

func (st *State) checkAccess(name, secret string) error {
	if t := st.Tokens[name]; t == nil || !sameHash(secret, t.Hash) {
		return httpError{http.StatusUnauthorized, "this access token is unknown or was removed"}
	}
	return nil
}

// certs lists the machines and signs one client certificate per machine.
func (s *Server) certs(name, secret string, in proto.CertsRequest) (any, error) {
	st, err := s.Store.Load()
	if err != nil {
		return nil, err
	}
	if err := st.checkAccess(name, secret); err != nil {
		return nil, err
	}
	pub, err := x509.ParsePKIXPublicKey(in.PublicKey)
	if err != nil {
		return nil, httpError{http.StatusBadRequest, "bad public key: " + err.Error()}
	}
	seen, err := s.Seen()
	if err != nil {
		log.Print(err)
	}
	out := proto.CertsResponse{CA: st.CACert, Machines: []proto.Machine{}}
	for machine, m := range st.Machines {
		out.Machines = append(out.Machines, proto.Machine{Name: machine, IP: m.IP, Seen: seen[m.PublicKey]})
	}
	if st.Self != "" {
		relayIP, _, err := st.relayIP()
		if err != nil {
			return nil, err
		}
		out.Machines = append(out.Machines, proto.Machine{Name: st.Self, IP: relayIP.String(), Seen: time.Now()})
	}
	for i := range out.Machines {
		m := &out.Machines[i]
		if m.Cert, err = signClient(st.CACert, st.CAKey, pub, name, st.Tokens[name].ID, m.Name); err != nil {
			return nil, err
		}
	}
	slices.SortFunc(out.Machines, func(a, b proto.Machine) int { return strings.Compare(a.Name, b.Name) })
	return out, nil
}

// invite makes a join token for one machine name. It works once.
func (s *Server) invite(name, secret string, in proto.InviteRequest) (any, error) {
	if err := proto.ValidName(in.Machine); err != nil {
		return nil, httpError{http.StatusBadRequest, err.Error()}
	}
	var out proto.InviteResponse
	err := s.Store.Update(func(st *State) error {
		if err := st.checkAccess(name, secret); err != nil {
			return err
		}
		if in.Machine == st.Self {
			return httpError{http.StatusConflict, fmt.Sprintf("%q is the relay's own machine", in.Machine)}
		}
		for machine, inv := range st.Invites {
			if time.Now().After(inv.Expires) {
				delete(st.Invites, machine)
			}
		}
		joinSecret := randomHex(24)
		st.Invites[in.Machine] = &Invite{
			Hash:    hash(joinSecret),
			TokenID: st.Tokens[name].ID,
			Expires: time.Now().Add(inviteLifetime),
		}
		out.Token = st.token(proto.KindJoin, in.Machine, joinSecret)
		return nil
	})
	return out, err
}

// join admits a machine. A machine that joins again under its old name keeps
// its address, so a replaced machine is reachable where the old one was.
func (s *Server) join(name, secret string, in proto.JoinRequest) (any, error) {
	if _, err := wgtypes.ParseKey(in.PublicKey); err != nil {
		return nil, httpError{http.StatusBadRequest, "bad WireGuard key: " + err.Error()}
	}
	var out proto.JoinResponse
	var after *State
	err := s.Store.Update(func(st *State) error {
		inv := st.Invites[name]
		if inv == nil || time.Now().After(inv.Expires) || !sameHash(secret, inv.Hash) || (inv.TokenID != "" && !st.hasTokenID(inv.TokenID)) {
			return httpError{http.StatusUnauthorized, "this join token is unknown, used or expired: run `oct invite " + name + "` again"}
		}
		delete(st.Invites, name)
		relayIP, prefix, err := st.relayIP()
		if err != nil {
			return err
		}
		ip := ""
		if old := st.Machines[name]; old != nil {
			ip = old.IP
		} else if ip, err = st.freeIP(); err != nil {
			return err
		}
		key, err := wgtypes.ParseKey(st.WGKey)
		if err != nil {
			return err
		}
		m := &Machine{IP: ip, PublicKey: in.PublicKey, Secret: randomHex(24), Joined: time.Now().UTC()}
		st.Machines[name] = m
		out = proto.JoinResponse{
			Address:  fmt.Sprintf("%s/%d", ip, prefix.Bits()),
			RelayIP:  relayIP.String(),
			RelayKey: key.PublicKey().String(),
			Endpoint: net.JoinHostPort(st.Addr, strconv.Itoa(st.WGPort)),
			Secret:   m.Secret,
		}
		after = st
		return nil
	})
	if err != nil {
		return nil, err
	}
	log.Printf("joined: machine %q at %s", name, out.Address)
	s.prune(after)
	return out, s.Sync(after)
}

// chanListener hands already accepted connections to an http.Server.
type chanListener struct {
	conns chan net.Conn
	done  chan struct{}
	addr  net.Addr
}

func (l *chanListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

func (l *chanListener) Close() error {
	select {
	case <-l.done:
	default:
		close(l.done)
	}
	return nil
}

func (l *chanListener) Addr() net.Addr { return l.addr }
