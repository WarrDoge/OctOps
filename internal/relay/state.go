// Package relay is the OctOps relay: the WireGuard server, the certificate
// authority, and the byte relay between a Docker client and a machine.
package relay

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/WarrDoge/OctOps/internal/rules"
)

// State is everything the relay stores. It holds nothing about workloads.
type State struct {
	Addr     string                  `json:"addr"` // public host name or IP address
	Port     int                     `json:"port"` // TCP: API and Docker connections
	WGPort   int                     `json:"wg_port"`
	Subnet   string                  `json:"subnet"`
	WGKey    string                  `json:"wg_key"`
	CACert   []byte                  `json:"ca_cert"`
	CAKey    []byte                  `json:"ca_key"`
	Cert     []byte                  `json:"cert"`
	Key      []byte                  `json:"key"`
	Machines map[string]*Machine     `json:"machines"`
	Tokens   map[string]*AccessToken `json:"tokens"`
	Invites  map[string]*Invite      `json:"invites"` // by machine name
	// Self is the machine name under which the relay offers its own Docker.
	// Empty means the relay runs no containers.
	Self string `json:"self,omitempty"`
}

type Machine struct {
	IP        string    `json:"ip"`
	PublicKey string    `json:"public_key"`
	Secret    string    `json:"secret"`
	Joined    time.Time `json:"joined"`
}

// AccessToken stores only a hash. ID ties client certificates to this token,
// so a removed token stays dead when a new one gets the same name.
type AccessToken struct {
	ID   string `json:"id"`
	Hash string `json:"hash"`
}

type Invite struct {
	Hash    string    `json:"hash"`
	TokenID string    `json:"token_id,omitempty"`
	Expires time.Time `json:"expires"`
}

// Store keeps the state in one JSON file. The relay and the `oct relay`
// subcommands are separate processes, so every read comes from the file and
// every change holds a file lock.
type Store struct{ Dir string }

func (s Store) file() string { return filepath.Join(s.Dir, "state.json") }

func (s Store) Load() (*State, error) {
	b, err := os.ReadFile(s.file())
	if errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("no relay in %s: run `oct relay init` first", s.Dir)
	}
	if err != nil {
		return nil, err
	}
	st := &State{}
	return st, json.Unmarshal(b, st)
}

func (s Store) save(st *State) error {
	b, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	tmp := s.file() + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(b); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, s.file()); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	dir, err := os.Open(s.Dir)
	if err != nil {
		return err
	}
	if err := dir.Sync(); err != nil {
		_ = dir.Close()
		return err
	}
	return dir.Close()
}

func (s Store) Update(change func(*State) error) error {
	lock, err := os.OpenFile(filepath.Join(s.Dir, "lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX); err != nil {
		return err
	}
	st, err := s.Load()
	if err != nil {
		return err
	}
	if err := change(st); err != nil {
		return err
	}
	return s.save(st)
}

func randomHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b) // never fails on Go 1.24 and later
	return hex.EncodeToString(b)
}

func hash(secret string) string {
	sum := sha256.Sum256([]byte(secret))
	return hex.EncodeToString(sum[:])
}

func sameHash(secret, want string) bool {
	return subtle.ConstantTimeCompare([]byte(hash(secret)), []byte(want)) == 1
}

func (st *State) hasTokenID(id string) bool {
	for _, t := range st.Tokens {
		if t.ID == id {
			return true
		}
	}
	return false
}

// relayIP is the first address of the subnet.
func (st *State) relayIP() (netip.Addr, netip.Prefix, error) {
	p, err := netip.ParsePrefix(st.Subnet)
	if err != nil {
		return netip.Addr{}, p, err
	}
	return p.Masked().Addr().Next(), p, nil
}

// freeIP returns the lowest address that no machine uses. rules.FreeHost
// makes the choice, and that choice is proven; this function only converts
// between addresses and offsets in the subnet.
func (st *State) freeIP() (string, error) {
	prefix, err := netip.ParsePrefix(st.Subnet)
	if err != nil {
		return "", err
	}
	number := func(a netip.Addr) int {
		b := a.As4()
		return int(binary.BigEndian.Uint32(b[:]))
	}
	base := number(prefix.Masked().Addr())
	used := map[int]bool{}
	for _, m := range st.Machines {
		if a, err := netip.ParseAddr(m.IP); err == nil && a.Is4() {
			used[number(a)-base] = true
		}
	}
	host, ok := rules.FreeHost(1<<(32-prefix.Bits()), used) // Init allows at most a /30, so the size is 4 or more
	if !ok {
		return "", fmt.Errorf("the subnet %s is full", st.Subnet)
	}
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], uint32(base+host)) //nolint:gosec // base+host is inside the IPv4 subnet
	return netip.AddrFrom4(b).String(), nil
}
