package relay

import (
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"slices"
	"strconv"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/WarrDoge/OctOps/internal/proto"
)

// Init creates the relay state: its keys, its certificate authority and its
// TLS certificate for the public address.
func Init(dir, addr, subnet string, port, wgPort int) error {
	if addr == "" {
		return errors.New("give the public address of this host with --addr")
	}
	prefix, err := netip.ParsePrefix(subnet)
	if err != nil || !prefix.Addr().Is4() || prefix.Bits() > 30 {
		return fmt.Errorf("subnet %q: need an IPv4 range such as 10.99.0.0/24", subnet)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	store := Store{dir}
	if _, err := os.Stat(store.file()); err == nil {
		return fmt.Errorf("%s already holds a relay", dir)
	}
	wgKey, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		return err
	}
	caCert, caKey, err := newCA()
	if err != nil {
		return err
	}
	cert, key, err := newServerCert(caCert, caKey, addr)
	if err != nil {
		return err
	}
	return store.save(&State{
		Addr: addr, Port: port, WGPort: wgPort, Subnet: prefix.Masked().String(), WGKey: wgKey.String(),
		CACert: caCert, CAKey: caKey, Cert: cert, Key: key,
		Machines: map[string]*Machine{}, Tokens: map[string]*AccessToken{}, Invites: map[string]*Invite{},
	})
}

func (st *State) token(kind, name, secret string) string {
	block, _ := pem.Decode(st.CACert)
	return proto.Token{
		Kind: kind, Relay: net.JoinHostPort(st.Addr, strconv.Itoa(st.Port)),
		CA: proto.Fingerprint(block.Bytes), Name: name, Secret: secret,
	}.String()
}

// TokenAdd creates an access token and returns it. The relay keeps only a hash.
func TokenAdd(dir, name string) (string, error) {
	if err := proto.ValidName(name); err != nil {
		return "", err
	}
	var token string
	err := Store{dir}.Update(func(st *State) error {
		if st.Tokens[name] != nil {
			return fmt.Errorf("a token named %q already exists", name)
		}
		secret := randomHex(24)
		st.Tokens[name] = &AccessToken{ID: randomHex(8), Hash: hash(secret)}
		token = st.token(proto.KindAccess, name, secret)
		return nil
	})
	return token, err
}

func TokenRm(dir, name string) error {
	return Store{dir}.Update(func(st *State) error {
		t := st.Tokens[name]
		if t == nil {
			return fmt.Errorf("no token named %q", name)
		}
		delete(st.Tokens, name)
		for machine, inv := range st.Invites {
			if inv.TokenID == t.ID {
				delete(st.Invites, machine)
			}
		}
		return nil
	})
}

func TokenList(dir string) ([]string, error) {
	st, err := Store{dir}.Load()
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(st.Tokens))
	for name := range st.Tokens {
		names = append(names, name)
	}
	slices.Sort(names)
	return names, nil
}

// Self makes the relay host a machine too: it offers its own Docker under the
// given name. Every access token is then root on the host that holds the CA
// key and the token list, so a token holder can administer the relay.
func Self(dir, name string) error {
	if err := proto.ValidName(name); err != nil {
		return err
	}
	return Store{dir}.Update(func(st *State) error {
		if st.Machines[name] != nil {
			return fmt.Errorf("a machine named %q already exists", name)
		}
		delete(st.Invites, name)
		st.Self = name
		return nil
	})
}

// MachineRm forgets a machine. The running relay drops its WireGuard peer and
// any open connections.
func MachineRm(dir, name string) error {
	return Store{dir}.Update(func(st *State) error {
		if st.Self == name {
			st.Self = ""
			return nil
		}
		if st.Machines[name] == nil {
			return fmt.Errorf("no machine named %q", name)
		}
		delete(st.Machines, name)
		return nil
	})
}
