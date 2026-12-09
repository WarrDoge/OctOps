// Package cli is the part of oct that runs on the user's or the agent's
// computer. It keeps one Docker context per machine, so stock docker commands
// reach a machine through the relay.
package cli

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/WarrDoge/OctOps/internal/proto"
)

func home() string {
	if dir := os.Getenv("OCT_HOME"); dir != "" {
		return dir
	}
	dir, _ := os.UserHomeDir()
	return filepath.Join(dir, ".oct")
}

func certFile(machine string) string { return filepath.Join(home(), "certs", machine+".pem") }

func token() (proto.Token, error) {
	b, err := os.ReadFile(filepath.Join(home(), "token"))
	if err != nil {
		return proto.Token{}, errors.New("not logged in: run `oct login <token>` first")
	}
	return proto.ParseToken(string(b), proto.KindAccess)
}

// publicKey returns this computer's key, which it creates on first use. The
// relay signs it; the private half stays in the oct home directory.
func publicKey() ([]byte, error) {
	path := filepath.Join(home(), "key.pem")
	if b, err := os.ReadFile(path); err == nil {
		block, _ := pem.Decode(b)
		if block == nil {
			return nil, fmt.Errorf("%s is damaged", path)
		}
		key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, err
		}
		signer, ok := key.(*ecdsa.PrivateKey)
		if !ok {
			return nil, fmt.Errorf("%s holds an unknown key type", path)
		}
		return x509.MarshalPKIXPublicKey(&signer.PublicKey)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		return nil, err
	}
	return x509.MarshalPKIXPublicKey(&key.PublicKey)
}

// Login stores the access token and creates a Docker context for every machine.
func Login(tokenText string) error {
	if _, err := proto.ParseToken(tokenText, proto.KindAccess); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Join(home(), "certs"), 0o700); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(home(), "token"), []byte(strings.TrimSpace(tokenText)+"\n"), 0o600); err != nil {
		return err
	}
	machines, err := refresh(true)
	if err != nil {
		return err
	}
	fmt.Printf("logged in: %d machine(s)\n", len(machines))
	return nil
}

// refresh asks the relay for the machines and makes the local Docker contexts
// match. Without force it leaves a context that already exists alone.
func refresh(force bool) ([]proto.Machine, error) {
	t, err := token()
	if err != nil {
		return nil, err
	}
	pub, err := publicKey()
	if err != nil {
		return nil, err
	}
	var reply proto.CertsResponse
	if err := proto.Call(t, "/v1/certs", proto.CertsRequest{PublicKey: pub}, &reply); err != nil {
		return nil, err
	}
	ca := filepath.Join(home(), "ca.pem")
	if err := os.WriteFile(ca, reply.CA, 0o600); err != nil {
		return nil, err
	}
	current := map[string]bool{}
	for _, m := range reply.Machines {
		// The name becomes a file name and a Docker context name.
		if err := proto.ValidName(m.Name); err != nil {
			return nil, fmt.Errorf("the relay sent a bad machine name: %w", err)
		}
		current[m.Name] = true
		if _, err := os.Stat(certFile(m.Name)); err == nil && !force {
			continue
		}
		if err := os.WriteFile(certFile(m.Name), m.Cert, 0o600); err != nil {
			return nil, err
		}
		verb := "create"
		if exec.Command("docker", "context", "inspect", m.Name).Run() == nil {
			verb = "update"
		}
		endpoint := fmt.Sprintf("host=tcp://%s,ca=%s,cert=%s,key=%s", t.Relay, ca, certFile(m.Name), filepath.Join(home(), "key.pem"))
		if err := docker("context", verb, m.Name, "--description", "OctOps machine", "--docker", endpoint); err != nil {
			return nil, err
		}
	}
	old, _ := filepath.Glob(certFile("*"))
	for _, path := range old {
		if name := strings.TrimSuffix(filepath.Base(path), ".pem"); !current[name] {
			_ = os.Remove(path)
			_ = docker("context", "rm", "-f", name)
		}
	}
	return reply.Machines, nil
}

func docker(args ...string) error {
	out, err := exec.Command("docker", args...).CombinedOutput()
	if errors.Is(err, exec.ErrNotFound) {
		return errors.New("the docker command is not installed on this computer")
	}
	if err != nil {
		return fmt.Errorf("docker %s: %w: %s", strings.Join(args[:2], " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

// List prints the machines, their private addresses and when the relay last
// heard from them.
func List(w io.Writer) error {
	machines, err := refresh(false)
	if err != nil {
		return err
	}
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "NAME\tADDRESS\tLAST SEEN")
	for _, m := range machines {
		seen := "never"
		if !m.Seen.IsZero() {
			seen = time.Since(m.Seen).Round(time.Second).String() + " ago"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\n", m.Name, m.IP, seen)
	}
	return tw.Flush()
}

// Invite asks the relay for a join token for a new machine.
func Invite(machine string) (string, error) {
	t, err := token()
	if err != nil {
		return "", err
	}
	var reply proto.InviteResponse
	err = proto.Call(t, "/v1/invite", proto.InviteRequest{Machine: machine}, &reply)
	return reply.Token, err
}

// Run runs a shell command on this computer with docker pointed at the
// machine, and returns the command's exit code. Without a command it switches
// the Docker context for every shell of this user.
func Run(machine string, command []string) (int, error) {
	if _, err := os.Stat(certFile(machine)); err != nil {
		if _, err := refresh(false); err != nil {
			return 1, err
		}
		if _, err := os.Stat(certFile(machine)); err != nil {
			return 1, fmt.Errorf("no machine named %q: `oct ls` shows the machines", machine)
		}
	}
	cmd := exec.Command("docker", "context", "use", machine)
	if len(command) > 0 {
		cmd = exec.Command("sh", "-c", strings.Join(command, " "))
		cmd.Env = envWithContext(os.Environ(), machine)
	}
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	err := cmd.Run()
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		return exit.ExitCode(), nil
	}
	if err != nil {
		return 1, err
	}
	return 0, nil
}

// envWithContext sets DOCKER_CONTEXT for the child command and strips
// DOCKER_HOST, which Docker checks first and would otherwise override the
// selected machine without warning.
func envWithContext(environ []string, machine string) []string {
	out := make([]string, 0, len(environ)+1)
	for _, kv := range environ {
		if strings.HasPrefix(kv, "DOCKER_HOST=") || strings.HasPrefix(kv, "DOCKER_CONTEXT=") {
			continue
		}
		out = append(out, kv)
	}
	return append(out, "DOCKER_CONTEXT="+machine)
}
