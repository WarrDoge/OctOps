// Package host changes the Linux host: the WireGuard interface and the systemd service.
package host

import (
	"bytes"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// Interface is the WireGuard interface on the relay and on every machine.
const Interface = "oct0"

// DockerSocket is where the Docker daemon listens on a machine.
const DockerSocket = "/var/run/docker.sock"

// CheckDocker fails when this host has no Docker daemon to offer.
func CheckDocker() error {
	if _, err := os.Stat(DockerSocket); err != nil {
		return fmt.Errorf("no Docker socket at %s: install and start Docker first", DockerSocket)
	}
	return nil
}

func ipOutput(args ...string) (string, error) {
	out, err := exec.Command("ip", args...).CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("ip %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return string(out), nil
}

func ip(args ...string) error {
	_, err := ipOutput(args...)
	return err
}

// staleAddresses returns the IPv4 addresses on an interface (from `ip -o -4
// address show`) other than want.
func staleAddresses(output, want string) []string {
	wantPrefix, wantErr := netip.ParsePrefix(want)
	var stale []string
	for line := range strings.SplitSeq(output, "\n") {
		fields := strings.Fields(line)
		for i := 0; i+1 < len(fields); i++ {
			if fields[i] != "inet" {
				continue
			}
			addr := fields[i+1]
			if wantErr == nil {
				if have, err := netip.ParsePrefix(addr); err == nil && have == wantPrefix {
					break
				}
			} else if addr == want {
				break
			}
			stale = append(stale, addr)
			break
		}
	}
	return stale
}

// WireGuardUp creates the interface when it is missing, gives it the address
// (with prefix) and applies the configuration.
func WireGuardUp(address string, cfg wgtypes.Config) error {
	if ip("link", "show", Interface) != nil {
		if err := ip("link", "add", Interface, "type", "wireguard"); err != nil {
			return fmt.Errorf("%w (WireGuard needs Linux 5.6 or later, and root)", err)
		}
	}
	if err := Configure(cfg); err != nil {
		return err
	}
	out, err := ipOutput("-o", "-4", "address", "show", "dev", Interface)
	if err != nil {
		return err
	}
	for _, old := range staleAddresses(out, address) {
		if err := ip("address", "del", old, "dev", Interface); err != nil {
			return err
		}
	}
	if err := ip("address", "replace", address, "dev", Interface); err != nil {
		return err
	}
	return ip("link", "set", "up", "dev", Interface)
}

func Configure(cfg wgtypes.Config) error {
	c, err := wgctrl.New()
	if err != nil {
		return err
	}
	defer c.Close()
	return c.ConfigureDevice(Interface, cfg)
}

// AllowForward accepts traffic between machines in the firewall. Docker sets
// the FORWARD policy to DROP, and without this rule a relay host that runs
// Docker would stop passing traffic from one machine to another.
func AllowForward() error {
	if path, _ := exec.LookPath("iptables"); path == "" {
		return nil // nothing set a policy through iptables
	}
	rule := []string{"FORWARD", "-i", Interface, "-o", Interface, "-j", "ACCEPT"}
	if exec.Command("iptables", append([]string{"-w", "-C"}, rule...)...).Run() == nil {
		return nil
	}
	out, err := exec.Command("iptables", append([]string{"-w", "-I"}, rule...)...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("iptables: %w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// Handshakes returns the time of the last handshake for each peer public key.
func Handshakes() (map[string]time.Time, error) {
	c, err := wgctrl.New()
	if err != nil {
		return nil, err
	}
	defer c.Close()
	dev, err := c.Device(Interface)
	if err != nil {
		return nil, err
	}
	seen := make(map[string]time.Time, len(dev.Peers))
	for _, p := range dev.Peers {
		seen[p.PublicKey.String()] = p.LastHandshakeTime
	}
	return seen, nil
}

// Docker restarts containers when it starts. A container that publishes a port
// on this host's private address starts only if the address exists by then, so
// the service comes before Docker and reports when the address is up.
const unit = `[Unit]
Description=OctOps %s
After=network-online.target
Wants=network-online.target
Before=docker.service

[Service]
Type=notify
ExecStart=%s
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
`

var unitDir = "/etc/systemd/system" // tests point it at a temporary folder

func unitFile(name string) string { return unitDir + "/" + name + ".service" }

func unitText(subcommand string) (text []byte, execStart string, err error) {
	exe, err := os.Executable()
	if err != nil {
		return nil, "", err
	}
	execStart = exe + " " + subcommand
	return fmt.Appendf(nil, unit, subcommand, execStart), execStart, nil
}

// InstallService writes a systemd unit that runs this program with the given
// subcommand, and starts it.
func InstallService(name, subcommand string) error {
	text, _, err := unitText(subcommand)
	if err != nil {
		return err
	}
	if err := os.WriteFile(unitFile(name), text, 0o644); err != nil { //nolint:gosec // systemd unit files are world-readable
		return err
	}
	for _, args := range [][]string{{"daemon-reload"}, {"enable", name}, {"restart", name}} {
		if out, err := exec.Command("systemctl", args...).CombinedOutput(); err != nil {
			return fmt.Errorf("systemctl %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
		}
	}
	return nil
}

// refreshUnit rewrites a unit that an older version of oct installed. It
// touches only a unit that runs this very program, so a test binary never
// rewrites the unit of an installed service.
func refreshUnit(name, subcommand string) bool {
	text, execStart, err := unitText(subcommand)
	have, readErr := os.ReadFile(unitFile(name))
	if err != nil || readErr != nil || bytes.Equal(have, text) || !bytes.Contains(have, []byte("ExecStart="+execStart+"\n")) {
		return false
	}
	return os.WriteFile(unitFile(name), text, 0o644) == nil //nolint:gosec // systemd unit files are world-readable
}

// ServiceReady tells systemd that the private address is up, so that Docker
// may start. It also brings an older unit of this service up to date.
func ServiceReady(name, subcommand string) {
	if addr := os.Getenv("NOTIFY_SOCKET"); addr != "" {
		if c, err := net.Dial("unixgram", addr); err == nil { //nolint:gosec // systemd passes the address of its own socket
			_, _ = c.Write([]byte("READY=1"))
			_ = c.Close()
		}
	}
	if refreshUnit(name, subcommand) {
		_ = exec.Command("systemctl", "daemon-reload").Run()
	}
}
