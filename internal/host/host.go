// Package host changes the Linux host: the WireGuard interface and the systemd service.
package host

import (
	"fmt"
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

func ip(args ...string) error {
	out, err := exec.Command("ip", args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("ip %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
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

const unit = `[Unit]
Description=OctOps %s
After=network-online.target docker.service
Wants=network-online.target

[Service]
ExecStart=%s %s
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
`

// InstallService writes a systemd unit that runs this program with the given
// subcommand, and starts it.
func InstallService(name, subcommand string) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	path := "/etc/systemd/system/" + name + ".service"
	if err := os.WriteFile(path, fmt.Appendf(nil, unit, subcommand, exe, subcommand), 0o644); err != nil { //nolint:gosec // systemd unit files are world-readable
		return err
	}
	for _, args := range [][]string{{"daemon-reload"}, {"enable", name}, {"restart", name}} {
		if out, err := exec.Command("systemctl", args...).CombinedOutput(); err != nil {
			return fmt.Errorf("systemctl %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
		}
	}
	return nil
}
