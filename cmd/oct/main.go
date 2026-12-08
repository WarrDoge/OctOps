// Command oct is the whole of OctOps: the relay, the client on a machine, and
// the CLI on the user's computer.
package main

import (
	"cmp"
	"errors"
	"flag"
	"fmt"
	"os"

	"github.com/WarrDoge/OctOps/internal/cli"
	"github.com/WarrDoge/OctOps/internal/host"
	"github.com/WarrDoge/OctOps/internal/machine"
	"github.com/WarrDoge/OctOps/internal/relay"
	"github.com/WarrDoge/OctOps/skill"
)

var version = "dev"

const usage = `oct gives stock docker commands a route to any of your machines.

On your computer:
  oct login TOKEN            store an access token and create one Docker context per machine
  oct ls                     list the machines
  oct MACHINE 'COMMAND'      run a command with docker pointed at that machine
  oct MACHINE                switch docker to that machine for every shell
  oct invite MACHINE         print a join token for a new machine (one use, one hour)
  oct skill                  print the instructions for an AI agent

On a new machine, as root:
  oct join TOKEN             join the relay and start the client as a service

On the relay host, as root:
  oct relay init --addr HOST create the relay and start it as a service
  oct relay token add NAME   print a new access token
  oct relay token rm NAME    end that token's access at once
  oct relay token ls         list the token names
  oct relay rm MACHINE       forget a machine
  oct relay self NAME        let this host run containers too, as machine NAME

Add --no-service to join or relay init to skip systemd; then run
"oct machine" or "oct relay" yourself.
`

func main() {
	code, err := run(os.Args[1:])
	if err != nil {
		fmt.Fprintln(os.Stderr, "oct:", err)
		code = cmp.Or(code, 1)
	}
	os.Exit(code)
}

func run(args []string) (int, error) {
	if len(args) == 0 {
		fmt.Print(usage)
		return 2, nil
	}
	relayDir := cmp.Or(os.Getenv("OCT_RELAY_DIR"), "/var/lib/oct")
	machineDir := cmp.Or(os.Getenv("OCT_MACHINE_DIR"), "/etc/oct")
	switch cmd, rest := args[0], args[1:]; cmd {
	case "help", "-h", "--help":
		fmt.Print(usage)
		return 0, nil
	case "version", "--version":
		fmt.Println(version)
		return 0, nil
	case "skill":
		fmt.Print(skill.Text)
		return 0, nil
	case "login":
		if len(rest) != 1 {
			return 2, errors.New("usage: oct login TOKEN")
		}
		return 0, cli.Login(rest[0])
	case "ls":
		return 0, cli.List(os.Stdout)
	case "invite":
		if len(rest) != 1 {
			return 2, errors.New("usage: oct invite MACHINE")
		}
		token, err := cli.Invite(rest[0])
		if err == nil {
			fmt.Println(token)
		}
		return 0, err
	case "join":
		fs := flag.NewFlagSet("join", flag.ContinueOnError)
		noService := fs.Bool("no-service", false, "do not install the systemd service")
		if err := fs.Parse(rest); err != nil || fs.NArg() != 1 {
			return 2, errors.New("usage: oct join [--no-service] TOKEN")
		}
		return 0, machine.Join(fs.Arg(0), machineDir, !*noService)
	case "machine":
		return 0, machine.Run(machineDir)
	case "relay":
		return 0, relayCommand(relayDir, rest)
	default:
		return cli.Run(cmd, rest)
	}
}

func relayCommand(dir string, args []string) error {
	switch {
	case len(args) == 0:
		return relay.Run(dir)
	case args[0] == "init":
		fs := flag.NewFlagSet("relay init", flag.ContinueOnError)
		addr := fs.String("addr", "", "public IP address or DNS name of this host")
		subnet := fs.String("subnet", "10.99.0.0/24", "private range for the machines")
		port := fs.Int("port", 7443, "TCP port for docker and the CLI")
		wgPort := fs.Int("wg-port", 51820, "UDP port for WireGuard")
		noService := fs.Bool("no-service", false, "do not install the systemd service")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if err := relay.Init(dir, *addr, *subnet, *port, *wgPort); err != nil {
			return err
		}
		fmt.Printf("relay created in %s\nopen TCP port %d and UDP port %d to the internet\n", dir, *port, *wgPort)
		fmt.Println("next: oct relay token add NAME")
		if *noService {
			return nil
		}
		return host.InstallService("oct-relay", "relay")
	case args[0] == "rm" && len(args) == 2:
		return relay.MachineRm(dir, args[1])
	case args[0] == "self" && len(args) == 2:
		if err := host.CheckDocker(); err != nil {
			return err
		}
		return relay.Self(dir, args[1])
	case args[0] == "token" && len(args) == 2 && args[1] == "ls":
		names, err := relay.TokenList(dir)
		for _, name := range names {
			fmt.Println(name)
		}
		return err
	case args[0] == "token" && len(args) == 3 && args[1] == "add":
		token, err := relay.TokenAdd(dir, args[2])
		if err == nil {
			fmt.Println(token)
		}
		return err
	case args[0] == "token" && len(args) == 3 && args[1] == "rm":
		return relay.TokenRm(dir, args[2])
	}
	return errors.New("unknown relay command: see `oct help`")
}
