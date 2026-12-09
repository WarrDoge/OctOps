<p align="center">
  <img src="assets/logo.png" alt="OctOps" width="300">
</p>

<h1 align="center">OctOps</h1>

<p align="center">
  Run stock <code>docker</code> on remote Linux machines over a WireGuard relay, with no SSH and no open ports.
</p>

If you run containers on a few Linux machines, you usually end up SSHing into each box by hand or setting up an orchestrator you did not want. OctOps puts every machine behind one WireGuard relay and gives you a normal Docker context for each one.

```sh
oct ls                          # your machines
oct vm1                         # switch docker to vm1
docker compose up -d            # plain docker now runs on vm1
oct vm2 'docker logs -f web'    # or name the machine for one command
```

`oct vm1` works like `kubectx`: it switches `docker` to that machine, and every plain `docker` command then runs there.

Your machines dial out to the relay, so they can sit behind NAT or a firewall with no inbound ports and no SSH access. Your computer only needs the `docker` CLI, not a local Docker daemon. Files such as `.env` and `compose.yaml` stay on your computer, and Compose sends their values with the request.

Joined machines also share a private network through the relay. A service on an AWS VM can reach a database on a box in your office without opening either machine to the internet.

You can use OctOps from your own terminal, or hand it to an AI agent to deploy and inspect containers across your machines.

## How it works

OctOps is one program, `oct`, with three roles:

- The relay runs on a host with a public address. It only passes bytes between your docker client and a machine.
- The client runs on each machine and offers its Docker socket to the relay.
- The CLI on your computer creates one Docker context per machine.

## Set up

Each step is one line. The script installs `oct`, then runs the `oct` command that follows the `--`. It installs Docker first when the step needs Docker and it is missing.

On the relay host. Open TCP port 7443 and UDP port 51820 to the internet.

```sh
curl -fsSL https://raw.githubusercontent.com/WarrDoge/OctOps/main/install.sh | sudo bash -s -- relay init --addr 203.0.113.7
sudo oct relay token add my-laptop   # prints an access token
```

On your computer:

```sh
curl -fsSL https://raw.githubusercontent.com/WarrDoge/OctOps/main/install.sh | bash -s -- login <access token>
oct invite vm1                       # prints a join token: one use, one hour
```

On each new machine:

```sh
curl -fsSL https://raw.githubusercontent.com/WarrDoge/OctOps/main/install.sh | sudo bash -s -- join <join token>
```

Without the `-s --` part, the script only installs or upgrades `oct`. You can also take the binary from the [releases page](https://github.com/WarrDoge/OctOps/releases), or build it with `go build ./cmd/oct`.

Then use it:

```sh
oct ls
oct vm1                                        # switch docker to vm1
docker run -d --name web -p 80:80 nginx:1.27   # runs on vm1
docker context use default                     # switch back to your local Docker
```

`oct vm1` switches docker to that machine for all your shells, like `kubectx`. `oct vm1 '<command>'` runs one command with docker pointed at `vm1` and leaves the switch alone. Use that form in scripts, and for agents that share your computer. Plain `docker --context vm1 ps` works too.

## For AI agents

`oct skill` prints the instructions an agent needs. For Claude Code:

```sh
mkdir -p ~/.claude/skills/octops && oct skill > ~/.claude/skills/octops/SKILL.md
```

## What you should know

- An access token is root on every machine, because the Docker socket is root. Give a token only to people and agents you trust with all of it. `oct relay token rm NAME` ends a token's access at once.
- The relay host runs no containers unless you turn that on. `oct relay self hub`, as root on the relay host, makes it a machine named `hub`, and `oct relay rm hub` turns that off. While it is on, every access token is root on the host that keeps the relay's keys, so whoever holds a token can make more tokens. Turn it on only when every token holder may administer the relay.
- The relay is a single point of failure. While it is down, your containers keep running, but you cannot reach them with `oct`, and machines cannot reach each other. Back up `/var/lib/oct` on the relay host. Restore it on a host with the same address.
- Traffic between machines passes through the relay. Use your cloud's own network for heavy traffic.
- Machines need Linux 5.6 or later and outbound UDP.
- OctOps keeps no record of what runs where. Agents note it in `~/.oct/state.md`, as the skill tells them to. To share these notes between computers, make `~/.oct` a git repository with a remote, and agents commit and push each change. The folder also holds your token and key, so start the repository with a `.gitignore` that keeps everything else out: `cd ~/.oct && git init && printf '*\n!.gitignore\n!state.md\n' > .gitignore`.

OctOps has no scheduler, web UI, image registry, monitoring, secret store or per-token permissions. It will not get them in version 1.

## Develop

```sh
go test ./...
golangci-lint run
go build -o oct ./cmd/oct && sudo test/e2e.sh ./oct
docker run --rm -v "$PWD":/work:ro ghcr.io/viperproject/gobra:v26.09 -i /work/internal/rules/rules.go
```

The third command needs root and Docker. It builds a relay and two machines out of network namespaces on your computer, with real WireGuard between them, and runs about forty checks through them.

The last line runs [Gobra](https://github.com/viperproject/gobra), a verifier for Go. It proves two rules in `internal/rules`: a machine name can hold only lowercase letters, digits and dashes, and a new machine never gets an address that is in use or reserved. The rest of the code is tested, not proven.

## License

Apache 2.0
