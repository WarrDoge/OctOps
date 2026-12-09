---
name: octops
description: Run docker on remote machines through an OctOps relay with the `oct` command. Use when you deploy, inspect or repair containers on a machine that `oct ls` lists, or when you add a new machine.
---

# OctOps

`oct` gives stock `docker` a route to each machine. You have no SSH and need none: everything you do on a machine goes through its Docker socket.

## Run a command

```sh
oct ls                                   # machines, private addresses, last seen
oct vm1 'docker ps'
oct vm1 'docker compose up -d --wait'
```

Name the machine in every command and put the command in single quotes. The command runs on your computer with docker pointed at that machine, so:

- A path to a Compose file, a build context or an `.env` file is a path on your computer.
- `$VAR` in the command is filled from your environment when it runs.
- A volume path such as `-v /data:/data` is a path on the machine.

`oct vm1` without a command switches docker for every shell of the user. It is for humans. Another agent may share this computer, so name the machine each time.

## Deploy

Use `docker run` or Compose, whichever fits the job.

- Pin the image tag (`postgres:17.2`), set `--restart unless-stopped`, and give long-running services a healthcheck.
- Config and secrets travel in the request, so they need no copy on the machine: use `.env`, `env_file`, `-e VAR`, `--env-file`, Compose `secrets` with an `environment` source, or inline `configs` with `content`. A bind mount of a local file and Compose `secrets` with a `file` source point at paths that exist only on your computer; use `docker cp` when a container needs a real file.
- Custom images: build on the machine with `oct vm1 'docker build -t app:1 .'`, or copy a local image with `docker --context default save app:1 | oct vm1 'docker load'`.
- A service that other machines use: publish it on the machine's private address from `oct ls`, for example `-p 10.99.0.2:5432:5432`. Every machine reaches that address through the relay, and nothing else does. Publish on all addresses only when the service must be public.
- To call a private address yourself, run the call on a machine: `oct vm1 'docker run --rm curlimages/curl -s http://10.99.0.3:8080'`.

## Record every change in `~/.oct/state.md`

After you start, change, move or remove a workload, update this file. It is the only record of how to rebuild a machine that died. One heading per machine, one entry per workload: the date, your token name, and how to recreate it.

```markdown
## vm3: on-prem database box
- shop-db (2026-12-08, claude-laptop):
  `docker run -d --name shop-db --restart unless-stopped --env-file .env -p 10.99.0.4:5432:5432 postgres:17.2`
- shop (2026-12-08, claude-laptop): Compose, repo git@host:me/shop, file deploy/compose.yaml
```

- Write variable names in a recorded command, and leave secret values in `.env`.
- Read the file again just before you write, and change only your own entries.
- The file is a note. When it and `docker ps` disagree, Docker is right: correct the file.

### When `~/.oct` is a git repository

If `~/.oct` holds a `.git`, the file is shared with other computers through it. Commit and push each change:

1. Before you edit, get the newest file: `git -C ~/.oct pull --rebase --autostash`.
2. After you edit, commit `state.md` alone and push:

   ```sh
   git -C ~/.oct add state.md
   git -C ~/.oct commit -m "vm3: add shop-db" -- state.md
   git -C ~/.oct ls-files
   git -C ~/.oct push
   ```

3. The same folder holds `token` and `key.pem`, and they give root on every machine. If `ls-files` lists either of them, push nothing and tell the user.
4. When the push is refused because another computer pushed first, pull as in step 1. On a conflict in `state.md`, keep the entries of both sides, run `git -C ~/.oct add state.md` and `git -C ~/.oct rebase --continue`, and push again.

A repository with no remote gets the commit only.

## Add a machine

1. Create the VM with the cloud CLI, and tag every cloud resource you create (for example `octops=<project>`), so the cloud account lists what exists.
2. Get a join token: `oct invite vm4`. It works once and expires after one hour.
3. Run this as root on the VM, for example as its start script. It installs Docker when it is missing, then `oct`, then joins:

```sh
curl -fsSL https://raw.githubusercontent.com/WarrDoge/OctOps/main/install.sh | bash -s -- join TOKEN
```

4. `oct ls` shows the machine once it has joined. A small VM can need ten minutes to install Docker and join, so wait that long before you call it failed. The machine needs outbound UDP to the relay and Linux 5.6 or later.

To replace a dead machine, invite the same name again: the new machine gets the old private address. Its volumes are empty, so restore data before you start a stateful service.

## Work on the host itself

A machine's host is yours to repair only as a last resort (a full disk, a kernel setting, a driver). Do it through a privileged container, and tell the user what you changed:

```sh
oct vm1 'docker run --rm --privileged --pid=host alpine:3 nsenter -t 1 -m -u -n -i sh -c "df -h /"'
```

## When something fails

- `no machine named ...`: run `oct ls`. A machine appears only after it joined.
- `LAST SEEN` in `oct ls` is old or `never`: the machine is off, or its network blocks outbound UDP. Docker commands for it fail until it is back.
- `this access token is unknown or was removed`: only a person on the relay host can make a token (`oct relay token add NAME`). Ask the user.
