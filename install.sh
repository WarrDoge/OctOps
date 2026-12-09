#!/usr/bin/env bash
# Installs oct from the latest release, then runs the oct command given as
# arguments. Installs Docker first when that command needs it and Docker is
# missing: login, join and "relay self".
#
#   Your computer:      curl -fsSL URL | bash -s -- login TOKEN
#   A machine, as root: curl -fsSL URL | sudo bash -s -- join TOKEN
#   The relay, as root: curl -fsSL URL | sudo bash -s -- relay init --addr HOST
#   Upgrade oct only:   curl -fsSL URL | bash        (sudo bash on a machine or the relay)
set -euo pipefail

releases=https://github.com/WarrDoge/OctOps/releases/latest/download

die() {
  echo "install.sh: $*" >&2
  exit 1
}

install_docker() {
  if command -v docker >/dev/null; then return; fi
  echo "installing Docker"
  if [ "$os" = darwin ]; then
    command -v brew >/dev/null || die "install the Docker client first, for example with Homebrew (brew install docker), then run this again"
    brew install docker
    return
  fi
  if grep -qs '^ID="\{0,1\}amzn' /etc/os-release; then
    $sudo yum install -y docker # Docker's own script does not support Amazon Linux
  else
    curl -fsSL https://get.docker.com | $sudo sh
  fi
  if [ "${1-}" = daemon ]; then
    $sudo systemctl enable --now docker
  fi
}

# The whole script is one function, so a download that stops halfway runs nothing.
main() {
  os=$(uname -s | tr '[:upper:]' '[:lower:]')
  case $(uname -m) in
    x86_64 | amd64) arch=amd64 ;;
    aarch64 | arm64) arch=arm64 ;;
    *) die "oct has no build for $(uname -m)" ;;
  esac
  sudo=
  dir=/usr/local/bin
  if [ "$(id -u)" != 0 ]; then
    sudo=sudo
    dir=$HOME/.local/bin
  fi

  case "${1-} ${2-}" in
    join\ * | relay\ *)
      [ "$os" = linux ] || die "the relay and the machines need Linux"
      [ -z "$sudo" ] || die "this needs root: pipe the script to 'sudo bash', not to 'bash'"
      ;;
  esac
  case "${1-} ${2-}" in
    login\ *) install_docker client ;;
    join\ * | "relay self") install_docker daemon ;;
  esac

  tmp=$(mktemp -d)
  trap 'rm -rf "$tmp"' EXIT
  file=oct-$os-$arch
  curl -fsSL -o "$tmp/$file" "$releases/$file" || die "no oct build for $os $arch"
  curl -fsSL -o "$tmp/checksums.txt" "$releases/checksums.txt"
  sum=sha256sum
  command -v sha256sum >/dev/null || sum="shasum -a 256"
  (cd "$tmp" && grep " $file\$" checksums.txt | $sum -c - >/dev/null) || die "the download does not match its checksum"

  mkdir -p "$dir"
  install -m 755 "$tmp/$file" "$dir/oct"
  version=$("$dir/oct" version) || die "the installed oct does not run on this system"
  echo "installed oct $version at $dir/oct"
  [ "$(command -v oct || true)" = "$dir/oct" ] || echo "note: put $dir first in your PATH, so that 'oct' is this one"

  # A running service keeps the old program until it restarts.
  if [ -z "$sudo" ] && command -v systemctl >/dev/null; then
    systemctl try-restart oct oct-relay 2>/dev/null || true
  fi

  if [ $# -gt 0 ]; then "$dir/oct" "$@"; fi
}

main "$@"
