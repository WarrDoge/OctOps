#!/usr/bin/env bash
# End-to-end test on one Linux host. Network namespaces stand in for the relay
# and two machines, with real kernel WireGuard between them. Both machines
# offer this host's Docker daemon. The test drives everything through oct and
# stock docker commands.
#
# Needs root, Linux 5.6 or later, Docker with the Compose and Buildx plugins,
# and internet access to pull one small image.
#
# Usage: sudo test/e2e.sh path/to/oct
# shellcheck disable=SC2016 # single quotes are deliberate: the text must reach oct and the container unexpanded
set -uo pipefail

OCT=$(realpath "${1:?usage: sudo test/e2e.sh path/to/oct}")
T=$(mktemp -d)
export OCT_HOME=$T/home DOCKER_CONFIG=$T/docker
mkdir -p "$DOCKER_CONFIG" "$T/build"
RELAY=10.213.0.2
pids=()
failed=0

cleanup() {
  kill "${pids[@]}" 2>/dev/null
  docker --context default rm -f octe2e >/dev/null 2>&1
  docker --context default compose -p octe2e-c down -t 1 >/dev/null 2>&1
  docker --context default rmi -f octe2e-img >/dev/null 2>&1
  for ns in octr octm1 octm2; do ip netns del "$ns" 2>/dev/null; done
  ip link del octh0 2>/dev/null
  rm -rf "$T"
}
trap cleanup EXIT

pass() { echo "PASS  $1"; }
fail() { echo "FAIL  $1 :: $2"; failed=$((failed + 1)); }

# ok LABEL EXPECTED COMMAND...: the command must succeed and print EXPECTED.
ok() {
  local label=$1 want=$2 out rc
  shift 2
  out=$(timeout 90 "$@" 2>&1); rc=$?
  if [ $rc -eq 0 ] && grep -qF -- "$want" <<<"$out"; then pass "$label"; else fail "$label" "rc=$rc $(tail -c 300 <<<"$out" | tr '\n' ' ')"; fi
}

# no LABEL EXPECTED COMMAND...: the command must fail and print EXPECTED.
no() {
  local label=$1 want=$2 out rc
  shift 2
  out=$(timeout 30 "$@" 2>&1); rc=$?
  if [ $rc -ne 0 ] && grep -qiF -- "$want" <<<"$out"; then pass "$label"; else fail "$label" "rc=$rc $(tail -c 300 <<<"$out" | tr '\n' ' ')"; fi
}

# --- network: host <-> relay, relay <-> each machine. No machine can reach the
# other except through the relay's WireGuard.
for ns in octr octm1 octm2; do ip netns add "$ns" && ip netns exec "$ns" ip link set lo up; done
ip link add octh0 type veth peer name r0 netns octr
ip addr add 10.213.0.1/30 dev octh0 && ip link set octh0 up
ip netns exec octr ip addr add $RELAY/30 dev r0 && ip netns exec octr ip link set r0 up
for i in 1 2; do
  ip -n octr link add "r$i" type veth peer name m0 netns "octm$i"
  ip netns exec octr ip addr add "10.213.$i.1/30" dev "r$i" && ip netns exec octr ip link set "r$i" up
  ip netns exec "octm$i" ip addr add "10.213.$i.2/30" dev m0 && ip netns exec "octm$i" ip link set m0 up
  ip netns exec "octm$i" ip route add default via "10.213.$i.1"
done

# --- relay
export OCT_RELAY_DIR=$T/relay
# Docker sets this policy on a host where it runs. The relay must still pass
# traffic from one machine to another.
ip netns exec octr iptables -P FORWARD DROP
ok "relay init" "relay created" ip netns exec octr "$OCT" relay init --addr $RELAY --no-service
TOKEN=$("$OCT" relay token add e2e)
ip netns exec octr "$OCT" relay >"$T/relay.log" 2>&1 &
pids+=($!)
for _ in $(seq 50); do (exec 3<>/dev/tcp/$RELAY/7443) 2>/dev/null && break; sleep 0.1; done

ok "login" "logged in: 0 machine(s)" "$OCT" login "$TOKEN"
no "a second token with the same name" "already exists" "$OCT" relay token add e2e

# --- machines
for i in 1 2; do
  JOIN=$("$OCT" invite "vm$i")
  ok "vm$i joins" "joined as vm$i" ip netns exec "octm$i" env OCT_MACHINE_DIR="$T/m$i" "$OCT" join --no-service "$JOIN"
  ip netns exec "octm$i" env OCT_MACHINE_DIR="$T/m$i" "$OCT" machine >"$T/m$i.log" 2>&1 &
  pids+=($!)
done
no "a join token works once" "used or expired" ip netns exec octm1 env OCT_MACHINE_DIR="$T/again" "$OCT" join --no-service "$JOIN"
for _ in $(seq 30); do "$OCT" ls 2>/dev/null | grep -q never || break; sleep 0.5; done
ok "ls shows both machines" "vm2" "$OCT" ls
ok "the relay has seen every machine" "vm1" bash -c "'$OCT' ls | grep -v never"
VM1=$("$OCT" ls | awk '$1=="vm1"{print $2}')

# --- stock docker commands through the relay
ok "version"               "."            "$OCT" vm1 'docker version --format "{{.Server.Version}}"'
ok "pull"                  "alpine"       "$OCT" vm1 'docker pull -q alpine:3'
ok "run"                   "hello"        "$OCT" vm1 'docker run --rm alpine:3 echo hello'
ok "run -i, piped input"   "piped"        bash -c "echo piped | '$OCT' vm1 'docker run --rm -i alpine:3 cat'"
ok "run -d"                ""             "$OCT" vm1 'docker run -d --name octe2e alpine:3 sh -c "while :; do echo tick; sleep 1; done"'
ok "exec"                  "exec-ok"      "$OCT" vm1 'docker exec octe2e echo exec-ok'
ok "exec -i, piped input"  "exec-stdin"   bash -c "echo exec-stdin | '$OCT' vm1 'docker exec -i octe2e cat'"
ok "exec -it, terminal"    "tty-ok"       script -qec "'$OCT' vm1 'docker exec -it octe2e echo tty-ok'" /dev/null
ok "logs -f"               "tick"         "$OCT" vm1 'timeout 4 docker logs -f --tail 1 octe2e; true'
printf 'FROM alpine:3\nRUN echo built > /x\n' >"$T/build/Dockerfile"
ok "build"                 ""             "$OCT" vm1 "docker build -q -t octe2e-img '$T/build'"
ok "run the built image"   "built"        "$OCT" vm1 'docker run --rm octe2e-img cat /x'
ok "save | load"           "Loaded"       "$OCT" vm1 'docker save octe2e-img | docker load'
ok "copy a local image to a machine" "Loaded" bash -c "docker --context default save octe2e-img | '$OCT' vm1 'docker load'"
ok "host work through a privileged container" "Filesystem" "$OCT" vm1 'docker run --rm --privileged --pid=host alpine:3 nsenter -t 1 -m -u -n -i sh -c "df -h /"'
echo cp-ok >"$T/file"
ok "cp"                    "cp-ok"        "$OCT" vm1 "docker cp '$T/file' octe2e:/file && docker exec octe2e cat /file"
printf 'services:\n  web:\n    image: alpine:3\n    command: sleep 30\n    environment:\n      SECRET: ${SECRET}\n' >"$T/compose.yaml"
echo 'SECRET=from-dotenv' >"$T/.env"
ok "compose up"            ""             "$OCT" vm1 "docker compose -p octe2e-c -f '$T/compose.yaml' up -d"
ok ".env stays on this computer and reaches the container" "from-dotenv" "$OCT" vm1 'docker exec octe2e-c-web-1 sh -c "echo \$SECRET"'
ok "compose down"          ""             "$OCT" vm1 "docker compose -p octe2e-c -f '$T/compose.yaml' down -t 1"
ok "the second machine"    "."            "$OCT" vm2 'docker version --format "{{.Server.Version}}"'
ok "plain docker --context" "."           docker --context vm2 version --format '{{.Server.Version}}'

# --- the relay host as a machine
ok "relay self"                       ""       "$OCT" relay self hub
ok "ls shows the relay's own machine" "hub"    "$OCT" ls
ok "docker on the relay's own machine" "."     "$OCT" hub 'docker version --format "{{.Server.Version}}"'
no "an invite for the relay's own name" "relay's own machine" "$OCT" invite hub
ok "relay rm turns it off"            ""       "$OCT" relay rm hub
no "the relay's own machine is off again" ""   "$OCT" hub 'docker version'

# --- oct behaviour
"$OCT" vm1 'exit 7' >/dev/null 2>&1; rc=$?
if [ $rc -eq 7 ]; then pass "the exit code passes through"; else fail "the exit code passes through" "rc=$rc"; fi
no "an unknown machine" "no machine named" "$OCT" vm9 'docker ps'
ok "the global switch" "vm2" bash -c "'$OCT' vm2 >/dev/null && docker context show"

# --- private network
ok "machine to machine through the relay" "1 received" ip netns exec octm2 ping -c 1 -W 3 "$VM1"
out=$(ip netns exec octm2 timeout 5 bash -c "exec 3<>/dev/tcp/$VM1/9523; echo guess >&3; cat <&3" 2>&1)
if [ -z "$out" ] && grep -q "refused a connection from" "$T/m1.log"; then pass "a machine cannot use another machine's Docker socket"; else fail "a machine cannot use another machine's Docker socket" "$out"; fi

# --- removal
ok "relay rm" "" "$OCT" relay rm vm2
sleep 12
no "a removed machine is off the private network" "0 received" ip netns exec octm2 ping -c 1 -W 2 "$VM1"
ok "token rm" "" "$OCT" relay token rm e2e
no "a removed token cannot list" "unknown or was removed" "$OCT" ls
no "a removed token cannot reach Docker" "" "$OCT" vm1 'docker version'

if [ $failed -ne 0 ]; then
  echo "$failed check(s) failed. Relay log:"; tail -20 "$T/relay.log"
  exit 1
fi
echo "all checks passed"
