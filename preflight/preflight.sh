#!/bin/bash
# Checks whether this machine can run the lab. It builds the image and tests one throwaway tunnel that uses
# the Linux kernel's IPsec, then renews its IKE keys. No certificates are used.
# Usage: ./preflight.sh            Result: preflight-report.txt
# It creates two containers and one private network, all named openlab-pre-*. At the end it removes them by their IDs,
# and nothing else. If anything with these names is already there, it does not start and changes nothing.
set -u
cd "$(dirname "$0")" || exit 1
image=openlab:preflight test_only=${OPENLAB_TEST_IMAGE:-}
net=openlab-pre-net gw=openlab-pre-gateway peer=openlab-pre-peer
report=preflight-report.txt
PREFLIGHT_PSK=$(openssl rand -hex 16); export PREFLIGHT_PSK

say() { echo "$*" | tee -a "$report"; }
made='' net_id=''                                # the IDs of what this start has created
clean() {
  [ -z "$made" ] || docker rm -f $made >/dev/null 2>&1
  [ -z "$net_id" ] || docker network rm "$net_id" >/dev/null 2>&1
  return 0
}
stop() {
  say "FAIL: $*"
  for own in $made; do
    { echo "--- $own"; docker exec "$own" tail -40 /tmp/charon.log; docker exec "$own" ip xfrm state | grep -E '^src|spi'; } >> preflight-debug.txt 2>&1
  done
  say "RESULT: NOT QUALIFIED"; exit 1
}
# Anything with a name that the preflight needs. It fails if Docker cannot answer.
taken() {
  docker ps -a --filter "name=^/($gw|$peer)\$" --format 'container {{.Names}}' && docker network ls --filter "name=^$net\$" --format 'network {{.Name}}'
}
pass() { say "PASS: $*"; }
on() { docker exec "$@"; }
control() { on "$1" /opt/ss/sbin/swanctl "${@:2}" --uri unix:///run/preflight.vici 2>/dev/null; }
pings() { on $peer ping -c 5 -i 0.3 -W 2 -I 10.77.2.1 10.77.1.1 2>/dev/null | sed -n 's/.* \([0-9]*\) received.*/\1/p'; }
look() { gw_sas=$(control $gw --list-sas --raw | grep '^list-sa '); peer_sas=$(control $peer --list-sas --raw | grep '^list-sa '); }
sas() { if [ "$1" = $gw ]; then echo "$gw_sas"; else echo "$peer_sas"; fi; }
count() { sas "$1" | grep -o "state=$2" | wc -l | tr -d ' '; }
field() { sas "$1" | grep -o "$2=[0-9a-f]*" | head -1 | cut -d= -f2; }
# Waits up to 20 seconds, so that a slow machine does not fail. The checks that follow decide, not the waiting.
settle() { for _ in $(seq 20); do "$@" && return; sleep 1; done; return 0; }
renewed() {
  look
  for end in $gw $peer; do
    [ "$(count $end ESTABLISHED)" = 1 ] && [ "$(sas $end | grep -o 'initiator-spi=' | wc -l | tr -d ' ')" = 1 ] || return 1
    [ "$(field $end initiator-spi)" != "${first_ike%/*}" ] || return 1
  done
}
closed() { look; [ -z "$gw_sas$peer_sas$(kernel_spis $gw)$(kernel_spis $peer)" ]; }
captured() { on $gw tcpdump -nn "$@" -r /tmp/pre.pcap 2>/dev/null; }
esp_seen() { captured | grep -c 'ESP(spi='; }
all_captured() { [ "$(esp_seen)" -ge 20 ]; }
# Different sign-in messages (IKE_AUTH is type 35), on either IKE port. A message that was sent again counts once:
# the IP and UDP headers are cut off, and identical messages are merged.
sign_ins() {
  captured -x '(udp port 500 and udp[26] = 35) or (udp port 4500 and udp[8:4] = 0 and udp[30] = 35)' |
    awk '/^[^ \t]/ { if (m) print substr(m, 57); m = ""; next } { sub(/^[^:]*:/, ""); gsub(/[ \t]/, ""); m = m $0 } END { if (m) print substr(m, 57) }' |
    sort -u | wc -l | tr -d ' '
}
kernel_spis() { on "$1" ip xfrm state | sed -n 's/.*spi 0x\([0-9a-f]*\) .*/\1/p' | sort | tr '\n' ' '; }

# Both ends must describe one and the same tunnel, and the kernel must hold exactly its two keys.
one_tunnel() {
  look
  for end in $gw $peer; do
    [ "$(count $end ESTABLISHED)" = 1 ] || stop "$1: $end does not list exactly one established IKE session"
    [ "$(count $end INSTALLED)" = 1 ] || stop "$1: $end does not list exactly one installed IPsec session"
  done
  ike="$(field $peer initiator-spi)/$(field $peer responder-spi)"
  [ "$ike" = "$(field $gw initiator-spi)/$(field $gw responder-spi)" ] || stop "$1: the IKE identifiers differ between the two ends"
  esp="$(field $peer spi-in)/$(field $peer spi-out)"
  [ "$esp" = "$(field $gw spi-out)/$(field $gw spi-in)" ] || stop "$1: the IPsec identifiers do not match between the two ends"
  expected=$(printf '%s\n%s\n' "${esp%/*}" "${esp#*/}" | sort | tr '\n' ' ')
  for end in $gw $peer; do
    [ "$(kernel_spis $end)" = "$expected" ] || stop "$1: the kernel on $end does not hold exactly this tunnel's keys"
    for way in packets-in packets-out; do
      [ "$(field $end $way)" = "$2" ] || stop "$1: $way on $end is $(field $end $way), not $2"
    done
  done
}

# Until here nothing has changed, neither in Docker nor in an earlier report.
found=$(taken 2>/dev/null) || { echo "NOT STARTED: Docker is not running or does not answer"; exit 1; }
if [ -n "$found" ]; then
  echo "NOT STARTED: these names are already in use. Another preflight may be running, or one was cut off:"; echo "$found"
  echo "If nothing of yours needs them, remove them yourself and start again."; exit 1
fi
: > "$report"; rm -f preflight-debug.txt preflight-build.log
trap clean EXIT
say "Open lab preflight 4, $(date -u +%Y-%m-%dT%H:%M:%SZ)"
say "Host: $(uname -sm)"
say "Docker: $(docker version --format '{{.Server.Version}} on {{.Server.Os}}/{{.Server.Arch}}, kernel {{.Server.KernelVersion}}')"
if [ -n "$test_only" ]; then image=$test_only
else docker build -q -t "$image" . >/dev/null 2>preflight-build.log || stop "the image did not build; see preflight-build.log"; fi
id=$(docker image inspect --format '{{.Id}}' "$image" 2>/dev/null) || stop "the image $image does not exist"
say "Lab image: $id"
say "Software: $(docker run --rm "$id" /opt/ss/sbin/swanctl --version 2>&1 | grep '^strongSwan' | cut -d' ' -f1-2), $(docker run --rm "$id" openssl version 2>/dev/null)"

found=$(taken) || stop "Docker does not answer"
[ -z "$found" ] || stop "another program has taken these names in the meantime: $found"
net_id=$(docker network create --internal --subnet 10.77.0.0/24 $net) || stop "the private network could not be created"
for pair in "$gw 10.77.0.11" "$peer 10.77.0.12"; do
  new=$(docker create --name "${pair% *}" --network "$net_id" --ip "${pair#* }" --cap-add NET_ADMIN -e PREFLIGHT_PSK "$id" sleep infinity) \
    || stop "container ${pair% *} could not be created"
  made="$made $new"
  docker start "$new" >/dev/null || stop "container ${pair% *} did not start"
done
on $gw node.sh gateway >/dev/null 2>&1 || stop "the gateway did not start"
on $peer node.sh peer >/dev/null 2>&1 || stop "the peer did not start"
for end in $gw $peer; do
  plugins=$(on $end sed -n 's/.*loaded plugins: //p' /tmp/charon.log)
  say "Plugins on $end: $plugins"
  case " $plugins " in *" kernel-libipsec "*) stop "$end loaded the userspace IPsec engine" ;; *" kernel-netlink "*) ;; *) stop "$end did not load the kernel IPsec engine" ;; esac
  [ -z "$(on $end ip -o link show type tun 2>/dev/null)" ] || stop "$end has a TUN device, so the kernel may not be carrying the tunnel"
  [ -z "$(kernel_spis $end)" ] || stop "the kernel on $end already holds IPsec keys"
done
[ "$(pings)" = 0 ] || stop "traffic passed without a tunnel"
pass "traffic is blocked without a tunnel"

on -d $gw sh -c 'tcpdump -i eth0 -nn -U -w /tmp/pre.pcap >/dev/null 2>&1'
for _ in 1 2 3 4 5 6 7 8 9 10; do on $gw test -s /tmp/pre.pcap && break; sleep 1; done
on $gw test -s /tmp/pre.pcap || stop "the packet capture did not start"
control $peer --initiate --child pre --timeout 20 >/dev/null || stop "the tunnel did not come up"
[ "$(pings)" = 5 ] || stop "the tunnel came up but the pings failed"
one_tunnel "first tunnel" 5
first_ike=$ike first_esp=$esp
pass "one tunnel at both ends, its keys are in the Linux kernel, 5 of 5 pings, 5 packets each way"

control $peer --rekey --ike pre >/dev/null || stop "the IKE key renewal failed"
settle renewed
[ "$(pings)" = 5 ] || stop "pings failed after the IKE key renewal"
one_tunnel "after the IKE key renewal" 10
[ "${ike%/*}" != "${first_ike%/*}" ] && [ "${ike#*/}" != "${first_ike#*/}" ] || stop "the IKE identifiers did not both change"
[ "$esp" = "$first_esp" ] || stop "the IPsec identifiers changed, so this was not only an IKE key renewal"
pass "IKE keys renewed: $first_ike became $ike, IPsec identifiers stayed $esp, 5 more pings and packets each way"

settle all_captured
[ "$(esp_seen)" = 20 ] || stop "the capture shows $(esp_seen) encrypted packets, not 20"
[ "$(sign_ins)" = 2 ] || stop "the capture shows $(sign_ins) different sign-in messages, not 2"
pass "the capture shows 20 encrypted packets and only the first sign-in"

control $peer --terminate --ike pre >/dev/null
settle closed
[ "$(pings)" = 0 ] || stop "traffic still passed after the tunnel closed"
[ -z "$(kernel_spis $gw)$(kernel_spis $peer)" ] || stop "the kernel still holds IPsec keys after the tunnel closed"
pass "traffic is blocked again after the tunnel closes, and the kernel holds no keys"
if [ -n "$test_only" ]; then say "RESULT: TEST ONLY. An image supplied from outside was used, so this does not qualify the machine"; exit 2; fi
say "RESULT: QUALIFIED with Linux kernel IPsec"
