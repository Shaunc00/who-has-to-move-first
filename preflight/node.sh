#!/bin/bash
# Runs inside each preflight container: node.sh gateway|peer
# The tunnel uses a throwaway pre-shared key. No certificates, so this says nothing about the research question.
set -eu
role=$1
if [ "$role" = gateway ]; then me=10.77.0.11 other=10.77.0.12 mine=10.77.1.1 theirs=10.77.2.1
else me=10.77.0.12 other=10.77.0.11 mine=10.77.2.1 theirs=10.77.1.1; fi

ip addr replace "$mine/32" dev lo
ip route replace blackhole "$theirs/32"          # nothing reaches the other service address outside the tunnel

cat > /etc/strongswan.conf <<X
charon {
  load = openssl pem pkcs1 pkcs8 x509 constraints pubkey nonce random drbg kdf hmac sha2 aes gcm kernel-netlink socket-default vici updown
  plugins { vici { socket = unix:///run/preflight.vici } }
  filelog { main { path = /tmp/charon.log
    flush_line = yes
    default = 1
    ike_name = yes } }
}
swanctl { load = openssl pem pkcs1 pkcs8 x509 pubkey nonce random }
X
mkdir -p /etc/swanctl
cat > /etc/swanctl/swanctl.conf <<X
connections { pre { version = 2
  local_addrs = $me
  remote_addrs = $other
  proposals = aes256gcm16-prfsha384-ecp384
  local { auth = psk
    id = $role.lab.invalid }
  remote { auth = psk }
  children { pre { local_ts = $mine/32
    remote_ts = $theirs/32
    esp_proposals = aes256gcm16 } } } }
secrets { ike-pre { secret = $PREFLIGHT_PSK } }
X
rm -f /tmp/charon.log
/opt/ss/libexec/ipsec/charon >/tmp/charon.out 2>&1 &
for _ in $(seq 200); do [ -S /run/preflight.vici ] && break; sleep 0.1; done
/opt/ss/sbin/swanctl --load-all --uri unix:///run/preflight.vici >/dev/null
