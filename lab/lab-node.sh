#!/bin/bash
# Runs inside each lab container. run.py calls it; it makes no decisions about results.
# Every command must exit 0. Anything else means the container or the host failed, and run.py stops.
set -euo pipefail
bin=/opt/ss/sbin/swanctl
vici=unix:///run/lab.vici
log=/var/log/lab-charon.log
ctl() { "$bin" "$@" --uri "$vici"; }
section() { echo "=== $1"; }

case "$1" in
address)      # address MINE THEIRS: the service address, and a block on any route to the other one outside the tunnel
  ip addr replace "$2/32" dev lo
  ip route replace blackhole "$3/32"
  mkdir -p /etc/swanctl/x509 /etc/swanctl/x509ca /etc/swanctl/private /captures /var/log
  chmod 1777 /captures   # tcpdump may give up root before it opens its file
  umask 022
  cat > /etc/strongswan.conf <<X
charon {
  load = openssl pem pkcs1 pkcs8 x509 constraints pubkey nonce random drbg kdf hmac sha2 aes gcm kernel-netlink socket-default vici updown
  plugins { vici { socket = $vici } }
  filelog { main { path = $log
    flush_line = yes
    time_format = %Y-%m-%dT%H:%M:%S
    default = 1
    cfg = 2
    ike_name = yes } }
}
swanctl { load = openssl pem pkcs1 pkcs8 x509 pubkey nonce random }
X
  ;;
put)          # put FILE: write standard input to a file
  cat > "$2" ;;
make-cas)     # three separate CAs. Their keys never leave this container
  for name in gateway-ca old-ca new-ca; do
    d=/root/ca/$name; mkdir -p "$d"; : > "$d/index.txt"
    cat > "$d/ca.cnf" <<X
[req]
prompt = no
distinguished_name = ca_name
x509_extensions = ca_extensions
[ca_name]
O = open-lab
CN = $name
[ca_extensions]
basicConstraints = critical,CA:TRUE
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash
[ca]
default_ca = this
[this]
database = $d/index.txt
new_certs_dir = $d
certificate = $d/ca.crt
private_key = $d/ca.key
rand_serial = yes
default_md = sha256
policy = names
x509_extensions = issued
copy_extensions = copyall
unique_subject = no
[names]
organizationName = supplied
commonName = supplied
[issued]
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid
X
    openssl req -x509 -config "$d/ca.cnf" -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$d/ca.key" -out "$d/ca.crt" -sha256 -days 7 2>/dev/null
  done ;;
request)      # request NAME: make this end's private key, which never leaves this container, and print a certificate request
  cat > /tmp/request.cnf <<X
[req]
prompt = no
distinguished_name = own_name
req_extensions = own_extensions
[own_name]
O = open-lab
CN = $2
[own_extensions]
subjectAltName = DNS:$2
keyUsage = critical,digitalSignature
basicConstraints = critical,CA:FALSE
X
  openssl req -new -config /tmp/request.cnf -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout /etc/swanctl/private/own.key -sha256 2>/dev/null ;;
sign)         # sign CA START END: sign the request on standard input and print the certificate
  cat > /tmp/request.pem
  openssl ca -batch -notext -config "/root/ca/$2/ca.cnf" -startdate "$3" -enddate "$4" -in /tmp/request.pem 2>/dev/null ;;
ca)           # ca NAME: print a CA certificate
  cat "/root/ca/$2/ca.crt" ;;
own)          # describe this end's certificate file, and check that it belongs to the private key
  crt=/etc/swanctl/x509/own.crt
  hash() { sha256sum | cut -d' ' -f1; }
  echo "sha256=$(openssl x509 -in $crt -outform DER | hash)"
  openssl x509 -in $crt -noout -serial -issuer -subject -nameopt RFC2253 -dates -ext subjectAltName | sed 's/^ *//'
  public=$(openssl x509 -in $crt -noout -pubkey | openssl pkey -pubin -outform DER | hash)
  echo "public-key-sha256=$public"
  [ "$public" = "$(openssl pkey -in /etc/swanctl/private/own.key -pubout -outform DER | hash)" ] && echo "private-key=matches" || echo "private-key=DIFFERENT" ;;
stop)         # stop strongSwan and clear everything it could leave behind
  pkill -x charon || true
  for _ in $(seq 100); do pgrep -x charon >/dev/null || break; sleep 0.1; done
  if pgrep -x charon >/dev/null; then echo "charon did not stop" >&2; exit 1; fi
  ip xfrm state flush; ip xfrm policy flush; ip route flush table 220 2>/dev/null || true
  rm -f "$log" /run/lab.vici /run/charon.pid ;;
ready)        # wait for strongSwan to answer
  for _ in $(seq 200); do ctl --stats >/dev/null 2>&1 && exit 0; sleep 0.1; done
  echo "strongSwan did not start" >&2; exit 1 ;;
load)         # load the configuration, clearing earlier credentials first
  ctl --load-all --clear >/dev/null 2>&1 ;;
quick)        # what the 20-second wait looks at
  section sas; ctl --list-sas --raw 2>/dev/null
  section state; ip xfrm state list nokeys ;;
read)         # every listing the verdicts use. The kernel's keys are left out
  section sas; ctl --list-sas --raw 2>/dev/null
  section state; ip xfrm state list nokeys
  section policy; ip xfrm policy
  section conns; ctl --list-conns --raw 2>/dev/null
  section certs; ctl --list-certs --pem 2>/dev/null
  section certlist; ctl --list-certs 2>/dev/null ;;
do)           # do ARGS: run one swanctl command that may fail, and record how it ended
  shift; code=0; ctl "$@" 2>&1 || code=$?; echo "exit=$code" ;;
ping)         # ping FROM TO: five test pings, never repeated
  ping -c 5 -i 0.3 -W 2 -I "$2" "$3" 2>&1 || true ;;
marker)       # marker TO TEXT: one ping between the container addresses that carries TEXT
  ping -c 1 -W 5 -p "$(printf %s "$3" | od -An -tx1 | tr -d ' \n')" "$2" >/dev/null 2>&1 || true ;;
capture)      # capture STEP: runs until end-capture
  exec tcpdump -i eth0 -nn -U -w "/captures/$2.pcap" >/dev/null 2>"/captures/$2.txt" ;;   # its last lines count dropped packets
end-capture)
  pkill -x tcpdump || true
  for _ in $(seq 100); do pgrep -x tcpdump >/dev/null || exit 0; sleep 0.1; done
  echo "tcpdump did not stop" >&2; exit 1 ;;
file)         # file PATH: print a file, or nothing if it does not exist yet
  [ ! -e "$2" ] || cat "$2" ;;
lines)        # how many lines the log has now
  wc -l < "$log" | tr -d ' ' ;;
versions)
  { "$bin" --version 2>&1 || true; } | grep '^strongSwan'; openssl version; { tcpdump --version 2>&1 || true; } | sed -n 1p ;;
*) echo "unknown command $1" >&2; exit 1 ;;
esac
