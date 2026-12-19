#!/bin/bash
# Checks the DNS server with dig and drill, and with dnsmasq as the hub and as
# the public resolvers. Two sites run our server and forward to each other.
#
# Everything runs in private user, network, mount and process namespaces, so no
# packet leaves this script and all its processes end with it. The public
# resolvers' addresses exist only inside.
#
# Usage: interop.sh [DIRECTORY OF THE BUILT EXAMPLES]
set -u
if [ -z "${IN_NAMESPACE:-}" ]; then
    IN_NAMESPACE=1 exec unshare --user --map-root-user --net --mount --pid \
        --fork --kill-child --mount-proc "$0" "$@"
fi
BIN=$(realpath "${1:-$(dirname "$0")/../../../target/debug/examples}")
mount -t tmpfs tmpfs /run
mkdir /run/work
cd /run/work || exit 1

failed=0
ok() { echo "ok: $1"; }
bad() { echo "FAILED: $1"; failed=1; }
# Compares the output of a command.
is() {
    local name=$1 want=$2 got; shift 2
    got=$("$@" 2>&1)
    if [ "$got" = "$want" ]; then ok "$name"; else bad "$name: got '$got'"; fi
}
has() {
    local name=$1 want=$2 got; shift 2
    got=$("$@" 2>&1)
    if grep -qE -- "$want" <<<"$got"; then ok "$name"; else bad "$name: got '$got'"; fi
}
within() {
    local name=$1 end=$((SECONDS + $2)); shift 2
    until "$@" >/dev/null 2>&1; do
        [ $SECONDS -lt $end ] || { bad "$name"; return; }
        sleep 0.2
    done
    ok "$name"
}
stop() { kill "$1"; wait "$1" 2>/dev/null; }

# Site a, site b and "net", which is the hub and the internet, on one switch.
ip link set lo up
ip link add switch type bridge
ip link set switch up
node() {
    ip netns add "$1"
    ip link add eth0 netns "$1" type veth peer name "to-$1"
    ip link set "to-$1" master switch up
    ip -n "$1" link set eth0 up
    ip -n "$1" link set lo up
    ip -n "$1" addr add "$2" dev eth0
}
node a 192.168.10.1/24
node b 192.168.20.1/24
node net 10.99.0.1/24
for a in 1.1.1.1 8.8.8.8 9.9.9.9; do ip -n net addr add $a/32 dev eth0; done
for n in a b net; do ip -n $n route add default dev eth0; done
ip -n a addr add 192.168.10.50/24 dev lo

dns() { # namespace, addresses, log, options...
    local ns=$1 listen=$2 log=$3; shift 3
    ip netns exec "$ns" dnsmasq --no-daemon --conf-file=/dev/null --no-resolv --no-hosts \
        --log-queries --bind-interfaces --listen-address="$listen" \
        --host-record=www.example.com,192.0.2.80 --host-record=hub.example.net,203.0.113.7 \
        --cname=alias.example.com,www.example.com --local=/example.com/ \
        --address=/tcp.example.org/192.0.2.99 "$@" >>"$log" 2>&1 &
}
big=()
for i in $(seq 12); do big+=("--txt-record=big.example.com,$(printf "%0200d" "$i")"); done
hub() {
    dns net 10.99.0.1 hub.log --host-record=db.vpn.example.net,10.99.0.9 \
        --local=/vpn.example.net/ --local=// "${big[@]}" \
        --ptr-record=9.0.99.10.in-addr.arpa,db.vpn.example.net
    hub=$!
}
hub
dns net 1.1.1.1,8.8.8.8,9.9.9.9 public.log --host-record=only-public.example.com,192.0.2.81

echo "192.168.10.77 phone" >names
site() { # namespace, suffix, network, peer...
    ip netns exec "$1" "$BIN/dns_server" --listen "192.168.$4.1" --suffix "$1.example.net" \
        --network "192.168.$4.0/24" --hub 10.99.0.1 --hub-only vpn.example.net \
        --hub-name hub.example.net --peer "$2.example.net,192.168.$3.0/24,192.168.$3.1" \
        --host "router=192.168.$4.1" --host "nas=192.168.$4.5" "${@:5}" >"$1.log" 2>&1 &
}
site a b 20 10 --names names
site b a 10 20
sleep 1

query() { ip netns exec a dig -b 192.168.10.50 @192.168.10.1 +tries=1 +timeout=12 "$@"; }
short() { query +short "$@"; }
status() { query "$@" | grep -oE "status: [A-Z]+"; }

echo "== local names"
is "fixed name" 192.168.10.5 short nas.a.example.net
is "name in mixed case" 192.168.10.5 short NaS.A.eXample.net
is "DHCP name" 192.168.10.77 short phone.a.example.net
is "address to name" phone.a.example.net. short -x 192.168.10.77
is "unknown name" "status: NXDOMAIN" status none.a.example.net
has "authoritative" "flags: qr aa rd ra;" query nas.a.example.net
echo "192.168.10.78 phone" >names
sleep 0.5
is "changed DHCP name" 192.168.10.78 short phone.a.example.net
is "over TCP" 192.168.10.5 short +tcp nas.a.example.net
has "several queries on one connection" "192.168.10.1.*192.168.10.5" \
    sh -c "ip netns exec a dig -b 192.168.10.50 @192.168.10.1 +tcp +keepopen +short router.a.example.net nas.a.example.net | tr '\n' ' '"
has "drill understands it" "^nas.a.example.net.*192.168.10.5" \
    ip netns exec a drill -I 192.168.10.50 nas.a.example.net @192.168.10.1

echo "== the other site"
is "name" 192.168.20.5 short nas.b.example.net
is "address" nas.b.example.net. short -x 192.168.20.5
is "unknown name" "status: NXDOMAIN" status none.b.example.net
is "it does not forward for us" "status: REFUSED" \
    sh -c 'ip netns exec a dig @192.168.20.1 www.example.com | grep -oE "status: [A-Z]+"'

echo "== with the hub"
within "hub address found" 5 grep -qF "hub address: Some(203.0.113.7)" a.log
is "public name" 192.0.2.80 short www.example.com
has "alias" "www.example.com. 192.0.2.80" sh -c "ip netns exec a dig -b 192.168.10.50 @192.168.10.1 +short alias.example.com | tr '\n' ' '"
is "hub-only name" 10.99.0.9 short db.vpn.example.net
is "hub-only address" db.vpn.example.net. short -x 10.99.0.9
is "large answer over UDP is cut, then complete over TCP" 12 \
    sh -c "ip netns exec a dig -b 192.168.10.50 @192.168.10.1 +short big.example.com TXT | wc -l"
has "cut answer" "flags: qr tc rd ra;" query +ignore +noedns big.example.com TXT
has "EDNS" "EDNS: version: 0, flags: do; udp: 1232" query +dnssec www.example.com
has "unknown EDNS version" "status: BADVERS" query +edns=1 +noednsnegotiation www.example.com
if grep "query\[" public.log | grep -v "hub.example.net"; then
    bad "public resolvers only see the hub's name"
else
    ok "public resolvers only see the hub's name"
fi

echo "== without the hub"
stop $hub
start=$SECONDS
within "outage noticed" 20 grep -q "hub is down" a.log
echo "   after $((SECONDS - start)) s without traffic"
is "public name" 192.0.2.81 short only-public.example.com
is "hub-only name" "status: SERVFAIL" status db.vpn.example.net
for name in db.vpn.example.net nas.lan printer.local lonely; do short $name >/dev/null; done
short -x 10.99.0.9 >/dev/null
short -x 192.168.77.1 >/dev/null
is "local name" 192.168.10.5 short nas.a.example.net
is "the other site" 192.168.20.1 short router.b.example.net
if grep "query\[" public.log | grep -vE "hub.example.net|only-public.example.com"; then
    bad "nothing private leaked"
else
    ok "nothing private leaked"
fi

echo "== hub back"
hub
within "recovery noticed" 15 grep -q "hub is up" a.log
is "public answers are forgotten" "" short only-public.example.com
is "hub-only name" 10.99.0.9 short db.vpn.example.net
asked=$(grep -c "query\[" public.log)
short alias.example.com >/dev/null
is "public resolvers are not asked any more" "$asked" grep -c "query\[" public.log

echo "== the hub fails during a query"
kill -STOP $hub
start=$(date +%s%N)
is "answered in the end" 192.0.2.81 short only-public.example.com A +bufsize=1000
echo "   after $((($(date +%s%N) - start) / 1000000)) ms"
kill -CONT $hub

if [ $failed != 0 ]; then
    tail -n 30 ./*.log
fi
exit $failed
