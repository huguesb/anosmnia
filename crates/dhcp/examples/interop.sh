#!/bin/bash
# Checks the DHCP client and server against other implementations: dnsmasq,
# and udhcpc and dhcpcd if they are installed.
#
# Everything runs in private user, network, mount and process namespaces, so no
# packet leaves this script and all its processes end with it.
#
# Usage: interop.sh [DIRECTORY OF THE BUILT EXAMPLES]
set -u
if [ -z "${IN_NAMESPACE:-}" ]; then
    IN_NAMESPACE=1 exec unshare --user --map-root-user --net --mount --pid \
        --fork --kill-child --mount-proc "$0" "$@"
fi
BIN=$(realpath "${1:-$(dirname "$0")/../../../target/debug/examples}")
mount -t tmpfs tmpfs /run
mount -t sysfs sysfs /sys
mkdir /run/work
cd /run/work || exit 1

failed=0
ok() { echo "ok: $1"; }
bad() { echo "FAILED: $1"; failed=1; }
# Waits up to $1 seconds for a command to succeed.
within() {
    local end=$((SECONDS + $1)); shift
    until "$@" >/dev/null 2>&1; do
        [ $SECONDS -lt $end ] || return 1
        sleep 0.2
    done
}
check() {
    local name=$1 time=$2; shift 2
    if within "$time" "$@"; then ok "$name"; else bad "$name"; fi
}
address() { ip -n c -4 -o addr show dev eth0 | grep -q "inet $1"; }
seen() { grep -qE -- "$1" "$2"; }
# Fails once if a file has at least $1 lines that match $2.
count() { [ "$(grep -cE -- "$2" "$3")" -ge "$1" ]; }
# For use after a check that the file has the expected content otherwise.
unseen() { if seen "$2" "$3"; then bad "$1"; else ok "$1"; fi; }
stop() { kill "$1"; wait "$1" 2>/dev/null; }

# One switch with the server's side here, a client in "c" and a host that
# nobody knows about in "x".
ip link set lo up
ip link add lan type bridge
ip link set lan up
for n in c x; do
    ip netns add $n
    ip link add eth0 netns $n type veth peer name to-$n
    ip link set to-$n master lan up
    ip -n $n link set eth0 up
    ip -n $n link set lo up
done
ip -n c link set eth0 address 02:00:00:00:00:0c
ip addr add 10.7.0.1/24 dev lan

echo "== our client, dnsmasq as server"
dnsmasq_server() {
    dnsmasq --no-daemon --conf-file=/dev/null --port=0 \
        --interface=lan --bind-interfaces --dhcp-authoritative --log-dhcp \
        --dhcp-leasefile=/run/work/leases --no-ping \
        --dhcp-option=option:dns-server,10.7.0.53 "$@" >>dnsmasq.log 2>&1 &
    server=$!
}
client() {
    ip netns exec c "$BIN/dhcp_client" eth0 --state state "$@" >>client.log 2>&1 &
    client=$!
}
: >client.log
client
sleep 1
dnsmasq_server --dhcp-range=10.7.0.50,10.7.0.59,2m --dhcp-option=option:T1,4 \
    --dhcp-option=option:T2,9
check "lease after the server starts late" 10 address 10.7.0.5
check "default route" 1 sh -c 'ip -n c route | grep -q "default via 10.7.0.1"'
check "renews by unicast" 10 count 2 "lease 10.7.0.5" client.log
check "asks for a router" 1 seen "requested options:.*router" dnsmasq.log
unseen "does not ask for DNS servers" "requested options:.*dns-server" dnsmasq.log

stop $client
: >client.log
client
check "keeps its lease when restarted" 2 seen "lease 10.7.0.5" client.log
unseen "without asking" "send to 255" client.log
stop $client
ip -n c addr flush dev eth0
: >client.log
client --rebooted
check "confirms its lease after a reboot" 5 address 10.7.0.5
if [ "$(grep -c "send to 255" client.log)" = 1 ]; then
    ok "with one request"
else
    bad "with one request"
fi

stop $server
rm -f leases
dnsmasq_server --dhcp-range=10.7.0.80,10.7.0.89,2m --dhcp-option=option:T1,4 \
    --dhcp-option=option:T2,9
check "is refused and gets a new address" 20 address 10.7.0.8
check "rebinds at a server that took over" 1 seen "lease lost" client.log
stop $client
stop $server

echo "== our server"
ours() {
    "$BIN/dhcp_server" lan --address 10.7.0.1/24 --pool 10.7.0.100-10.7.0.103 \
        --lease 20 --domain home.test --state server-state --names names \
        --fixed 02:00:00:00:00:0f=10.7.0.15=printer >>server.log 2>&1 &
    server=$!
}
fresh() {
    ip -n c addr flush dev eth0
    ip -n c link set eth0 address "$1"
    rm -f state
    : >client.log
}
: >server.log
ours
fresh 02:00:00:00:00:0c
client
check "our client gets a lease" 5 address 10.7.0.10
check "our client renews" 15 count 2 "^lease 10" client.log
stop $client

fresh 02:00:00:00:00:0f
client
check "fixed lease" 5 address 10.7.0.15/24
stop $client

# Another host takes the address that a new client would get.
fresh 02:00:00:00:00:0c
stop $server
rm -f server-state
taken=$(grep -m1 -oE "^probe [0-9.]*" server.log | cut -d' ' -f2)
ip -n x addr add "${taken:?no probe seen}/24" dev eth0
: >server.log
ours
client
check "avoids an address in use" 5 address 10.7.0.10
check "after finding it by probing" 1 count 2 "^probe" server.log
if address "$taken/"; then bad "gave out $taken"; else ok "did not give out $taken"; fi
stop $client
ip -n x addr flush dev eth0

if command -v udhcpc >/dev/null; then
    cat >udhcpc.sh <<'END'
#!/bin/sh
echo "$1 $ip/$mask router $router dns $dns domain $domain lease $lease"
[ "$1" = bound ] && ip addr replace "$ip/$mask" dev "$interface"
exit 0
END
    chmod +x udhcpc.sh
    fresh 02:00:00:00:00:10
    # Option 12, "Kitchen TV". udhcpc would cut the plain text at the space.
    ip netns exec c udhcpc -f -i eth0 -s ./udhcpc.sh -x 0x0c:4b69746368656e205456 \
        >udhcpc.log 2>&1 &
    other=$!
    check "udhcpc: lease" 8 seen "^bound 10.7.0.10./24 router 10.7.0.1 dns 10.7.0.1 domain home.test lease 20" udhcpc.log
    check "udhcpc: name" 1 seen "10.7.0.10. kitchen-tv" names
    check "udhcpc: renewal" 20 seen "^renew" udhcpc.log
    kill -USR2 $other
    check "udhcpc: release" 3 sh -c '! grep -q kitchen names'
    stop $other
    # Asks for an address of another network.
    fresh 02:00:00:00:00:10
    ip netns exec c udhcpc -f -q -n -i eth0 -s ./udhcpc.sh -r 192.168.99.9 >udhcpc.log 2>&1
    check "udhcpc: corrected address" 1 seen "^bound 10.7.0.10" udhcpc.log
else
    echo "skipped: udhcpc"
fi

if command -v dhcpcd >/dev/null; then
    mkdir -p /run/dhcpcd
    mount -t tmpfs tmpfs /var/lib
    mkdir -p /var/lib/dhcpcd
    dhcpcd_client() {
        ip netns exec c dhcpcd -B -4 -f /dev/null --script /bin/true -h laptop \
            "$@" eth0 >>dhcpcd.log 2>&1 &
        other=$!
    }
    fresh 02:00:00:00:00:11
    : >dhcpcd.log
    dhcpcd_client
    check "dhcpcd: lease" 15 seen "leased 10.7.0.10. for 20 seconds" dhcpcd.log
    check "dhcpcd: name" 1 seen "10.7.0.10. laptop" names
    check "dhcpcd: renewal" 15 count 3 "lease 10.7.0.10. .*laptop" server.log
    kill -KILL $other
    wait $other 2>/dev/null
    ip netns pids c | xargs -r kill
    ip -n c addr flush dev eth0
    : >dhcpcd.log
    dhcpcd_client
    check "dhcpcd: same address after a restart" 10 seen "leased 10.7.0.10" dhcpcd.log
    stop $other
else
    echo "skipped: dhcpcd"
fi

check "a name before the restart" 1 test -s names
mv names names-before
stop $server
ours
check "server restart keeps names" 3 cmp names names-before

if [ $failed != 0 ]; then
    tail -n 40 ./*.log
fi
exit $failed
