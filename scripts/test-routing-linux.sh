#!/usr/bin/env bash
set -euo pipefail

work=$(mktemp -d)
router="wdtt-route-$$"
client="wdtt-client-$$"
cleanup() {
    local status=$?
    if [[ "$status" != 0 && -f "$work/xray.log" ]]; then cat "$work/xray.log" >&2; fi
    for ns in "$client" "$router"; do
        ip netns pids "$ns" 2>/dev/null | xargs -r kill || true
        ip netns del "$ns" 2>/dev/null || true
    done
    rm -r -- "$work"
}
trap cleanup EXIT

ip netns add "$router"
ip netns add "$client"
ip link add wdtt-rtest0 netns "$router" type veth peer name wdtt-ctest0 netns "$client"
ip -n "$router" addr add 10.66.0.1/24 dev wdtt-rtest0
ip -n "$client" addr add 10.66.0.2/24 dev wdtt-ctest0
ip -n "$router" addr add 198.51.100.77/32 dev lo
ip -n "$router" link set lo up
ip -n "$router" link set wdtt-rtest0 up
ip -n "$client" link set wdtt-ctest0 up
ip -n "$client" route add 198.51.100.77 via 10.66.0.1

ip netns exec "$router" env WDTT_PROTOCOL_DIR="$work/protocols" python3 - "$work" <<'PY'
import json
from pathlib import Path
import sys
sys.path.insert(0, '/usr/local/lib/wdtt')
import protocols

folder = Path(sys.argv[1])
protocols.apply_routes([('wdtt-rtest0', '10.66.0.0/24', 21000)])
config = {
    'log': {'loglevel':'warning'},
    'inbounds': [protocols.transparent_inbound('vpn-wdtt', 21000)],
    'outbounds': [{'tag':'blocked', 'protocol':'blackhole'}, {'tag':'direct', 'protocol':'freedom'}],
    'routing': {'rules': [{'type':'field','inboundTag':['vpn-wdtt'],'port':'18080','outboundTag':'direct'}]},
}
(folder/'xray.json').write_text(json.dumps(config))
(folder/'index.html').write_text('wdtt-direct')
PY
for port in 18080 18081; do
    ip netns exec "$router" python3 -m http.server "$port" --bind 198.51.100.77 --directory "$work" >"$work/http-$port.log" 2>&1 &
done
xray=/usr/local/wdtt-xray/bin/xray-linux-amd64
ip netns exec "$router" "$xray" run -c "$work/xray.json" >"$work/xray.log" 2>&1 &
sleep 1
assert_routes() {
    test "$(ip netns exec "$client" curl -fsS --noproxy '*' --max-time 5 http://198.51.100.77:18080/)" = wdtt-direct
    if ip netns exec "$client" curl -fsS --noproxy '*' --max-time 3 http://198.51.100.77:18081/; then
        echo 'A blocked connection bypassed Xray' >&2
        return 1
    fi
}
assert_routes
ip netns exec "$router" iptables -t mangle -D PREROUTING -j WDTT_PANEL
ip netns exec "$router" env WDTT_PROTOCOL_DIR="$work/protocols" python3 - <<'PY'
import sys
sys.path.insert(0, '/usr/local/lib/wdtt')
import protocols
protocols.ensure_route_hooks()
PY
assert_routes
printf 'Xray direct, blocked and restored firewall hooks: OK\n'
