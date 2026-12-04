#!/usr/bin/env bash
# Checks the paths a client needs to join a LiveKit room. Run it on the VPS,
# on an office laptop, and on a phone hotspot; every line should say OK.
# See OFFICE_NETWORK_FIX.md.
set -u
LK_HOST="${LK_HOST:-lk.eibstratoc.com}"
TURN_HOST="${TURN_HOST:-turndilarion.eibstratoc.com}"
fail=0

ok()  { printf 'OK    %s\n' "$1"; }
bad() { printf 'FAIL  %s\n' "$1"; fail=1; }

ip=$( (getent hosts "$LK_HOST" 2>/dev/null || dscacheutil -q host -a name "$LK_HOST" 2>/dev/null) | awk '/^[0-9]/{print $1; exit} /ip_address/{print $2; exit}')
echo "$LK_HOST resolves to ${ip:-?}  (office should get 172.16.100.43, outside 41.242.60.238)"

body=$(curl -sS -m 8 "https://$LK_HOST/" 2>&1)
[ "$body" = "OK" ] && ok "signalling https://$LK_HOST/" || bad "signalling https://$LK_HOST/ -> $body"

code=$(curl -s -m 8 -o /dev/null -w '%{http_code}' "https://$LK_HOST/rtc/validate")
[ "$code" = "401" ] && ok "LiveKit /rtc reachable (401 without a token is expected)" || bad "LiveKit /rtc -> HTTP $code"

tcp() { nc -z -w 5 "$1" "$2" >/dev/null 2>&1 && ok "$3 ($1:$2/tcp)" || bad "$3 ($1:$2/tcp)"; }
tcp "$LK_HOST" 7881 "ICE over TCP"
tcp "$TURN_HOST" 5351 "LiveKit TURN/TLS"
tcp "$TURN_HOST" 5349 "coturn TLS"

# UDP cannot be proven with nc; a STUN binding request to coturn can.
if command -v python3 >/dev/null; then
  python3 - "$TURN_HOST" <<'EOF' && ok "STUN/UDP 3478 answers" || bad "STUN/UDP 3478 no answer"
import os, socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(4)
s.sendto(b"\x00\x01\x00\x00\x21\x12\xa4\x42" + os.urandom(12), (sys.argv[1], 3478))
sys.exit(0 if s.recv(512)[:2] == b"\x01\x01" else 1)
EOF
fi

exit $fail
