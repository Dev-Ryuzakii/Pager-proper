# TURN / WebRTC relay setup

Calls use WebRTC. When both peers sit behind symmetric NAT (most mobile carriers),
STUN alone cannot make a path and the call connects but carries no audio. A TURN
relay fixes that, so this box is a hard dependency for reliable calling.

## Layout

Two coturn instances run side by side, because coturn ignores static `user=`
entries once `use-auth-secret` is on:

| Instance | Ports            | Auth                        | Used by |
|----------|------------------|-----------------------------|---------|
| legacy   | 3478, 5349 (TLS) | static `dilarion:dilarion2026` | already-released Android/desktop builds |
| rest     | 3479, 5350 (TLS) | ephemeral HMAC (TURN REST)  | new builds via `GET /webrtc/ice-servers` |

Relay port ranges are disjoint: legacy `49160-49300`, rest `49301-49500`.

The MikroTik router in front of this host allows any number of NAT rules — one
per protocol/port. Keep the existing TCP dst-nat rule for the VPS and ADD UDP
rules alongside it; do not edit the TCP rule. Forward UDP 3478, 3479 and
49160-49500 to 172.16.100.43. Never change the TCP rule to a wide UDP range —
that was what took web/API/SSH offline.

Retire the legacy instance once released builds with the old hardcoded credential
are out of circulation — that password is extractable from any APK, so anyone can
spend your bandwidth through it. `user-quota` / `total-quota` in the config caps
the damage until then.

## Install

On the VPS, as root:

```bash
REALM=turndilarion.eibstratoc.com ./install-coturn.sh
```

It prints a generated `TURN_AUTH_SECRET`. Put it in the backend environment:

```
TURN_REALM=turndilarion.eibstratoc.com
TURN_AUTH_SECRET=<printed secret>
TURN_REST_PORT=3479
TURN_REST_TLS_PORT=5350
```

Restart the API. `GET /webrtc/ice-servers` then returns TURN entries; without the
secret it logs a warning and serves STUN only, and clients quietly fall back to
their built-in list.

## DNS

`turndilarion.eibstratoc.com` must be an **A record straight to the VPS IP with
Cloudflare proxying OFF** (grey cloud). A proxied record breaks both UDP relay and
the certificate issuance below.

## Behind NAT

This VPS has no public address of its own — it holds `172.16.100.43` and the
public `41.242.60.238` lives on an upstream router. Two consequences:

1. The router must forward **`49160-49500` to `172.16.100.43`**. Forwarding only
   TCP looks fine to `nc` and to a browser, and still fails every call: WebRTC
   media is UDP. Keep the range narrow — a `0-65535` rule also swallows 22, 80
   and 443, which takes SSH and the API down.
2. `external-ip` must use the `PUBLIC/PRIVATE` form
   (`external-ip=41.242.60.238/172.16.100.43`). With only the public address,
   coturn cannot bind; with only the private one, it hands peers an unroutable
   relay candidate. `install-coturn.sh` detects this and writes it automatically.

Diagnosing a suspected block — send probes from an outside machine:

```bash
python3 - <<'EOF'
import socket, struct, os, time
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
for _ in range(30):
    for p in (3478, 3479):
        s.sendto(struct.pack('!HHI', 1, 0, 0x2112A442) + os.urandom(12), ('41.242.60.238', p))
    time.sleep(1)
EOF
```

and watch on the VPS:

```bash
sudo tcpdump -ni any 'udp port 3478 or udp port 3479' -c 10
```

Nothing captured = blocked upstream, not on this host.

## Verify

From a machine that is *not* the VPS:

```bash
./verify-turn.sh turndilarion.eibstratoc.com "$TURN_AUTH_SECRET"
```

Both sections must print `PASS` — that means a relay allocation succeeded, which
is the thing a call actually needs.

Browser-side cross-check: https://icetest.info or webrtc.github.io/samples/src/content/peerconnection/trickle-ice/ —
enter the TURN URL and credentials, and confirm at least one candidate of type
`relay` appears. `srflx` only means STUN works and TURN does not.

## Live checks

```bash
systemctl status coturn-legacy coturn-rest
tail -f /var/log/coturn/turnserver-rest.log      # allocations appear here
ss -lunp | grep turnserver                       # UDP listeners
```

Common failures:

- **`401` loops in the log** — client clock skew or a wrong/rotated
  `TURN_AUTH_SECRET`. REST usernames carry an expiry timestamp.
- **Allocation succeeds, no audio** — the relay UDP range is blocked upstream.
  Open `49160-49500/udp` in the provider's firewall too, not just `ufw`.
- **TLS listener dead** — certs missing at `/etc/coturn/certs/`. The plain 3478 /
  3479 listeners still work; `turns:` does not.

## Firewall

On the MikroTik router, keep the existing TCP dst-nat rule for 41.242.60.238 and
add these UDP dst-nat rules, all to 172.16.100.43:

```
udp 3478            control (legacy)
udp 3479            control (rest)
udp 49160-49500     relay media (leave "to ports" blank to preserve the port)
```

## Meetings can't connect ("Can't reach the server", black tile on the other side)

Signalling (WebSocket) and media (ICE) are separate. When signalling works and
media doesn't, the other people see you join, you see an error, and they keep a
dead tile. Media needs ONE of these paths to work end to end. Found 2026-12-01:

1. **`turndilarion.eibstratoc.com` pointed at `41.242.60.243`, but coturn only
   answers on `41.242.60.238`.** Every TURN relay the API handed out was dead.
   Fix DNS: A record `turndilarion` -> `41.242.60.238`, proxy OFF. Until DNS
   is fixed, set `TURN_PUBLIC_IP=41.242.60.238` in the backend `.env`; the API
   then also hands out `turn:41.242.60.238:3479` URLs, which skip DNS.
2. **LiveKit guessed its public IP** (`use_external_ip: true`). Behind this
   router the guess is the OUTBOUND address, not the one forwarded inbound.
   `livekit/livekit.yaml` now pins `node_ip: 41.242.60.238` and uses one UDP
   port (7882) instead of 50000-60000.
3. **coturn refused to relay to the SFU** because LiveKit lives on a private
   address (`denied-peer-ip=172.16.0.0-172.31.255.255`). Both coturn configs
   now carry `allowed-peer-ip=172.16.100.43`.
4. **LiveKit's built-in TURN** is enabled (UDP 3481, TLS 5351). It relays
   inside the SFU, so it works even when nothing above does.

Router (MikroTik) dst-nat to `172.16.100.43`, ADD these, don't edit the
existing TCP rule: UDP 7882, UDP 3481, TCP 5351 (TCP 7880/7881 already work).

On the VPS:

```bash
cd ~/Pager-proper && git pull
sudo sed -i '/^denied-peer-ip=172.16.0.0-172.31.255.255$/a allowed-peer-ip=172.16.100.43' /etc/coturn/turnserver-rest.conf /etc/coturn/turnserver-legacy.conf
sudo systemctl restart coturn-rest coturn-legacy
cd livekit && docker compose up -d livekit      # picks up livekit.yaml + cert mount
echo 'TURN_PUBLIC_IP=41.242.60.238' >> ../.env && bash ../scripts/deploy_backend_update.sh
```

Check from a machine OUTSIDE the office network (a phone hotspot):
<https://livekit.io/connection-test> with a token from the app, or join a
meeting with Wi-Fi off. Desktop logs `[livekit] connected on attempt N via …`
whenever the first route failed, which tells you which path is still broken.
