# Group calls / add-to-call / meetings fail on the office network

## Symptoms (Dec 2026 report)

- Group calls do not work.
- A 1:1 video call that adds a third person "turns into an audio call"
  (the call window shows only the avatar).
- Adding a third person ends the call.

All three are one failure. A 1:1 call is peer-to-peer: on the office LAN the
two clients talk straight to each other, so it works. Adding a person, a group
call, or a meeting moves everyone onto the LiveKit SFU (`wss://lk.eibstratoc.com`,
VPS `172.16.100.43`, public `41.242.60.238` on the MikroTik). LiveKit only
advertised the public IP, so office clients had to send media out to
`41.242.60.238` and back in through the router (hairpin NAT). The router does
not do that. The join gets as far as "Connecting…", media never arrives, the
window shows the avatar instead of video (the "turned into audio" report), and
after the retries the client gives up: "Couldn't connect to the call", and the
call ends for everyone.

Probed from outside the office on 2 Dec 2026:

| Check | Result |
|---|---|
| `https://lk.eibstratoc.com/` | `OK` (signalling up, TLS valid to Jan 2027) |
| TCP 7881, UDP 7882 on 41.242.60.238 | open from outside |
| TCP 5351 (LiveKit TURN/TLS) | **connection refused** |
| `https://apidilarion.eibstratoc.com/rtc` | 404 from the API (not LiveKit; fine as long as backend `LIVEKIT_URL=wss://lk.eibstratoc.com`) |

## Fix — do all three

### 1. LiveKit: advertise the LAN address too (VPS)

The prod container (`dilarion-livekit` on the cmdops VPS) mounts `/home/cmdops/Pager-proper/media/livekit.yaml`, NOT `livekit/livekit.yaml`. Its `rtc:` block must match `media/livekit.yaml` in this repo, which adds:

```yaml
  advertise_internal_ip: true
  ips:
    includes:
      - 172.16.100.0/24
```

Replace the `rtc:` block of the prod `/home/cmdops/Pager-proper/media/livekit.yaml`
(keep the prod `keys:` — they differ from this repo), then:

```bash
cd ~/Pager-proper/media
docker compose pull livekit
docker compose up -d livekit
docker compose logs --tail=50 livekit
```

The log must not complain about `advertise_internal_ip` (an old image ignores
it). The `ips.includes` filter stops LiveKit also offering Docker bridge
addresses (172.17.x) that nobody can reach.

### 2. MikroTik: let office clients reach the VPS by name (split DNS + hairpin)

Signalling and TURN go to hostnames that resolve to the public IP. Make the
office resolve them to the VPS directly (office DHCP must hand out the router as
DNS server):

```
/ip dns static add name=lk.eibstratoc.com address=172.16.100.43
/ip dns static add name=turndilarion.eibstratoc.com address=172.16.100.43
```

The TLS certificates still match because the names are unchanged.

Belt and braces for any client with its own DNS (8.8.8.8, DoH): a hairpin
masquerade so LAN → public IP → VPS works too. Replace `bridge` with the LAN
bridge/interface name and `172.16.100.0/24` with the office subnet:

```
/ip firewall nat add chain=srcnat src-address=172.16.100.0/24 dst-address=172.16.100.43 out-interface=bridge action=masquerade comment="hairpin to VPS"
```

(The existing dst-nat rules for 41.242.60.238 must not be limited to the WAN
`in-interface`, or the hairpin never matches. Use `dst-address=41.242.60.238`
instead.)

### 3. Fix LiveKit TURN over TLS (TCP 5351)

From outside, 5351 is refused. Either the router has no rule, or LiveKit is not
listening (cert mount failed). On the VPS:

```bash
sudo ss -ltnp | grep 5351            # LiveKit should be listening
docker compose logs livekit | grep -i turn
```

If it is listening, add the router rule:

```
/ip firewall nat add chain=dstnat dst-address=41.242.60.238 protocol=tcp dst-port=5351 action=dst-nat to-addresses=172.16.100.43 comment="LiveKit TURN TLS"
```

This is the fallback for people on Wi-Fi that blocks UDP (hotels, some carriers).

## Verify

Run `livekit/verify-livekit.sh` once from the VPS, once from an office laptop,
and once from a phone hotspot. Then the acceptance test:

1. A and B on a video call in the office. A adds C. All three see each other's
   video; nobody drops.
2. Same with a voice call: stays voice, nobody drops.
3. A group call started from a group chat connects.
4. Repeat 1 with C on mobile data.
