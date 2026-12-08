# Phase 4 — Red Team Findings: Command Link Flood

**Space Cyber Ground Station** · Run 1 · 2026-12-05 22:45 MST

## Setup

| Role | Host | Address |
|---|---|---|
| Satellite (flatsat) | Raspberry Pi 3, `flatsat:v3` in Docker | `10.0.0.104`, uplink UDP 5006 |
| Ground station (legitimate) | Laptop, `ground_station.py` | `10.0.0.38` |
| Attacker | Kali VM, `flood.py` (bridged) | `10.0.0.249` |

All hosts are on an isolated home lab LAN. The attacker targets only the
flatsat that this project built.

The attacker sent a flood of valid CCSDS `NOOP` telecommands at the flatsat's
uplink (UDP 5006). The v0 command link has no authentication, no sequence or
replay check, and no rate limit — this test exercises that.

```
python flood.py 1000 10      # ~200 pkt/s actual (sleep-paced), 1993 packets sent
```

## What happened

**1. Every attacker command was accepted.** The flatsat log shows telecommands
`#1961`–`#1992` all received `from 10.0.0.249: NOOP` and processed in order. The
satellite could not tell the attacker (`10.0.0.249`) from the real ground
station (`10.0.0.38`) — no source authentication exists on the link.

**2. The ground station's spoofing detector fired.** The console flagged every
attacker-induced acknowledgement as `UNEXPECTED ACK ... not sent by this
console`. This Phase 3 detection correctly identified acks for commands it never
issued — the signature of command spoofing.

**3. Legitimate telemetry degraded.** Link stats during the flood:

| Metric | Baseline (Phase 3) | During flood |
|---|---|---|
| Packets dropped | 0 | 109 |
| Telemetry loss | 0.0 % | 5.8 % |
| Sat command counter | ~6 | ~1998 (inflated by attack) |
| Battery (sim) | 7.78 V | 7.54 V |

**4. Not yet a full denial of service.** The legitimate uplink still succeeded
during the flood (`sent 5 ack 5 nak 0 no-ack 0`). At ~200 pkt/s the flatsat kept
servicing real commands. The DoS threshold is higher and remains to be measured
with an unthrottled flood.

## Evidence

| Screenshot | Shows |
|---|---|
| ![Ground station during flood](images/phase4_flood_groundstation.png) | Console flagging `??? UNEXPECTED ACK` for every spoofed command |
| ![Flatsat log during flood](images/phase4_flood_flatsat.png) | Flatsat accepting `TC #... from 10.0.0.249: NOOP` |
| ![Run 2 attacker](images/phase4_flood_run2.png) | Attacker terminal, run 2 — 2707 packets in 10 s |
| ![Post-attack dashboard](images/phase4_post_attack_dashboard.png) | Dashboard after both floods |

The two runs sent 1993 and 2707 packets over the same 10-second window
(~200–270 pkt/s). The rate is capped by `time.sleep()` overhead in the script,
not by the flatsat — an unthrottled version is needed to find the true DoS
threshold.

## After the attack (post-flood dashboard)

2026-12-05 22:51

| Field | Value | Reading |
|---|---|---|
| Mode | NOMINAL | Flatsat stayed up and healthy through both floods |
| Sat cmds | 4705 | ≈ 4700 attacker NOOPs + 5 legitimate commands |
| Unexpected | 4700 | Every attacker command was flagged by the console's spoof detector |
| Packets dropped / loss | 109 / 4.9 % | Telemetry degraded but link held |
| Battery / CPU temp | 7.68 V / 49.4 C | Within limits |
| Alarms | none | No limit breach triggered |
| Uplink | sent 5 ack 5 nak 0 no-ack 0 | Legitimate commands still succeeded during/after the attack |

**Takeaway:** at ~200–270 pkt/s the flood inflated counters (4700 spoofed
commands accepted) and cost ~5 % telemetry, but the flatsat remained NOMINAL and
kept servicing real commands — so this is successful unauthorized commanding and
link degradation, **not** a full denial of service. The detector's `unexpected =
4700` is a perfect 1:1 match to the attack volume: detection works, prevention
does not (Phase 5).

## SPARTA mapping

| Finding | Technique (type) |
|---|---|
| Accepted commands from an unauthorized host | Spoofing / unauthorized commanding |
| Command counter climbs with no sequence check | Replay (no freshness check) |
| Flood degrades telemetry, inflates counters | Denial of service / link degradation |

## Phase 5 — planned fixes (to re-test against this same flood)

- HMAC-SHA256 authentication tag on every telecommand → reject unsigned/forged
- Monotonic sequence counter + replay window → reject replays and stale packets
- Per-source rate limit on the uplink → blunt the flood
- Emit a detection event to Wazuh (Jarvis) on each rejected command

Success for Phase 5 = this exact flood produces rejected commands and a SIEM
alert instead of accepted NOOPs.
