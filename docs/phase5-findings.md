# Phase 5 — Blue Team Findings: AES-256-GCM Command Authentication

**Space Cyber Ground Station** · Run on the real Pi ↔ laptop link · 2026-12-09, ~00:20–01:15 MST

## Setup

| Role | Host | Address |
|---|---|---|
| Satellite (flatsat) | Raspberry Pi 3, `flatsat/flatsat_secure.py` (python3, not yet Docker) | `10.0.0.104`, uplink UDP 5006 |
| Ground station (legitimate) | Laptop, `ground/console_secure.py` | `10.0.0.38` |
| Attacker | Kali VM, `red-team/attack_test.py` (no key) | `10.0.0.249` |

All hosts are on an isolated home lab LAN. The attacker targets only the
flatsat that this project built.

## What the defense does

- Every telecommand carries an AES-256-GCM tag over the CCSDS header, a
  security header (key id + 64-bit counter), and the encrypted command
  (`tc_auth.py`). Unsigned, forged or tampered commands are dropped.
- **Anti-replay:** the flatsat accepts only a counter higher than the last one
  it accepted, and saves it to `state/last_counter` so a restart does not
  reopen old commands.
- **Authenticated ACKs:** the console drops any ACK without a valid tag.
- Rejected commands get no reply (no flood amplification), are counted in
  telemetry (`auth_rej`, `replay_rej`) and written as JSON lines for Wazuh.

## Result

| Attack (from 10.0.0.249) | Sent | Flatsat result | Executed |
|---|---|---|---|
| Spoof: unsigned Phase 3 NOOP (7 B) | 20 | REJECTED NO_AUTH | 0 |
| Forge: right layout, random tag (32 B) | 20 | REJECTED BAD_TAG | 0 |
| Replay: real captured command | 5 | REJECTED REPLAY | 0 |
| Tamper: real command with one bit flipped | 1 | REJECTED BAD_TAG | 0 |
| Flood: 1000 unsigned NOOPs (18.2 s on the real link, ~55 pkt/s) | 1000 | REJECTED NO_AUTH | 0 |
| Fake ACK to the console (SET_MODE SAFE) | 1 | Console: `??? FORGED ACK dropped` | — |

**1046 sent → 1046 rejected, 0 executed.**

Flatsat counters since its last start (`hk`): `auth_rej 1081`, `replay_rej 5`,
`cmd_count 1` (the only executed command was the console's own `hk`). The
extra 20 NO_AUTH + 20 BAD_TAG came from an earlier partial run.

**Replay protection survives a restart.** The replayed command was accepted
*before* the flatsat was restarted. After the restart the flatsat loaded the
saved counter and still rejected all 5 replays.

## Cost on the Pi 3

| Measure | Value |
|---|---|
| Verify one valid TC (AES-256-GCM decrypt + tag check) | **0.043 ms** (`tc_auth.py bench`, 2000 runs, on the Pi) |
| Seal one TC | 0.040 ms |
| ACK seal + verify | 0.181 ms |
| Average verify, live, all packets (valid + rejected, under load) | 0.109 ms over 1087 packets |
| Bytes per NOOP | 7 → 32 (+25: 9 B security header + 16 B tag) |
| Command round trip (console → Pi → ACK) | 109 ms for `hk`; Wi-Fi dominates, crypto is < 0.2 ms of it |
| Pi state during the test | CPU 47.2 °C, load 0.14, 553 MB free, mode NOMINAL |

Authentication costs well under a millisecond per command on a $35 flight
computer. The link, not the crypto, sets command latency.

## Before vs after

| | Phase 4 (no auth, Dec 5) | Phase 5 (AES-256-GCM, Dec 9) |
|---|---|---|
| Rogue commands executed | 4,700 of 4,700 | 0 of 1,046 |
| Replay of a real command | accepted | rejected, even after a flatsat restart |
| Fake ACK | not checked | detected and dropped |
| Bytes per NOOP | 7 | 32 (+25) |
| Flight-computer cost per command | — | 0.043 ms verify |

## Still to do

- Run the flatsat as `flatsat:v5` in Docker (`flatsat/Dockerfile.v5`)
- Wazuh: load `blue-team-planned/wazuh_flatsat_rules.xml`, test with `wazuh-logtest`
  against `state/flatsat_alerts.json`
- Repeat the measurements with post-quantum (ML-DSA) and hybrid signatures
