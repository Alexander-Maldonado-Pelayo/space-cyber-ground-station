# Space Cyber Ground Station

A Python ground station and a simulated satellite ("flatsat") on a Raspberry Pi,
built to learn space cyber operations end to end: telemetry, CCSDS
telecommanding, mission-ops tooling, and a red-team / blue-team lab against
the command link.

![System architecture](docs/images/architecture.png)

*Red team (Kali, top) attacks the flatsat; every rogue command is rejected. Dashed gray boxes are planned, not running. Diagram source: [`docs/images/architecture.mmd`](docs/images/architecture.mmd).*

**Design rule:** the RTL-SDR is **receive-only**, and transmitting to a
satellite you don't own is illegal. So the project splits in two:

- **Simulated uplink (built):** build your own "satellite" (the Pi flatsat),
  then command it, attack it, and defend it in an isolated lab. All flatsat
  traffic runs over UDP on the lab Wi-Fi.
- **Real downlink (planned):** track and receive real satellites with the
  NESDR SDR. The SDR is not wired into the flatsat pipeline yet.

This mirrors how professional space-cyber ranges work (Hack-A-Sat,
The Aerospace Corporation's SPARTA framework).

---

## Status

| Phase | Goal | Status |
|---|---|---|
| **1. Hello flatsat** | Pi sends telemetry over UDP; laptop prints it | ✅ Done |
| **2. Commanding** | CCSDS telecommands change the flatsat's mode | ✅ Done (296 packets received, 1 dropped) |
| **3. Mission ops console** | One window: acks, housekeeping, log dump, passes, alarms, logging | ✅ Done (5/5 commands acked in 8–16 ms, 0 TM dropped) |
| **4. Red team** | Attack the unauthenticated v0 uplink | ✅ Flood done ([findings](docs/phase4-findings.md)) |
| **5. Blue team** | AES-256-GCM authenticated telecommands + ACKs, anti-replay counter, Wazuh-ready alerts | ✅ Done on the real link ([findings](docs/phase5-findings.md)) |
| **6. Real RF (stretch)** | Swap the Wi-Fi link for 433.92 MHz ISM radios (a link change, not a defense) | Planned |
| **SDR downlink** | `skyfield` pass prediction + NESDR capture of real satellites | Planned |

The Phase 3 flight software runs as a Docker container on the Pi
(`flatsat:v3`, host networking, auto-restart). The Phase 5 flatsat was tested
with `python3`; its container (`flatsat/Dockerfile.v5`) is ready but not yet
deployed. The Wazuh rules are written but the SIEM is not deployed yet.

### Phase 4 highlight

A Kali VM flooded the flatsat with ~4,700 spoofed `NOOP` telecommands. The
flatsat accepted all of them (no authentication on v0), and the ground
station's **unexpected-ack detector flagged all 4,700** — a 1:1 match.
Telemetry degraded ~5 %, but the flatsat stayed NOMINAL: unauthorized
commanding and link degradation, not a full DoS. Detection works; prevention
is Phase 5.

| Ground station during the flood | Flatsat accepting spoofed commands |
|---|---|
| ![Ground station](docs/images/phase4_flood_groundstation.png) | ![Flatsat log](docs/images/phase4_flood_flatsat.png) |

### Phase 5 highlight

The same attacks were re-run against the secured flatsat (AES-256-GCM).
**1,046 attack packets sent, 1,046 rejected, 0 executed**: spoofed, forged,
replayed, tampered and flooded commands were all dropped, and a fake ACK was
caught by the console. Replay protection held even after a flatsat restart.
Verifying a command costs **0.043 ms** on the Pi 3, for +25 bytes per packet.

| | Phase 4 (no auth) | Phase 5 (AES-256-GCM) |
|---|---|---|
| Rogue commands executed | 4,700 of 4,700 | 0 of 1,046 |
| Replay of a real command | accepted | rejected (even after restart) |
| Fake ACK | not checked | detected and dropped |

---

## Lab layout

```mermaid
flowchart LR
    subgraph LAPTOP["Laptop · mission control (10.0.0.38)"]
        GS["ground/ground_station.py<br/>console, dashboard, CCSDS TC builder,<br/>ack checks, link tracking, CSV/session logs"]
        CS["ground/console_secure.py<br/>Phase 5 wrapper: seals TCs, verifies ACKs"]
        CS -->|imports| GS
    end
    subgraph PI["Raspberry Pi 3 · flatsat (10.0.0.104)"]
        FS3["flatsat/flatsat_v3.py<br/>Phase 3, Docker flatsat:v3<br/>no auth"]
        FS5["flatsat/flatsat_secure.py<br/>Phase 5, AES-256-GCM verify,<br/>anti-replay counter, signed ACKs"]
        ST[("state/<br/>last_counter,<br/>flatsat_alerts.json")]
        FS5 --> ST
    end
    subgraph KALI["Kali VM · adversary (10.0.0.249)"]
        ATK["red-team/attack_test.py<br/>spoof, forge, replay,<br/>tamper, flood, fake ACK"]
    end
    subgraph SECRETS["Secrets · local only, NOT in this repo"]
        KEY{{"flatsat.key (AES-256)<br/>laptop + Pi only, gitignored"}}
    end
    subgraph BLUE["Blue team · planned, not deployed"]
        WZ["blue-team-planned/wazuh_flatsat_rules.xml<br/>Wazuh SIEM"]
    end

    CS -->|"TC: CCSDS + AES-GCM tag<br/>UDP 5006"| FS5
    FS5 -->|"TM, HK, signed ACKs (JSON)<br/>UDP 5005"| CS
    ATK -.->|"rogue TCs, UDP 5006<br/>all REJECTED"| FS5
    ATK -.->|"fake ACK, UDP 5005<br/>dropped"| CS
    KEY -.- CS
    KEY -.- FS5
    ST -.->|"JSON alerts"| WZ
```

All flatsat traffic is UDP over the lab Wi-Fi. The NESDR SDR (real-satellite
downlink) and the 433.92 MHz radios are planned and not part of this path yet.

| Link | Port | Format |
|---|---|---|
| Downlink (Pi → laptop) | UDP 5005 | JSON (`tm`, `ack`, `hk`, `log` packets); Phase 5 ACKs carry an `auth` GMAC tag |
| Uplink (laptop → Pi), Phase 3 | UDP 5006 | CCSDS Space Packets, APID 0x064, no auth |
| Uplink (laptop → Pi), Phase 5 | UDP 5006 | CCSDS header + security header (key id, 64-bit counter) + AES-256-GCM encrypted command + 16 B tag |

## Hardware

| Device | Role |
|---|---|
| Nooelec NESDR Smart v5 (RTL-SDR, 0.5 PPM TCXO) | Planned: real satellite downlink and spectrum watch (receive-only) |
| Raspberry Pi 3 | The flatsat, running the flight software in Docker |
| Laptop (Windows, Python) | Mission control + SDR host |
| ALFA AWUS036ACM | Attacker radio in the Kali VM (monitor mode + injection) |
| Flipper Zero (CC1101) | Sub-GHz capture/replay for the Phase 6 spoofing demo |

---

## The satellite — `flatsat/flatsat_v3.py`

![Flatsat subsystems](docs/images/flatsat-architecture.jpg)

**Modes:** `NOMINAL`, `SAFE`, `PAYLOAD`, `DETUMBLE`

**Telemetry (1 Hz):** sequence, mode, uptime, real CPU temperature, simulated
battery voltage, command counter, last command.

| Command | Code | Effect |
|---|---|---|
| `NOOP` | 0x01 | Ping, increments counter |
| `SET_MODE` | 0x02 | Change mode (1-byte arg 0–3) |
| `PAYLOAD_ON` / `PAYLOAD_OFF` | 0x04 / 0x05 | Toggle the payload |
| `REBOOT` | 0x06 | Restart flight software state |
| `GET_HK` | 0x07 | Downlink a full housekeeping report |
| `DUMP_LOG` | 0x08 | Downlink the last 50 on-board events |

Every command gets an ack: `ACCEPTED`, or `REJECTED` with the reason (bad
version, not a telecommand, wrong APID, length mismatch, bad mode, unknown
function code).

**Pass simulation:** `--pass ON,OFF` keeps the satellite in view for ON
seconds, then out of view for OFF seconds. Out of view it sends nothing and
loses uplinked commands, but keeps logging on board.

**Packet format:** CCSDS Space Packets built by hand with `struct`. Example:
`10 64 c0 01 00 01 02 01` = telecommand, APID 0x064, sequence 1, `SET_MODE`,
mode 1 (SAFE). Full card: [`flatsat/TC_REFERENCE.txt`](flatsat/TC_REFERENCE.txt).

**Known weakness (on purpose):** v0 has no authentication and no sequence
check, so replayed or spoofed packets are accepted. Phase 4 attacks it;
Phase 5 fixes it with `flatsat/flatsat_secure.py`.

## Phase 5 security — `tc_auth.py`

**Red team vs blue team:** `red-team/` is the attacker (Kali). The defense is
the AES-GCM code in `flatsat/` and `ground/`, which is running. The Wazuh SIEM
in `blue-team-planned/` is defensive monitoring that is written but **not
deployed**. The AES key (`flatsat.key`) is generated locally, lives only on
the laptop and the Pi, and is never committed.

`tc_auth.py` is shared by both sides (an identical copy lives in `flatsat/`
and `ground/`). It needs `pip install cryptography`.

- **AES-256-GCM** over each telecommand (SDLS-style): the CCSDS header and
  security header are authenticated, the command is encrypted and
  authenticated. Separate HKDF-derived keys for telecommands and ACKs.
- **Anti-replay:** 64-bit counter, never reused; the flatsat rejects any
  counter at or below the last accepted one and saves it across restarts.
- **Authenticated ACKs:** the console drops ACKs without a valid tag
  (`??? FORGED ACK dropped`).
- **Silent rejection:** bad commands get no reply; they are counted in
  telemetry (`auth_rej`, `replay_rej`) and logged as JSON for Wazuh
  (`blue-team-planned/wazuh_flatsat_rules.xml`, rules 100500–100510, mapped to SPARTA).

## The ground station — `ground/ground_station.py`

One window. A background thread receives telemetry while you type at `gs>`.

```
Satellite:  noop | mode <NOMINAL|SAFE|PAYLOAD|DETUMBLE> | payload on|off
            reboot | hk | dumplog
Ground:     status | watch | passes | tm on|off | help | quit
```

- **Command verification:** `ACK`, `NAK` + reason, or `NO ACK` after 3 s
- **Unexpected-ack detection:** flags acks for commands this console never sent (`??? UNEXPECTED ACK`), the first line of defense against replay and spoofing
- **Link tracking:** AOS/LOS, pass history, next-AOS estimate, dropped-packet count
- **Limit alarms:** battery < 7.0 V, CPU temp > 70 °C
- **Logging:** telemetry CSV, session log with commands in hex, on-board log dumps ([samples](sample-logs/))

```text
==========================================================
 SPACE CYBER GROUND STATION      2026-11-28 19:58:11
==========================================================
 Link        AOS (in contact)       last packet 0.1s ago
 Pass        #1   next AOS -
 Packets     rx 67   dropped 0   loss 0.0%
----------------------------------------------------------
 Mode        SAFE           TM seq   138
 Battery     7.78 V         Uptime   138 s
 CPU temp    48.3 C         Sat cmds 6
 Last cmd    DUMP_LOG
 Alarms      none
----------------------------------------------------------
 Uplink      sent 5   ack 5   nak 0   no-ack 0   unexpected 0
==========================================================
```

---

## How to run

Standard library only on both sides. Python 3.10+.

**1. Pi — run the flatsat in Docker**
```bash
scp flatsat/flatsat_v3.py flatsat/Dockerfile <user>@<pi-ip>:~/flatsat/   # from the laptop
cd ~/flatsat
sudo docker build -t flatsat:v3 .
sudo docker run -d --name flatsat --network host --restart unless-stopped flatsat:v3 <laptop-ip>
sudo docker logs -f flatsat
```
Add `--pass 60,30` after the IP to simulate passes. Without Docker:
`python3 flatsat_v3.py <laptop-ip>`.

**2. Laptop — start the console**
```bash
python ground/ground_station.py <pi-ip>
```
Then at `gs>`: `noop`, `mode safe`, `hk`, `payload on`, `dumplog`, `watch`.

`--network host` keeps the real sender IP in the flatsat's logs, which the
Phase 4 analysis relies on. Troubleshooting: [restart runbook](docs/restart-runbook.md).

### Phase 5 (authenticated commands)

**1. Laptop — make one key, copy it to the Pi** (never commit it)
```bash
pip install cryptography
cd ground
python tc_auth.py genkey flatsat.key
scp flatsat.key ../flatsat/tc_auth.py ../flatsat/flatsat_secure.py <user>@<pi-ip>:~/flatsat/
```

**2. Pi — start the secured flatsat**
```bash
cd ~/flatsat && chmod 600 flatsat.key
sudo docker stop flatsat                 # only one flatsat may hold UDP 5006
python3 flatsat_secure.py <laptop-ip>    # needs python3-cryptography
```
Docker option: copy `Dockerfile.v5` too, then
`sudo docker build -f Dockerfile.v5 -t flatsat:v5 .` and run it with the key
mounted read-only (see the comments at the top of `Dockerfile.v5`).

**3. Laptop — secured console**
```bash
python console_secure.py <pi-ip>
```

**4. Kali — re-run the attacks** (your own flatsat only)
```bash
python3 red-team/attack_test.py <pi-ip> all "<hex of one real TX line from the console>"
```

## Repo layout

```
flatsat/       flight software v3 + Phase 5 secure version, tc_auth.py, Dockerfiles (runs on the Pi)
ground/        mission ops console + Phase 5 secure wrapper, tc_auth.py (runs on the laptop)
red-team/            OFFENSE: Phase 5 attack re-test (runs on the Kali VM, lab only)
blue-team-planned/   DEFENSE (not deployed yet): Wazuh rules for flatsat security events
docs/          Phase 4 and 5 findings, restart runbook, images
sample-logs/   logs from the first real Pi ↔ laptop session
```

## Roadmap

- **Phase 5 follow-ups:** run `flatsat:v5` in Docker; deploy Wazuh and validate the rules; repeat the measurements with post-quantum (ML-DSA) and hybrid signatures
- **Phase 6:** 433.92 MHz FCC Part 15 ISM radios so the NESDR sees the uplink on the waterfall
- SDR side: `skyfield` pass prediction, `pyrtlsdr` capture, `rich` CLI

## Ethics

All attacks in this repo target only the flatsat built for this project, on an
isolated lab network. The SDR is used receive-only.

## License

MIT — see [LICENSE](LICENSE).
