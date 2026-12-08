# Space Cyber Ground Station

A Python ground station and a simulated satellite ("flatsat") on a Raspberry Pi,
built to learn space cyber operations end to end: telemetry, CCSDS
telecommanding, mission-ops tooling, and a red-team / blue-team lab against
the command link.

![Flatsat architecture](docs/images/flatsat-architecture.jpg)

**Design rule:** the RTL-SDR is **receive-only**, and transmitting to a
satellite you don't own is illegal. So the project splits in two:

- **Real downlink:** track and receive real satellites with the NESDR SDR.
- **Simulated uplink:** build your own "satellite" (the Pi flatsat), then
  command it, attack it, and defend it in an isolated lab.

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
| **5. Blue team** | HMAC-SHA256 auth, replay window, rate limit, Wazuh alerts | 🔜 Next |
| **6. Real RF (stretch)** | Swap Wi-Fi for 433.92 MHz ISM radios | Planned |

The flatsat flight software runs as a Docker container on the Pi
(`flatsat:v3`, host networking, auto-restart).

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

---

## Lab layout

```
 LAPTOP (Mission Control)                     RASPBERRY PI 3 (Flatsat)
 ┌───────────────────────┐   "space link"   ┌────────────────────────┐
 │ ground_station.py     │ ── UDP/Wi-Fi ──▶ │ Docker: flatsat:v3     │
 │  dashboard / passes   │ ◀── telemetry ── │  command handler + acks│
 │  CCSDS packet builder │                  │  housekeeping TM @ 1 Hz│
 │  logs/ → SIEM later   │                  │  on-board event log    │
 │ NESDR: spectrum watch │                  │                        │
 └───────────────────────┘                  └────────────────────────┘
                   ▲
                   │ monitor / attack (Phase 4+)
         ┌─────────────────────┐
         │ KALI VM + ALFA      │  ← adversary
         │ Flipper Zero (RF)   │
         └─────────────────────┘
```

| Link | Port | Format |
|---|---|---|
| Downlink (Pi → laptop) | UDP 5005 | JSON (`tm`, `ack`, `hk`, `log` packets) |
| Uplink (laptop → Pi) | UDP 5006 | CCSDS Space Packets, APID 0x064 |

## Hardware

| Device | Role |
|---|---|
| Nooelec NESDR Smart v5 (RTL-SDR, 0.5 PPM TCXO) | Ground station receiver: spectrum watch + real satellite downlink (receive-only) |
| Raspberry Pi 3 | The flatsat, running the flight software in Docker |
| Laptop (Windows, Python) | Mission control + SDR host |
| ALFA AWUS036ACM | Attacker radio in the Kali VM (monitor mode + injection) |
| Flipper Zero (CC1101) | Sub-GHz capture/replay for the Phase 6 spoofing demo |

---

## The satellite — `flatsat/flatsat_v3.py`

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
Phase 5 fixes it.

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

## Repo layout

```
flatsat/       flight software, Dockerfile, telecommand reference (runs on the Pi)
ground/        mission ops console (runs on the laptop)
docs/          Phase 4 findings, restart runbook, images
sample-logs/   logs from the first real Pi ↔ laptop session
```

## Roadmap

- **Phase 5:** HMAC-SHA256 tag on every telecommand, monotonic sequence counter + replay window, per-source rate limit, detection events to Wazuh — then re-run the Phase 4 flood
- **Phase 6:** 433.92 MHz FCC Part 15 ISM radios so the NESDR sees the uplink on the waterfall
- SDR side: `skyfield` pass prediction, `pyrtlsdr` capture, `rich` CLI

## Ethics

All attacks in this repo target only the flatsat built for this project, on an
isolated lab network. The SDR is used receive-only.

## License

MIT — see [LICENSE](LICENSE).
