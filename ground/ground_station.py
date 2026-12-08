#!/usr/bin/env python3
"""ground_station.py - Phase 3 ground station console (one window).

Replaces running ground_rx.py and gs_cmd.py in two terminals.

usage: python ground_station.py <pi-ip>

A background thread receives telemetry on UDP 5005 while you type
commands at the gs> prompt. Events (AOS/LOS, acks, mode changes,
dropped packets, limit alarms) print above the prompt.

Satellite commands (sent as CCSDS telecommands to UDP 5006):
  noop | mode <NOMINAL|SAFE|PAYLOAD|DETUMBLE> | payload on|off
  reboot | hk (GET_HK) | dumplog (DUMP_LOG)

Ground commands (stay on the laptop):
  status     dashboard snapshot        watch    live dashboard (Ctrl+C to stop)
  passes     contact history           tm on|off  print every telemetry packet
  help       this list                 quit

Everything is logged to the logs/ folder:
  telemetry_<session>.csv   every telemetry packet
  session_<session>.log     commands sent (hex), acks, events
  onboard_<time>.txt        each DUMP_LOG received
"""
import csv
import json
import os
import socket
import struct
import sys
import threading
import time

TM_PORT = 5005
TC_PORT = 5006
FLATSAT_APID = 0x064
LOS_TIMEOUT = 5.0
ACK_TIMEOUT = 3.0
BATT_LOW_V = 7.0
TEMP_HIGH_C = 70.0

MODES = {"NOMINAL": 0, "SAFE": 1, "PAYLOAD": 2, "DETUMBLE": 3}
FC_NOOP, FC_SET_MODE = 0x01, 0x02
FC_PAYLOAD_ON, FC_PAYLOAD_OFF, FC_REBOOT = 0x04, 0x05, 0x06
FC_GET_HK, FC_DUMP_LOG = 0x07, 0x08

HELP = __doc__.split("Satellite commands")[1].split("Everything is logged")[0]
HELP = "Satellite commands" + HELP.rstrip()

lock = threading.Lock()
gs = {
    "in_contact": False,
    "last_rx": 0.0,
    "last_seq": None,
    "received": 0,
    "dropped": 0,
    "tm": {},                # latest telemetry packet
    "tm_echo": False,
    "pending": {},           # tc_seq -> (command text, time sent)
    "passes": [],            # dicts: aos, los, packets
    "alarms": set(),
    "log_parts": [],
    "sat_ip": None,
    "tc_sent": 0,
    "acked": 0,
    "rejected": 0,
    "no_ack": 0,
    "unexpected_acks": 0,
}

SESSION = time.strftime("%Y%m%d_%H%M%S")
os.makedirs("logs", exist_ok=True)
session_log = open(f"logs/session_{SESSION}.log", "a", encoding="utf-8")
tm_file = open(f"logs/telemetry_{SESSION}.csv", "a", newline="", encoding="utf-8")
TM_FIELDS = ["rx_time", "seq", "mode", "payload", "uptime_s", "cpu_temp_c", "batt_v",
             "cmd_count", "last_cmd"]
tm_csv = csv.DictWriter(tm_file, fieldnames=TM_FIELDS, extrasaction="ignore")
tm_csv.writeheader()

prompt_shown = False


def event(text, log=True):
    """Print a line above the gs> prompt and write it to the session log."""
    stamp = time.strftime("%H:%M:%S")
    line = f"[{stamp}] {text}"
    shown = color(f"[{stamp}] ", "dim") + color(text, event_color(text))
    if prompt_shown:
        print(f"\r{shown}\ngs> ", end="", flush=True)
    else:
        print(shown, flush=True)
    if log:
        session_log.write(line + "\n")
        session_log.flush()


def event_color(text):
    """Pick a color for an event line by what it starts with."""
    rules = [
        ("???", "magenta+bold"), ("!!!", "red+bold"), ("*** AOS", "green+bold"),
        ("*** LOS", "red+bold"), ("ACK", "green"), ("NAK", "red"),
        ("NO ACK", "red"), ("TX", "yellow"), ("MODE CHANGE", "cyan+bold"),
        ("PAYLOAD", "cyan+bold"), ("HOUSEKEEPING", "cyan"), ("ON-BOARD LOG", "cyan"),
        ("dropped", "yellow"), ("warning", "yellow"), ("alarm", "green"),
    ]
    for prefix, col in rules:
        if text.startswith(prefix):
            return col
    return None


# ---------- uplink ----------

def build_tc(seq, func_code, args=b""):
    data = bytes([func_code]) + args
    word1 = (0 << 13) | (1 << 12) | (0 << 11) | FLATSAT_APID
    word2 = (0b11 << 14) | (seq & 0x3FFF)
    return struct.pack(">HHH", word1, word2, len(data) - 1) + data


def parse_sat_command(words):
    """Typed words -> (func_code, args), or None if not a satellite command."""
    if words == ["NOOP"]:
        return FC_NOOP, b""
    if len(words) == 2 and words[0] == "MODE":
        if words[1] not in MODES:
            raise ValueError("modes: NOMINAL | SAFE | PAYLOAD | DETUMBLE")
        return FC_SET_MODE, bytes([MODES[words[1]]])
    if words == ["PAYLOAD", "ON"]:
        return FC_PAYLOAD_ON, b""
    if words == ["PAYLOAD", "OFF"]:
        return FC_PAYLOAD_OFF, b""
    if words == ["REBOOT"]:
        return FC_REBOOT, b""
    if words in (["HK"], ["GET_HK"]):
        return FC_GET_HK, b""
    if words in (["DUMPLOG"], ["DUMP_LOG"]):
        return FC_DUMP_LOG, b""
    return None


# ---------- downlink ----------

def handle_tm(tm, addr):
    seq = tm.get("seq")
    last = gs["last_seq"]
    if last is not None and isinstance(seq, int):
        if seq > last + 1:
            gap = seq - last - 1
            gs["dropped"] += gap
            event(f"dropped {gap} packet(s) before TM #{seq}")
        elif seq < last:
            event(f"TM sequence reset {last} -> {seq} (satellite rebooted?)")
    old_mode = gs["tm"].get("mode")
    if old_mode and tm.get("mode") != old_mode:
        event(f"MODE CHANGE {old_mode} -> {tm.get('mode')}")
    old_payload = gs["tm"].get("payload")
    if old_payload and tm.get("payload") != old_payload:
        event(f"PAYLOAD {old_payload} -> {tm.get('payload')}")
    gs["last_seq"] = seq
    gs["received"] += 1
    gs["tm"] = tm
    if gs["passes"]:
        gs["passes"][-1]["packets"] += 1
    check_limits(tm)
    tm_csv.writerow({"rx_time": time.strftime("%H:%M:%S"), **tm})
    tm_file.flush()
    if gs["tm_echo"]:
        event(f"TM #{seq} | {tm.get('mode')} | payload {tm.get('payload', '-')} | up={tm.get('uptime_s')}s "
              f"| {tm.get('cpu_temp_c')}C | {tm.get('batt_v')}V "
              f"| cmds={tm.get('cmd_count')} | last={tm.get('last_cmd')}", log=False)


def check_limits(tm):
    checks = [
        ("BATT_LOW", isinstance(tm.get("batt_v"), (int, float)) and tm["batt_v"] < BATT_LOW_V,
         f"battery {tm.get('batt_v')} V below {BATT_LOW_V} V"),
        ("TEMP_HIGH", isinstance(tm.get("cpu_temp_c"), (int, float)) and tm["cpu_temp_c"] > TEMP_HIGH_C,
         f"CPU temp {tm.get('cpu_temp_c')} C above {TEMP_HIGH_C} C"),
    ]
    for name, bad, text in checks:
        if bad and name not in gs["alarms"]:
            gs["alarms"].add(name)
            event(f"!!! ALARM {name}: {text}")
        elif not bad and name in gs["alarms"]:
            gs["alarms"].discard(name)
            event(f"alarm {name} cleared")


def handle_ack(pkt):
    tc_seq = pkt.get("tc_seq")
    status = pkt.get("status")
    if tc_seq is None:
        # The satellite could not even read the header, so nobody can match it.
        gs["unexpected_acks"] += 1
        event(f"??? NAK for an unreadable packet (src {pkt.get('src')}): "
              f"{pkt.get('reason')} - not sent by this console")
        return
    if tc_seq in gs["pending"]:
        text, sent = gs["pending"].pop(tc_seq)
        ms = int((time.time() - sent) * 1000)
        if status == "ACCEPTED":
            gs["acked"] += 1
            event(f"ACK  TC #{tc_seq} {text}: ACCEPTED ({ms} ms)")
        else:
            gs["rejected"] += 1
            event(f"NAK  TC #{tc_seq} {text}: REJECTED - {pkt.get('reason')}")
    else:
        # The satellite acted on a command this console did not send
        # (or sent and already gave up on). Phase 4 replay/spoofing shows up here.
        gs["unexpected_acks"] += 1
        what = pkt.get("cmd") or pkt.get("reason")
        event(f"??? UNEXPECTED ACK TC #{tc_seq} {what} {status} "
              f"(src {pkt.get('src')}) - not sent by this console")


def handle_hk(pkt):
    lines = ["HOUSEKEEPING (GET_HK)"]
    for k, v in pkt.items():
        if k != "type":
            lines.append(f"    {k:<13} {v}")
    event("\n".join(lines))


def handle_log(pkt):
    gs["log_parts"].append(pkt)
    if pkt.get("part") != pkt.get("of"):
        return
    parts = sorted(gs["log_parts"], key=lambda p: p.get("part", 0))
    gs["log_parts"] = []
    entries = [e for p in parts for e in p.get("entries", [])]
    got = len(parts)
    want = pkt.get("of")
    name = f"logs/onboard_{time.strftime('%Y%m%d_%H%M%S')}.txt"
    with open(name, "w", encoding="utf-8") as f:
        for e in entries:
            f.write(f"{e['t']}  up={e['up']:>5}s  {e['event']}\n")
    lines = [f"ON-BOARD LOG ({len(entries)} events, {got}/{want} parts) -> {name}"]
    lines += [f"    {e['t']}  up={e['up']:>5}s  {e['event']}" for e in entries]
    event("\n".join(lines))


def receiver():
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("0.0.0.0", TM_PORT))
    sock.settimeout(1.0)
    event(f"listening for telemetry on UDP {TM_PORT}")
    while True:
        try:
            data, addr = sock.recvfrom(8192)
        except socket.timeout:
            data = None
        with lock:
            now = time.time()
            # command verification timeouts
            for tc_seq, (text, sent) in list(gs["pending"].items()):
                if now - sent > ACK_TIMEOUT:
                    del gs["pending"][tc_seq]
                    gs["no_ack"] += 1
                    event(f"NO ACK TC #{tc_seq} {text} after {ACK_TIMEOUT:.0f}s")
            # loss of signal
            if gs["in_contact"] and now - gs["last_rx"] > LOS_TIMEOUT:
                gs["in_contact"] = False
                p = gs["passes"][-1]
                p["los"] = gs["last_rx"]
                event(f"*** LOS *** pass #{len(gs['passes'])} ended, "
                      f"{int(p['los'] - p['aos'])}s, {p['packets']} packets")
            if data is None:
                continue
            try:
                pkt = json.loads(data.decode())
            except (ValueError, UnicodeDecodeError):
                event(f"bad packet from {addr[0]}: {data[:40]!r}")
                continue
            gs["last_rx"] = now
            if not gs["in_contact"]:
                gs["in_contact"] = True
                gs["last_seq"] = None
                gs["passes"].append({"aos": now, "los": None, "packets": 0})
                event(f"*** AOS *** pass #{len(gs['passes'])}, telemetry from {addr[0]}")
            kind = pkt.get("type", "tm")      # Phase 2 flatsat has no "type"
            if kind == "tm":
                handle_tm(pkt, addr)
            elif kind == "ack":
                handle_ack(pkt)
            elif kind == "hk":
                handle_hk(pkt)
            elif kind == "log":
                handle_log(pkt)
            else:
                event(f"unknown packet type {kind!r} from {addr[0]}")


# ---------- satellite graphic ----------

USE_COLOR = "NO_COLOR" not in os.environ
C = {
    "reset": "\033[0m", "dim": "\033[2m", "bold": "\033[1m",
    "red": "\033[91m", "green": "\033[92m", "yellow": "\033[93m",
    "blue": "\033[94m", "magenta": "\033[95m", "cyan": "\033[96m", "white": "\033[97m",
    "gold": "\033[33m", "bgblue": "\033[44m", "bgnavy": "\033[48;5;17m",
}
MODE_COLOR = {"NOMINAL": "green", "SAFE": "yellow", "PAYLOAD": "cyan", "DETUMBLE": "magenta"}

# Satellite: two blue solar-panel wings, gold foil bus, antenna pointing down.
# Legend for SAT_MASK:  P = solar panel   B = bus (gold foil)
#                       S = strut         A = antenna      M = mode label
SAT = [
    "+-+-+-+-+-+   _______   +-+-+-+-+-+",
    "| | | | | |==|       |==| | | | | |",
    "+-+-+-+-+-+==|       |==+-+-+-+-+-+",
    "| | | | | |  |_______|  | | | | | |",
    "+-+-+-+-+-+     /_\\     +-+-+-+-+-+",
    "               (___)               ",
]
SAT_MASK = [
    "PPPPPPPPPPP   BBBBBBB   PPPPPPPPPPP",
    "PPPPPPPPPPPSSBBBBBBBBBSSPPPPPPPPPPP",
    "PPPPPPPPPPPSSBBBBBBBBBSSPPPPPPPPPPP",
    "PPPPPPPPPPP  BBBBBBBBB  PPPPPPPPPPP",
    "PPPPPPPPPPP     AAA     PPPPPPPPPPP",
    "               AAAAA               ",
]
DISH = [
    "\\     /",
    " \\___/ ",
    "   |   ",
    " __|__ ",
]
STARS = [(0, 37, "."), (1, 55, "*"), (4, 37, "."), (6, 52, "."), (9, 30, "*"),
         (9, 4, "."), (10, 20, "."), (6, 1, "*"), (11, 12, "*"), (8, 56, ".")]
ART_W, ART_H = 58, 12
SAT_POS = (0, 1)          # row, col of the satellite sprite
DISH_POS = (8, 46)        # row, col of the ground dish


def color(text, name):
    if not USE_COLOR or not name:
        return text
    return "".join(C[n] for n in name.split("+")) + text + C["reset"]


def satellite_art(tm, in_contact, alarms):
    """Draw the satellite, the ground station and the link between them."""
    grid = [[" "] * ART_W for _ in range(ART_H)]
    paint = [[None] * ART_W for _ in range(ART_H)]

    def put(r, c, text, col=None, transparent=True):
        for i, ch in enumerate(text):
            if 0 <= r < ART_H and 0 <= c + i < ART_W and not (transparent and ch == " "):
                grid[r][c + i] = ch
                paint[r][c + i] = col

    mode = tm.get("mode", "-")
    mode_col = MODE_COLOR.get(mode, "white")
    lit = in_contact

    # background stars
    for r, c, ch in STARS:
        put(r, c, ch, "dim")

    # satellite
    sr, sc = SAT_POS
    for i, (line, mask) in enumerate(zip(SAT, SAT_MASK)):
        for j, (ch, part) in enumerate(zip(line, mask)):
            if part == "P":      # solar cells: cyan grid on blue
                col = "cyan+bgblue" if lit else "blue+bgnavy"
            elif part == "B":    # gold foil bus, red on alarm
                col = "red+bold" if alarms else "gold"
            elif part == "S":
                col = "white"
            elif part == "A":
                col = "white+bold"
            else:
                continue
            put(sr + i, sc + j, ch, col, transparent=(part != "P"))
    # mode light + label inside the bus
    put(sr + 1, sc + 15, "o", mode_col + "+bold")
    put(sr + 2, sc + 14, mode[:7].center(7), mode_col + "+bold")
    if alarms:
        put(sr + 1, sc + 18, "!!", "red+bold")

    # payload: sensor beam under the antenna
    if tm.get("payload") == "ON":
        put(sr + 6, sc + 14, "v v v", "cyan")
        put(sr + 7, sc + 1, "PAYLOAD ON", "cyan+bold")
    else:
        put(sr + 7, sc + 1, "payload off", "dim")

    # labels
    put(0, 39, "FLATSAT-1", "white+bold")
    put(1, 39, f"[{mode}]", mode_col + "+bold")
    put(2, 39, f"APID 0x{FLATSAT_APID:03X}", "dim")
    put(3, 39, gs["sat_ip"] or "", "dim")

    # ground station
    dr, dc = DISH_POS
    for i, line in enumerate(DISH):
        put(dr + i, dc, line, "white")
    put(ART_H - 1, 30, "GROUND STATION", "white+bold")

    # link: animated beam from the antenna to the dish, or NO SIGNAL
    r0, c0 = sr + 5, sc + 21      # just right of the antenna
    r1, c1 = dr, dc - 1           # left rim of the dish
    steps = c1 - c0
    if in_contact:
        for k in range(1, steps):
            r = round(r0 + (r1 - r0) * k / steps)
            c = c0 + k
            if k % 2 == 0:
                put(r, c, ".", "green", transparent=False)
        put(5, 39, "DOWNLINK 1 Hz", "green+bold")
        put(6, 39, "UDP 5005", "green")
    else:
        put(r0 + 2, c0 + 1, "x  NO SIGNAL  x", "red+bold", transparent=False)
        put(5, 39, "LOS", "red+bold")
        put(6, 39, "waiting for AOS", "red")

    lines = []
    for r in range(ART_H):
        out, cur, run = [], None, ""
        for ch, col in zip(grid[r], paint[r]):
            if col != cur:
                out.append(color(run, cur))
                cur, run = col, ""
            run += ch
        out.append(color(run, cur))
        lines.append(" " + "".join(out).rstrip())
    return lines




# ---------- dashboard ----------

def next_aos():
    aos = [p["aos"] for p in gs["passes"]]
    if len(aos) < 2 or gs["in_contact"]:
        return None
    period = (aos[-1] - aos[0]) / (len(aos) - 1)
    return aos[-1] + period


def dashboard():
    with lock:
        tm = dict(gs["tm"])
        now = time.time()
        link = "AOS (in contact)" if gs["in_contact"] else "LOS (no signal)"
        age = f"{now - gs['last_rx']:.1f}s ago" if gs["last_rx"] else "never"
        total = gs["received"] + gs["dropped"]
        loss = f"{100 * gs['dropped'] / total:.1f}%" if total else "-"
        nxt = next_aos()
        nxt = (f"~{time.strftime('%H:%M:%S', time.localtime(nxt))} "
               f"(in {max(0, int(nxt - now))}s)") if nxt else "-"
        alarms = ", ".join(sorted(gs["alarms"])) or "none"

        def lbl(text):                       # row labels
            return color(f" {text:<12}", "cyan")

        def val(text, col, width=0):         # pad first, then color
            return color(f"{text:<{width}}", col)

        def count(n, bad=False):             # red when a bad counter is above 0
            return color(str(n), "red+bold" if (bad and n) else "white+bold")

        mode = tm.get("mode", "-")
        payload = tm.get("payload", "-")
        batt = tm.get("batt_v")
        temp = tm.get("cpu_temp_c")
        batt_col = ("red+bold" if isinstance(batt, (int, float)) and batt < BATT_LOW_V
                    else "yellow" if isinstance(batt, (int, float)) and batt < 7.4 else "green")
        temp_col = ("red+bold" if isinstance(temp, (int, float)) and temp > TEMP_HIGH_C
                    else "yellow" if isinstance(temp, (int, float)) and temp > 60 else "green")
        bar = color("=" * 58, "blue")
        rule = color("-" * 58, "blue+dim")
        rows = [
            bar,
            " " + color("SPACE CYBER GROUND STATION", "white")
            + color(f"      {time.strftime('%Y-%m-%d %H:%M:%S')}", "dim"),
            bar,
            *satellite_art(tm, gs["in_contact"], gs["alarms"]),
            rule,
            lbl("Link") + val(link, "green+bold" if gs["in_contact"] else "red+bold", 22)
            + color(" last packet ", "dim") + age,
            lbl("Pass") + color(f"#{len(gs['passes'])}", "white+bold")
            + color("   next AOS ", "dim") + nxt,
            lbl("Packets") + "rx " + count(gs["received"])
            + "   dropped " + count(gs["dropped"], bad=True)
            + "   loss " + color(loss, "red" if gs["dropped"] else "green"),
            rule,
            lbl("Mode") + val(mode, MODE_COLOR.get(mode, "white") + "+bold", 14)
            + color(" TM seq   ", "cyan") + str(tm.get("seq", "-")),
            lbl("Payload") + val(payload, "cyan+bold" if payload == "ON" else "dim"),
            lbl("Battery") + val(f"{batt if batt is not None else '-'} V", batt_col, 14)
            + color(" Uptime   ", "cyan") + f"{tm.get('uptime_s', '-')} s",
            lbl("CPU temp") + val(f"{temp if temp is not None else '-'} C", temp_col, 14)
            + color(" Sat cmds ", "cyan") + str(tm.get("cmd_count", "-")),
            lbl("Last cmd") + val(tm.get("last_cmd", "-"),
                                  "red+bold" if tm.get("last_cmd") == "REJECTED" else "white"),
            lbl("Alarms") + val(alarms, "red+bold" if gs["alarms"] else "green"),
            rule,
            lbl("Uplink") + "sent " + count(gs["tc_sent"])
            + "  ack " + color(str(gs["acked"]), "green+bold")
            + "  nak " + count(gs["rejected"], bad=True)
            + "  no-ack " + count(gs["no_ack"], bad=True)
            + "  unexpected " + count(gs["unexpected_acks"], bad=True),
            lbl("Logs") + color(f"logs/session_{SESSION}.log", "dim"),
            bar,
        ]
    return "\n".join(rows)


def watch():
    """Live dashboard. Redraws in place once a second."""
    print("\033[2J", end="")
    try:
        while True:
            print("\033[H" + dashboard() + "\n (Ctrl+C to return to gs>)\033[J", flush=True)
            time.sleep(1)
    except KeyboardInterrupt:
        print()


def show_passes():
    with lock:
        if not gs["passes"]:
            return "no passes yet"
        rows = [" #   AOS       LOS       dur(s)  packets"]
        for i, p in enumerate(gs["passes"], 1):
            aos = time.strftime("%H:%M:%S", time.localtime(p["aos"]))
            if p["los"]:
                los = time.strftime("%H:%M:%S", time.localtime(p["los"]))
                dur = int(p["los"] - p["aos"])
            else:
                los, dur = "(now)   ", int(time.time() - p["aos"])
            rows.append(f" {i:<3} {aos}  {los}  {dur:>6}  {p['packets']:>7}")
        return "\n".join(rows)


# ---------- main ----------

def main():
    global prompt_shown
    if len(sys.argv) < 2:
        print("usage: python ground_station.py <pi-ip>")
        sys.exit(1)
    if os.name == "nt":
        os.system("")                     # turn on ANSI codes in Windows consoles
    sat = (sys.argv[1], TC_PORT)
    gs["sat_ip"] = sat[0]
    uplink = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    event(f"session {SESSION} - commanding flatsat at {sat[0]}:{sat[1]}")
    threading.Thread(target=receiver, daemon=True).start()
    time.sleep(0.2)
    print("type 'help' for commands")
    tc_seq = 0

    while True:
        prompt_shown = True
        try:
            line = input("gs> ").strip()
        finally:
            prompt_shown = False
        if not line:
            continue
        words = line.upper().split()
        if words[0] in ("QUIT", "EXIT"):
            break
        if words[0] == "HELP":
            print(HELP)
            continue
        if words[0] == "STATUS":
            print(dashboard())
            continue
        if words[0] == "WATCH":
            watch()
            continue
        if words[0] == "PASSES":
            print(show_passes())
            continue
        if words[0] == "TM" and len(words) == 2 and words[1] in ("ON", "OFF"):
            gs["tm_echo"] = words[1] == "ON"
            print(f"telemetry echo {words[1].lower()}")
            continue
        try:
            cmd = parse_sat_command(words)
        except ValueError as err:
            print(err)
            continue
        if cmd is None:
            print("unknown command - type 'help'")
            continue
        func_code, args = cmd
        packet = build_tc(tc_seq, func_code, args)
        text = " ".join(words)
        with lock:
            if not gs["in_contact"]:
                event(f"warning: no contact (LOS) - TC #{tc_seq} {text} will probably be lost")
            gs["pending"][tc_seq] = (text, time.time())
            gs["tc_sent"] += 1
            uplink.sendto(packet, sat)
            event(f"TX   TC #{tc_seq} {text}: {packet.hex(' ')}")
        tc_seq = (tc_seq + 1) & 0x3FFF

    event("session closed")


if __name__ == "__main__":
    try:
        main()
    except (KeyboardInterrupt, EOFError):
        print()
        event("session closed")
