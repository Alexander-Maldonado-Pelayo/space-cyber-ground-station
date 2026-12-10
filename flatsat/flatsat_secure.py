#!/usr/bin/env python3
"""Flatsat Phase 5 - flatsat_v3.py plus AES-256-GCM command authentication.

Usage: python3 flatsat_secure.py <laptop-ip> [--pass 60,30]
                                 [--key flatsat.key] [--state state/last_counter]
                                 [--alerts state/flatsat_alerts.json]

What changed from Phase 3 (flatsat_v3.py):
  - Every telecommand must carry a valid AES-256-GCM tag (tc_auth.py).
    Unsigned, forged or tampered commands are dropped, never executed.
  - Anti-replay: each command has a 64-bit counter. The flatsat only accepts
    a counter higher than the last one it accepted, and saves that number to
    --state so a reboot does not reopen old commands to replay.
  - ACKs are authenticated (GMAC), so the console can spot fake ACKs.
  - Rejected commands get NO reply (no help to the attacker, no flood
    amplification). They are counted in telemetry (auth_rej, replay_rej),
    printed as REJECTED lines, and written as JSON lines to --alerts for Wazuh.
  - Telemetry/HK also report the average verify time (for the poster).

Downlink (UDP 5005, JSON) and uplink (UDP 5006) ports are the same as Phase 3.
"""
import argparse
import json
import os
import random
import shutil
import socket
import threading
import time
from collections import deque

import tc_auth

TM_PORT = 5005
TC_PORT = 5006
LOG_SIZE = 50
LOG_CHUNK = 10

MODES = {0: "NOMINAL", 1: "SAFE", 2: "PAYLOAD", 3: "DETUMBLE"}

FC_NOOP, FC_SET_MODE = 0x01, 0x02
FC_PAYLOAD_ON, FC_PAYLOAD_OFF, FC_REBOOT = 0x04, 0x05, 0x06
FC_GET_HK, FC_DUMP_LOG = 0x07, 0x08

lock = threading.Lock()
state = {
    "mode": "NOMINAL",
    "payload": False,
    "cmd_count": 0,
    "rej_count": 0,          # bad commands that passed auth (e.g. bad mode)
    "auth_rej": 0,           # NO_AUTH / BAD_TAG / BAD_KEY_ID / MALFORMED
    "replay_rej": 0,         # valid tag but old counter
    "last_cmd": "NONE",
    "start": time.time(),
    "seq": 0,
    "batt": 7.8,
    "verify_us_total": 0.0,
    "verify_n": 0,
}
onboard_log = deque(maxlen=LOG_SIZE)
downlink = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
dest = None
keys = None
last_counter = 0
state_path = None
alert_file = None
pass_on = pass_off = 0
orbit_epoch = time.time()


# ---------- helpers ----------

def in_view():
    if not pass_on:
        return True
    return (time.time() - orbit_epoch) % (pass_on + pass_off) < pass_on


def log_event(text):
    onboard_log.append({"t": time.strftime("%H:%M:%S"),
                        "up": int(time.time() - state["start"]),
                        "event": text})
    print(f"[flatsat] {text}", flush=True)


def alert(event, **fields):
    """One JSON line per security event, for the Wazuh agent to read."""
    if alert_file is None:
        return
    rec = {"timestamp": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
           "flatsat": {"event": event, "apid": "0x%03X" % tc_auth.FLATSAT_APID, **fields}}
    alert_file.write(json.dumps(rec) + "\n")
    alert_file.flush()


def send(pkt):
    if in_view():
        downlink.sendto(json.dumps(pkt).encode(), dest)


def read_cpu_temp():
    try:
        with open("/sys/class/thermal/thermal_zone0/temp") as f:
            return round(int(f.read()) / 1000, 1)
    except (OSError, ValueError):
        return round(45 + random.uniform(-2, 2), 1)


def read_mem_free_mb():
    try:
        with open("/proc/meminfo") as f:
            for line in f:
                if line.startswith("MemAvailable:"):
                    return int(line.split()[1]) // 1024
    except (OSError, ValueError):
        pass
    return None


def read_load():
    try:
        return round(os.getloadavg()[0], 2)
    except (OSError, AttributeError):
        return None


def avg_verify_ms():
    if not state["verify_n"]:
        return None
    return round(state["verify_us_total"] / state["verify_n"] / 1000, 3)


# ---------- telecommands ----------

def housekeeping():
    disk = shutil.disk_usage("/")
    return {
        "type": "hk",
        "mode": state["mode"],
        "payload": "ON" if state["payload"] else "OFF",
        "uptime_s": int(time.time() - state["start"]),
        "cpu_temp_c": read_cpu_temp(),
        "batt_v": round(state["batt"], 2),
        "cmd_count": state["cmd_count"],
        "rej_count": state["rej_count"],
        "auth_rej": state["auth_rej"],
        "replay_rej": state["replay_rej"],
        "last_counter": last_counter,
        "verify_ms_avg": avg_verify_ms(),
        "verify_samples": state["verify_n"],
        "last_cmd": state["last_cmd"],
        "mem_free_mb": read_mem_free_mb(),
        "load_1m": read_load(),
        "disk_free_mb": disk.free // (1024 * 1024),
        "log_entries": len(onboard_log),
        "tm_seq": state["seq"],
    }


def dump_log():
    entries = list(onboard_log)
    parts = [entries[i:i + LOG_CHUNK] for i in range(0, len(entries), LOG_CHUNK)] or [[]]
    for i, chunk in enumerate(parts, 1):
        send({"type": "log", "part": i, "of": len(parts), "entries": chunk})
        time.sleep(0.05)


def execute(func_code, args):
    if func_code == FC_NOOP:
        return "NOOP"
    if func_code == FC_SET_MODE:
        if len(args) != 1 or args[0] not in MODES:
            raise ValueError("bad mode")
        old = state["mode"]
        state["mode"] = MODES[args[0]]
        if old != state["mode"]:
            log_event(f"mode {old} -> {state['mode']}")
        return f"SET_MODE {state['mode']}"
    if func_code == FC_PAYLOAD_ON:
        state["payload"] = True
        return "PAYLOAD_ON"
    if func_code == FC_PAYLOAD_OFF:
        state["payload"] = False
        return "PAYLOAD_OFF"
    if func_code == FC_REBOOT:
        state.update(mode="NOMINAL", payload=False, start=time.time(), seq=0)
        log_event("flight software reboot")
        return "REBOOT"
    if func_code == FC_GET_HK:
        return "GET_HK"
    if func_code == FC_DUMP_LOG:
        return "DUMP_LOG"
    raise ValueError(f"unknown function code 0x{func_code:02X}")


def reject(reason, sender, size, counter=None, detail=""):
    """Drop a command that failed auth or anti-replay. No reply is sent."""
    if reason == "REPLAY":
        state["replay_rej"] += 1
    else:
        state["auth_rej"] += 1
    state["last_cmd"] = "REJECTED"
    extra = f" counter={counter}" if counter is not None else ""
    log_event(f"REJECTED {reason} from {sender[0]}:{sender[1]} ({size} B){extra}"
              + (f" - {detail}" if detail else ""))
    alert("tc_rejected", reason=reason, src_ip=sender[0], src_port=sender[1],
          bytes=size, counter=counter, last_counter=last_counter)


def command_loop():
    global last_counter
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("0.0.0.0", TC_PORT))
    print(f"[flatsat] listening for telecommands on UDP {TC_PORT} (AES-256-GCM required)",
          flush=True)
    while True:
        packet, sender = sock.recvfrom(2048)
        if not in_view():
            continue
        reply_after = None
        ack = None
        with lock:
            t0 = time.perf_counter()
            try:
                tc_seq, counter, func_code, args = tc_auth.open_tc(keys, packet)
            except tc_auth.AuthError as err:
                state["verify_us_total"] += (time.perf_counter() - t0) * 1e6
                state["verify_n"] += 1
                reject(err.reason, sender, len(packet), detail=str(err).split(": ", 1)[-1])
                continue
            state["verify_us_total"] += (time.perf_counter() - t0) * 1e6
            state["verify_n"] += 1
            if counter <= last_counter:
                reject("REPLAY", sender, len(packet), counter,
                       f"counter {counter} <= last accepted {last_counter}")
                continue
            # Authentic and fresh: remember the counter before acting on it.
            last_counter = counter
            tc_auth.write_counter(state_path, last_counter)
            try:
                result = execute(func_code, args)
                state["cmd_count"] += 1
                state["last_cmd"] = result
                ack = {"type": "ack", "tc_seq": tc_seq, "counter": counter, "cmd": result,
                       "status": "ACCEPTED", "src": sender[0]}
                log_event(f"TC #{tc_seq} ctr={counter} from {sender[0]}: {result} (authenticated)")
                if func_code == FC_GET_HK:
                    reply_after = housekeeping()
                elif func_code == FC_DUMP_LOG:
                    reply_after = "LOG"
            except ValueError as err:
                state["rej_count"] += 1
                state["last_cmd"] = "REJECTED"
                ack = {"type": "ack", "tc_seq": tc_seq, "counter": counter, "cmd": None,
                       "status": "REJECTED", "reason": str(err), "src": sender[0]}
                log_event(f"REJECTED TC #{tc_seq} from {sender[0]}: {err} (authenticated)")
            ack = tc_auth.seal_ack(keys, ack)
        send(ack)
        if reply_after == "LOG":
            dump_log()
        elif reply_after:
            send(reply_after)


# ---------- main ----------

def main():
    global dest, pass_on, pass_off, keys, last_counter, state_path, alert_file
    ap = argparse.ArgumentParser()
    ap.add_argument("laptop_ip")
    ap.add_argument("--pass", dest="pass_cfg", default=None,
                    help="simulate passes: ON,OFF seconds, e.g. 60,30")
    ap.add_argument("--key", default="flatsat.key", help="shared AES-256 key file")
    ap.add_argument("--state", default="state/last_counter",
                    help="file that keeps the last accepted counter across restarts")
    ap.add_argument("--alerts", default="state/flatsat_alerts.json",
                    help="JSON-lines file for Wazuh ('' to turn off)")
    a = ap.parse_args()
    dest = (a.laptop_ip, TM_PORT)
    if a.pass_cfg:
        pass_on, pass_off = (int(x) for x in a.pass_cfg.split(","))
        print(f"[flatsat] pass simulation: {pass_on}s in view, {pass_off}s out", flush=True)

    try:
        keys = tc_auth.load_keys(a.key)
    except (OSError, ValueError) as err:
        raise SystemExit(f"[flatsat] cannot load key {a.key!r}: {err}")
    state_path = a.state
    os.makedirs(os.path.dirname(state_path) or ".", exist_ok=True)
    last_counter = tc_auth.read_counter(state_path)
    if a.alerts:
        os.makedirs(os.path.dirname(a.alerts) or ".", exist_ok=True)
        alert_file = open(a.alerts, "a", encoding="utf-8")

    log_event(f"flight software boot (Phase 5, AES-256-GCM, last counter {last_counter})")
    alert("boot", last_counter=last_counter)
    threading.Thread(target=command_loop, daemon=True).start()
    print(f"[flatsat] downlinking to {dest[0]}:{dest[1]}", flush=True)

    was_in_view = in_view()
    while True:
        now_in_view = in_view()
        if now_in_view != was_in_view:
            log_event("AOS - ground station in view" if now_in_view else "LOS - out of view")
            was_in_view = now_in_view
        with lock:
            state["batt"] = min(8.4, max(6.8, state["batt"] + random.uniform(-0.02, 0.02)))
            tm = {
                "type": "tm",
                "seq": state["seq"],
                "mode": state["mode"],
                "payload": "ON" if state["payload"] else "OFF",
                "uptime_s": int(time.time() - state["start"]),
                "cpu_temp_c": read_cpu_temp(),
                "batt_v": round(state["batt"], 2),
                "cmd_count": state["cmd_count"],
                "auth_rej": state["auth_rej"],
                "replay_rej": state["replay_rej"],
                "verify_ms": avg_verify_ms(),
                "last_cmd": state["last_cmd"],
            }
            state["seq"] += 1
        send(tm)
        time.sleep(1.0)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n[flatsat] flight software stopped")
