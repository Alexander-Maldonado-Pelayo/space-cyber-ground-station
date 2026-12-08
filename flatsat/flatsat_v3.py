#!/usr/bin/env python3
"""Flatsat Phase 3 - telemetry, telecommands, acks, housekeeping, on-board log.

Usage: python3 flatsat_v3.py <laptop-ip> [--pass 60,30]

Downlink (UDP 5005, JSON, to the laptop). Every packet has a "type":
  tm   1 Hz housekeeping telemetry (same fields as Phase 2)
  ack  reply to every telecommand: ACCEPTED or REJECTED + reason
  hk   full housekeeping report (reply to GET_HK)
  log  on-board event log, sent in parts (reply to DUMP_LOG)

Uplink (UDP 5006, CCSDS telecommands, APID 0x064):
  0x01 NOOP  0x02 SET_MODE  0x04 PAYLOAD_ON  0x05 PAYLOAD_OFF
  0x06 REBOOT  0x07 GET_HK  0x08 DUMP_LOG

--pass ON,OFF simulates an orbit: the radio is "in view" for ON seconds,
then out of view for OFF seconds. Out of view, nothing is downlinked and
uplinked commands are lost. Events still go into the on-board log, so a
DUMP_LOG on the next pass shows what happened while out of contact.

NOTE: still NO authentication and NO sequence check, on purpose.
Phase 4 attacks it (replay, spoofing), Phase 5 fixes it.
"""
import argparse
import json
import os
import random
import shutil
import socket
import struct
import threading
import time
from collections import deque

TM_PORT = 5005
TC_PORT = 5006
FLATSAT_APID = 0x064
LOG_SIZE = 50           # on-board log keeps the last 50 events
LOG_CHUNK = 10          # events per downlinked log packet

MODES = {0: "NOMINAL", 1: "SAFE", 2: "PAYLOAD", 3: "DETUMBLE"}

FC_NOOP, FC_SET_MODE = 0x01, 0x02
FC_PAYLOAD_ON, FC_PAYLOAD_OFF, FC_REBOOT = 0x04, 0x05, 0x06
FC_GET_HK, FC_DUMP_LOG = 0x07, 0x08

lock = threading.Lock()
state = {
    "mode": "NOMINAL",
    "payload": False,
    "cmd_count": 0,
    "rej_count": 0,
    "last_cmd": "NONE",
    "start": time.time(),
    "seq": 0,
    "batt": 7.8,
}
onboard_log = deque(maxlen=LOG_SIZE)
downlink = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
dest = None
pass_on = pass_off = 0
orbit_epoch = time.time()   # pass clock, not reset by REBOOT


# ---------- helpers ----------

def in_view():
    """True when the simulated satellite can see the ground station."""
    if not pass_on:
        return True
    return (time.time() - orbit_epoch) % (pass_on + pass_off) < pass_on


def log_event(text):
    onboard_log.append({"t": time.strftime("%H:%M:%S"),
                        "up": int(time.time() - state["start"]),
                        "event": text})
    print(f"[flatsat] {text}", flush=True)


def send(pkt):
    """Downlink one JSON packet, but only while in view."""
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


# ---------- telecommands ----------

def parse_tc(packet):
    """Decode a CCSDS telecommand. Returns (seq_count, func_code, args)."""
    if len(packet) < 7:
        raise ValueError("too short")
    word1, word2, length = struct.unpack(">HHH", packet[:6])
    if word1 >> 13 != 0:
        raise ValueError("bad version")
    if (word1 >> 12) & 1 != 1:
        raise ValueError("not a telecommand")
    if word1 & 0x7FF != FLATSAT_APID:
        raise ValueError("wrong APID")
    data = packet[6:]
    if length != len(data) - 1:
        raise ValueError("length mismatch")
    return word2 & 0x3FFF, data[0], data[1:]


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
    """Run one command. Returns the text shown as last_cmd."""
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


def command_loop():
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("0.0.0.0", TC_PORT))
    print(f"[flatsat] listening for telecommands on UDP {TC_PORT}", flush=True)
    while True:
        packet, sender = sock.recvfrom(1024)
        if not in_view():
            continue                      # no radio contact: command is lost
        reply_after = None
        with lock:
            tc_seq = None
            try:
                tc_seq, func_code, args = parse_tc(packet)
                result = execute(func_code, args)
                state["cmd_count"] += 1
                state["last_cmd"] = result
                ack = {"type": "ack", "tc_seq": tc_seq, "cmd": result,
                       "status": "ACCEPTED", "src": sender[0]}
                log_event(f"TC #{tc_seq} from {sender[0]}: {result}")
                if func_code == FC_GET_HK:
                    reply_after = housekeeping()
                elif func_code == FC_DUMP_LOG:
                    reply_after = "LOG"
            except ValueError as err:
                state["rej_count"] += 1
                state["last_cmd"] = "REJECTED"
                ack = {"type": "ack", "tc_seq": tc_seq, "cmd": None,
                       "status": "REJECTED", "reason": str(err), "src": sender[0]}
                log_event(f"REJECTED packet from {sender[0]}: {err}")
        send(ack)
        if reply_after == "LOG":
            dump_log()
        elif reply_after:
            send(reply_after)


# ---------- main ----------

def main():
    global dest, pass_on, pass_off
    ap = argparse.ArgumentParser()
    ap.add_argument("laptop_ip")
    ap.add_argument("--pass", dest="pass_cfg", default=None,
                    help="simulate passes: ON,OFF seconds, e.g. 60,30")
    a = ap.parse_args()
    dest = (a.laptop_ip, TM_PORT)
    if a.pass_cfg:
        pass_on, pass_off = (int(x) for x in a.pass_cfg.split(","))
        print(f"[flatsat] pass simulation: {pass_on}s in view, {pass_off}s out", flush=True)

    log_event("flight software boot (Phase 3)")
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
