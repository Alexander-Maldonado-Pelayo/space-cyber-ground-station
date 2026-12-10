#!/usr/bin/env python3
"""console_secure.py - Phase 5 ground station console (AES-256-GCM).

usage: python console_secure.py <pi-ip> [--key flatsat.key] [--counter tc_counter.txt]

This is your Phase 3 ground_station.py with three things swapped in.
ground_station.py must be in the same folder; it is imported, not changed,
so the dashboard, commands and logs work exactly as before.

  1. Every command you type is sealed with AES-256-GCM (tc_auth.seal_tc)
     and gets a fresh 64-bit counter. The counter is saved to --counter and
     never goes backwards (it also starts at least at the current time in ms,
     so losing the file cannot make old counters valid again).
  2. Every ACK must carry a valid auth tag from the flatsat. A fake ACK
     (for example sent by a rogue host) is dropped and shown as
     "??? FORGED ACK".
  3. The dashboard gets an Auth row: commands the flatsat rejected
     (bad/no tag, replays), forged ACKs seen here, and the flatsat's
     average verify time.

The TX line still prints each packet in hex, so you can copy one for the
replay test in attack_test.py.
"""
import argparse
import csv
import sys
import time

import tc_auth

ap = argparse.ArgumentParser(usage=__doc__.split("\n")[2].replace("usage: ", ""))
ap.add_argument("pi_ip")
ap.add_argument("--key", default="flatsat.key")
ap.add_argument("--counter", default="tc_counter.txt")
cli = ap.parse_args()
try:
    KEYS = tc_auth.load_keys(cli.key)
except (OSError, ValueError) as err:
    sys.exit(f"cannot load key {cli.key!r}: {err}")

sys.argv = [sys.argv[0], cli.pi_ip]     # ground_station.main() reads sys.argv[1]
import ground_station as g              # noqa: E402  (opens the logs/ files)

g.gs["forged_acks"] = 0
g.gs["tc_counter"] = tc_auth.read_counter(cli.counter)
_orig_handle_ack = g.handle_ack
_orig_dashboard = g.dashboard


def secure_build_tc(seq, func_code, args=b""):
    """Replaces ground_station.build_tc: seal with AES-256-GCM + counter."""
    counter = max(g.gs["tc_counter"] + 1, int(time.time() * 1000))
    tc_auth.write_counter(cli.counter, counter)    # save before sending
    g.gs["tc_counter"] = counter
    return tc_auth.seal_tc(KEYS, seq, counter, func_code, args)


def secure_handle_ack(pkt):
    """Replaces ground_station.handle_ack: drop ACKs without a valid tag."""
    if not tc_auth.verify_ack(KEYS, pkt):
        g.gs["forged_acks"] += 1
        g.event(f"??? FORGED ACK dropped - TC #{pkt.get('tc_seq')} "
                f"{pkt.get('cmd') or pkt.get('reason')} {pkt.get('status')} "
                f"(no valid auth tag)")
        return
    _orig_handle_ack(pkt)


def secure_dashboard():
    lines = _orig_dashboard().split("\n")
    tm = g.gs["tm"]
    vms = tm.get("verify_ms")
    def n(v):
        return g.color(str(v), "red+bold" if isinstance(v, int) and v else "white+bold")

    auth = (g.color(" Auth        ", "cyan") + g.color("AES-256-GCM", "green+bold")
            + g.color(f"   verify {vms if vms is not None else '-'} ms per TC", "dim"))
    rejected = (g.color(" Blocked     ", "cyan")
                + "auth " + n(tm.get("auth_rej", "-"))
                + "  replay " + n(tm.get("replay_rej", "-"))
                + "  forged acks " + n(g.gs["forged_acks"]))
    lines[len(lines) - 2:len(lines) - 2] = [auth, rejected]   # just above the Logs row
    return "\n".join(lines)


g.build_tc = secure_build_tc
g.handle_ack = secure_handle_ack
g.dashboard = secure_dashboard
# Telemetry CSV: rewrite the header with the auth columns (poster data).
g.TM_FIELDS += ["auth_rej", "replay_rej", "verify_ms"]
g.tm_file.truncate(0)
g.tm_csv = csv.DictWriter(g.tm_file, fieldnames=g.TM_FIELDS, extrasaction="ignore")
g.tm_csv.writeheader()
g.event(f"AES-256-GCM on - key {cli.key}, last counter {g.gs['tc_counter']}")

if __name__ == "__main__":
    try:
        g.main()
    except (KeyboardInterrupt, EOFError):
        print()
        g.event("session closed")
