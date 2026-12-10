#!/usr/bin/env python3
r"""tc_auth.py - AES-256-GCM authentication for flatsat telecommands and ACKs.

Shared by the flatsat (flatsat_secure.py) and the console (console_secure.py).
Both sides need the SAME key file. The attacker never has it.

Secured telecommand on the wire (SDLS-style):

  +----------------+--------------------+----------------------+---------+
  | CCSDS header   | security header    | encrypted data field | GCM tag |
  | 6 bytes        | key id (1) +       | func code + args     | 16 B    |
  | (sec flag = 1) | counter (8)        |                      |         |
  +----------------+--------------------+----------------------+---------+
  \_____ authenticated (AAD) _________/ \__ encrypted + authenticated __/

  - The counter goes up by 1 on every command and never repeats.
    The flatsat rejects any counter <= the last one it accepted (anti-replay).
  - The nonce is built from the counter, so it is never reused.
  - A plain Phase 3 NOOP is 7 bytes; a secured NOOP is 32 bytes (+25).

ACKs from the flatsat carry an "auth" field (GMAC tag over the ACK JSON),
so a fake ACK from a rogue host is caught by the console.

Two separate keys are derived from the one master key (HKDF), one for
telecommands and one for ACKs, so the two never share nonce space.

Command line:
  python tc_auth.py genkey flatsat.key     make a new random 256-bit key
  python tc_auth.py bench [flatsat.key]    time seal/verify (poster numbers)

Needs: pip install cryptography
"""
import json
import os
import struct
import sys
import time

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

FLATSAT_APID = 0x064
KEY_ID = 1
SEC_HDR = struct.Struct(">BQ")          # key id, 64-bit counter
TAG_LEN = 16
MIN_LEN = 6 + SEC_HDR.size + 1 + TAG_LEN  # header + sec hdr + func code + tag


class AuthError(ValueError):
    """Packet failed authentication. .reason is a short code for logs/SIEM."""

    def __init__(self, reason, detail=""):
        super().__init__(f"{reason}: {detail}" if detail else reason)
        self.reason = reason


# ---------- keys ----------

def _derive(master, label):
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None,
                info=b"flatsat-1 " + label).derive(master)


class Keys:
    def __init__(self, master):
        if len(master) != 32:
            raise ValueError("key must be 32 bytes (AES-256)")
        self.tc = AESGCM(_derive(master, b"telecommand"))
        self.ack = AESGCM(_derive(master, b"ack"))


def load_keys(path):
    """Read a hex key file made by `genkey`."""
    with open(path) as f:
        master = bytes.fromhex(f.read().strip())
    return Keys(master)


def genkey(path):
    if os.path.exists(path):
        sys.exit(f"{path} already exists - not overwriting it")
    with open(path, "w") as f:
        f.write(os.urandom(32).hex() + "\n")
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    print(f"wrote new AES-256 key to {path}")
    print("copy this same file to the Pi; never commit it to GitHub")


# ---------- telecommands ----------

def _nonce(counter):
    return b"TC\x00\x00" + struct.pack(">Q", counter)


def seal_tc(keys, ccsds_seq, counter, func_code, args=b"", apid=FLATSAT_APID):
    """Build one secured CCSDS telecommand."""
    plain = bytes([func_code]) + args
    sec = SEC_HDR.pack(KEY_ID, counter)
    data_len = len(sec) + len(plain) + TAG_LEN
    word1 = (0 << 13) | (1 << 12) | (1 << 11) | apid      # TC, sec hdr present
    word2 = (0b11 << 14) | (ccsds_seq & 0x3FFF)
    hdr = struct.pack(">HHH", word1, word2, data_len - 1)
    return hdr + sec + keys.tc.encrypt(_nonce(counter), plain, hdr + sec)


def open_tc(keys, packet, apid=FLATSAT_APID):
    """Check and decrypt one telecommand.

    Returns (ccsds_seq, counter, func_code, args).
    Raises AuthError with reason NO_AUTH, MALFORMED, BAD_KEY_ID or BAD_TAG.
    The caller does the anti-replay (counter) check.
    """
    if len(packet) < 6:
        raise AuthError("MALFORMED", "too short")
    word1, word2, length = struct.unpack(">HHH", packet[:6])
    if word1 >> 13 != 0 or (word1 >> 12) & 1 != 1 or word1 & 0x7FF != apid:
        raise AuthError("MALFORMED", "bad CCSDS header")
    if not (word1 >> 11) & 1 or len(packet) < MIN_LEN:
        raise AuthError("NO_AUTH", "no security header (unsigned command)")
    if length != len(packet) - 6 - 1:
        raise AuthError("MALFORMED", "length mismatch")
    hdr, sec = packet[:6], packet[6:6 + SEC_HDR.size]
    key_id, counter = SEC_HDR.unpack(sec)
    if key_id != KEY_ID:
        raise AuthError("BAD_KEY_ID", f"key id {key_id}")
    try:
        plain = keys.tc.decrypt(_nonce(counter), packet[6 + SEC_HDR.size:], hdr + sec)
    except InvalidTag:
        raise AuthError("BAD_TAG", "forged or tampered") from None
    return word2 & 0x3FFF, counter, plain[0], plain[1:]


# ---------- ACKs ----------

def _ack_body(pkt):
    body = {k: v for k, v in pkt.items() if k != "auth"}
    return b"ACK|" + json.dumps(body, sort_keys=True, separators=(",", ":")).encode()


def seal_ack(keys, pkt):
    """Return a copy of an ACK dict with an 'auth' field (nonce + GMAC tag)."""
    nonce = os.urandom(12)
    tag = keys.ack.encrypt(nonce, b"", _ack_body(pkt))
    return {**pkt, "auth": (nonce + tag).hex()}


def verify_ack(keys, pkt):
    """True if the ACK really came from the flatsat and was not changed."""
    try:
        raw = bytes.fromhex(pkt.get("auth", ""))
        if len(raw) != 12 + TAG_LEN:
            return False
        keys.ack.decrypt(raw[:12], raw[12:], _ack_body(pkt))
        return True
    except (InvalidTag, ValueError, TypeError):
        return False


# ---------- counter file (ground side and flatsat side) ----------

def read_counter(path, default=0):
    try:
        with open(path) as f:
            return int(f.read().strip())
    except (OSError, ValueError):
        return default


def write_counter(path, value):
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        f.write(f"{value}\n")
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)


# ---------- benchmark ----------

def bench(path=None, n=2000):
    keys = load_keys(path) if path else Keys(os.urandom(32))
    plain_noop = 7
    t0 = time.perf_counter()
    pkts = [seal_tc(keys, i, i + 1, 0x01) for i in range(n)]
    t1 = time.perf_counter()
    for p in pkts:
        open_tc(keys, p)
    t2 = time.perf_counter()
    ack = {"type": "ack", "tc_seq": 1, "cmd": "NOOP", "status": "ACCEPTED", "src": "10.0.0.38"}
    t3 = time.perf_counter()
    for _ in range(n):
        verify_ack(keys, seal_ack(keys, ack))
    t4 = time.perf_counter()
    print(f"runs:                 {n}")
    print(f"seal TC  (ground):    {(t1 - t0) / n * 1000:.3f} ms per command")
    print(f"verify TC (flatsat):  {(t2 - t1) / n * 1000:.3f} ms per command")
    print(f"ACK seal+verify:      {(t4 - t3) / n * 1000:.3f} ms per ACK")
    print(f"NOOP size:            {plain_noop} B plain -> {len(pkts[0])} B secured "
          f"(+{len(pkts[0]) - plain_noop} B)")


if __name__ == "__main__":
    if len(sys.argv) >= 3 and sys.argv[1] == "genkey":
        genkey(sys.argv[2])
    elif len(sys.argv) >= 2 and sys.argv[1] == "bench":
        bench(sys.argv[2] if len(sys.argv) > 2 else None)
    else:
        print(__doc__.split("Command line:")[1].split("Needs:")[0].rstrip())
