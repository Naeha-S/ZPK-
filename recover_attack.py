#!/usr/bin/env python3
"""
recover_attack.py — plays the eavesdropper. Reads ONLY sessions.log, the
exact file zkserver.py writes, which is exactly what a passive network
observer could capture (R, e, s for every login — never passwords or
private keys). No connection to the server or client is used here at all.

If it finds two sessions for the same user whose commitment R repeats,
that means the client reused its nonce k — and the private key can be
recovered with pure algebra, no guessing:

    s1 = k + e1*x  (mod n)
    s2 = k + e2*x  (mod n)
    => x = (s1 - s2) * (e1 - e2)^-1   (mod n)

Usage:
  python3 recover_attack.py
  python3 recover_attack.py --verify-password "hunter2"   (optional, demo-only
      sanity check comparing the recovered key against a known password —
      an attacker would obviously not have this in real life)
"""

import argparse
import json
from collections import defaultdict
from pathlib import Path

from eckit import N, inverse_mod, derive_secret

SESSIONS_LOG = Path("sessions.log")


def load_sessions():
    if not SESSIONS_LOG.exists():
        print("  No sessions.log found yet — run some logins through zkclient.py first.")
        return []
    sessions = []
    for line in SESSIONS_LOG.read_text().splitlines():
        if line.strip():
            sessions.append(json.loads(line))
    return sessions


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--verify-password", default=None,
                         help="demo-only: check recovered key against a known password")
    args = parser.parse_args()

    sessions = load_sessions()
    print(f"  [attacker] read {len(sessions)} session transcript(s) from sessions.log")
    print(f"  [attacker] (this is ALL that was ever visible on the network)\n")

    by_user = defaultdict(list)
    for s in sessions:
        by_user[s["user"]].append(s)

    found_any = False

    for user, sess in by_user.items():
        by_R = defaultdict(list)
        for s in sess:
            by_R[tuple(s["R"])].append(s)

        for R, group in by_R.items():
            if len(group) < 2:
                continue
            found_any = True
            a, b = group[0], group[1]
            e1, s1 = int(a["e"], 16), int(a["s"], 16)
            e2, s2 = int(b["e"], 16), int(b["s"], 16)

            print(f"  [attacker] user '{user}': found repeated commitment R")
            print(f"             session A: e={e1:#x}"[:60] + "...")
            print(f"             session B: e={e2:#x}"[:60] + "...")

            if e1 == e2:
                print(f"  [attacker] challenges also identical — can't isolate x, skipping")
                continue

            de = (e1 - e2) % N
            x_recovered = ((s1 - s2) * inverse_mod(de, N)) % N

            print(f"  [attacker] RECOVERED PRIVATE KEY for '{user}':")
            print(f"             x = {hex(x_recovered)}")

            if args.verify_password:
                x_true = derive_secret(args.verify_password)
                match = (x_true == x_recovered)
                print(f"  [attacker] (demo check) matches known password "
                      f"'{args.verify_password}': {match}")
            print()

    if not found_any:
        print("  [attacker] no repeated commitments found across any user's sessions.")
        print("  [attacker] every login used a properly unique nonce — nothing to recover.")
        print("  [attacker] this is what a correctly-implemented client looks like.")


if __name__ == "__main__":
    main()
