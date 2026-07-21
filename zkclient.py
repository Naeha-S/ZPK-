#!/usr/bin/env python3
"""
zkclient.py — the prover. Connects to zkserver.py over a real TCP socket
and proves knowledge of a password-derived secret without ever sending
the password, the secret, or any fixed function of the secret that
would let two sessions be linked.

  Register:            python3 zkclient.py register --user neha --password "hunter2"
  Login (correct):      python3 zkclient.py login    --user neha --password "hunter2"
  Login (buggy client): python3 zkclient.py login     --user neha --password "hunter2" --vulnerable

--vulnerable simulates a real bug class: a client that derives its nonce
without folding in the server's fresh randomness (e.g. a broken RNG, or a
developer who "optimized" nonce generation and got it wrong). It still
looks completely normal from the client's own perspective — the login
succeeds either way. The only visible difference is on the wire, which
is exactly what makes this bug class so dangerous in practice.
"""

import argparse
import hashlib
import hmac
import socket

from eckit import G, N, scalar_mult, derive_secret, point_to_hex

HOST, PORT = "127.0.0.1", 8934


def recv_json(rfile):
    import json
    line = rfile.readline()
    return json.loads(line) if line else None


def send_json(wfile, obj):
    import json
    wfile.write(json.dumps(obj) + "\n")
    wfile.flush()


def connect():
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.connect((HOST, PORT))
    return sock, sock.makefile("r"), sock.makefile("w")


def cmd_register(args):
    x = derive_secret(args.password)
    X = scalar_mult(x, G)

    sock, rfile, wfile = connect()
    send_json(wfile, {"cmd": "register", "user": args.user, "X": point_to_hex(X)})
    resp = recv_json(rfile)
    sock.close()

    print(f"  [client] registered '{args.user}'")
    print(f"  [client] public key sent:  {point_to_hex(X)[0][:18]}...")
    print(f"  [client] password/secret sent: NEVER")
    print(f"  [client] server response: {resp}")


def derive_nonce(x: int, transcript: bytes) -> int:
    """Deterministic nonce: HMAC(private key, transcript) -> scalar.
    Safe as long as `transcript` is unique per session (it includes the
    server's fresh random nonce). This is the RFC 6979-style fix: no
    reliance on the client's own RNG being good, but still unique
    per session because the server contributes fresh entropy first."""
    mac = hmac.new(x.to_bytes(32, "big"), transcript, hashlib.sha256).digest()
    k = int.from_bytes(mac, "big") % N
    return k if k != 0 else 1


def cmd_login(args):
    x = derive_secret(args.password)

    sock, rfile, wfile = connect()
    send_json(wfile, {"cmd": "login", "user": args.user})
    resp = recv_json(rfile)
    if resp.get("status") != "ok":
        print(f"  [client] login failed: {resp}")
        sock.close()
        return

    server_nonce = resp["server_nonce"]
    print(f"  [client] received server nonce: {server_nonce[:16]}...")

    if args.vulnerable:
        # BUG (intentional, for the demo): ignores server_nonce entirely.
        # Every login from this "broken" client reuses the same k.
        k = derive_nonce(x, b"")
        print(f"  [client] (VULNERABLE MODE) nonce ignores server randomness")
    else:
        k = derive_nonce(x, server_nonce.encode())
        print(f"  [client] nonce derived from secret + fresh server nonce")

    R = scalar_mult(k, G)
    send_json(wfile, {"R": point_to_hex(R)})

    resp2 = recv_json(rfile)
    e = int(resp2["e"], 16)

    s = (k + e * x) % N
    send_json(wfile, {"s": hex(s)})

    resp3 = recv_json(rfile)
    sock.close()

    print(f"  [client] password/secret sent to server: NEVER")
    print(f"  [client] server says: {resp3['result'].upper()}")


def main():
    parser = argparse.ArgumentParser(description="Zero-knowledge auth client")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_reg = sub.add_parser("register")
    p_reg.add_argument("--user", required=True)
    p_reg.add_argument("--password", required=True)

    p_login = sub.add_parser("login")
    p_login.add_argument("--user", required=True)
    p_login.add_argument("--password", required=True)
    p_login.add_argument("--vulnerable", action="store_true",
                          help="simulate a client that ignores server_nonce")

    args = parser.parse_args()
    if args.cmd == "register":
        cmd_register(args)
    elif args.cmd == "login":
        cmd_login(args)


if __name__ == "__main__":
    main()
