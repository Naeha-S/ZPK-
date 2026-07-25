#!/usr/bin/env python3
"""
zkserver.py — the verifier. Listens on TCP port 8934.
Implements the verifier side of the secp256k1 Schnorr zero-knowledge identification protocol.

Flow:
1. Registration: Stores user public key X = x * G.
2. Login:
   - Receives login request, returns fresh random server_nonce.
   - Receives commitment R = k * G from client.
   - Sends random challenge scalar e (mod N) to client.
   - Receives response s = (k + e * x) mod N.
   - Verifies s * G == R + e * X.
   - Logs public session transcript (user, R, e, s) to sessions.log.
"""

import json
import secrets
import socketserver
from pathlib import Path
from eckit import G, N, scalar_mult, point_add, is_on_curve, point_from_hex, point_to_hex

HOST, PORT = "127.0.0.1", 8934
DB_FILE = Path("users_db.json")
SESSIONS_LOG = Path("sessions.log")

# In-memory user database persistent across sessions via JSON
users_db = {}

def load_users():
    global users_db
    if DB_FILE.exists():
        try:
            users_db = json.loads(DB_FILE.read_text())
        except Exception:
            users_db = {}

def save_users():
    DB_FILE.write_text(json.dumps(users_db, indent=2))


class ZKHandler(socketserver.StreamRequestHandler):
    def read_json(self):
        line = self.rfile.readline()
        if not line:
            return None
        return json.loads(line.decode('utf-8'))

    def send_json(self, obj):
        data = json.dumps(obj) + "\n"
        self.wfile.write(data.encode('utf-8'))
        self.wfile.flush()

    def handle(self):
        req = self.read_json()
        if not req:
            return

        cmd = req.get("cmd")
        if cmd == "register":
            user = req.get("user")
            X_hex = req.get("X")
            if not user or not X_hex:
                self.send_json({"status": "error", "message": "Missing user or X"})
                return
            
            X_pt = point_from_hex(X_hex)
            if not is_on_curve(X_pt):
                self.send_json({"status": "error", "message": "Invalid public key point"})
                return

            users_db[user] = X_hex
            save_users()
            print(f"  [server] Registered user '{user}' with public key {X_hex[0][:18]}...")
            self.send_json({"status": "ok", "message": f"User '{user}' registered."})

        elif cmd == "login":
            user = req.get("user")
            if user not in users_db:
                print(f"  [server] Login attempt failed: user '{user}' not registered")
                self.send_json({"status": "error", "message": "User not found"})
                return

            X_pt = point_from_hex(users_db[user])
            
            # Step 1: Send server nonce
            server_nonce = secrets.token_hex(16)
            self.send_json({"status": "ok", "server_nonce": server_nonce})

            # Step 2: Receive commitment R from client
            step2 = self.read_json()
            if not step2 or "R" not in step2:
                return
            
            R_hex = step2["R"]
            R_pt = point_from_hex(R_hex)
            if not is_on_curve(R_pt):
                self.send_json({"status": "error", "message": "Invalid commitment point R"})
                return

            # Generate random challenge scalar e mod N
            e = secrets.randbelow(N - 1) + 1
            self.send_json({"e": hex(e)})

            # Step 3: Receive response s from client
            step3 = self.read_json()
            if not step3 or "s" not in step3:
                return

            s = int(step3["s"], 16)

            # Verification equation: s * G == R + e * X
            sG = scalar_mult(s, G)
            eX = scalar_mult(e, X_pt)
            R_plus_eX = point_add(R_pt, eX)

            if sG == R_plus_eX:
                print(f"  [server] Login SUCCESSFUL for '{user}'")
                self.send_json({"result": "ok"})

                # Log transcript to sessions.log
                session_entry = {
                    "user": user,
                    "R": R_hex,
                    "e": hex(e),
                    "s": hex(s)
                }
                with SESSIONS_LOG.open("a") as f:
                    f.write(json.dumps(session_entry) + "\n")
            else:
                print(f"  [server] Login FAILED for '{user}' — proof verification invalid!")
                self.send_json({"result": "failed"})

class ThreadedTCPServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = True

def main():
    load_users()
    print(f"  [server] Starting ZKP Verification Server on {HOST}:{PORT}...")
    with ThreadedTCPServer((HOST, PORT), ZKHandler) as server:
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            print("\n  [server] Server stopped.")

if __name__ == "__main__":
    main()
