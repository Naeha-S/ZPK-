# ZKP- : Zero-Knowledge Proof Authentication & Nonce Reuse Recovery

[![Python 3.8+](https://img.shields.io/badge/python-3.8+-blue.svg)](https://www.python.org/downloads/)
[![Cryptography](https://img.shields.io/badge/curve-secp256k1-green.svg)](https://en.wikipedia.org/wiki/Secp256k1)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

A pure Python, zero-dependency implementation of a **Zero-Knowledge Password Authentication Protocol** over the **secp256k1** elliptic curve (the same curve used in Bitcoin and Ethereum). 

This project demonstrates how a user can authenticate to a server without ever transmitting their password, private key, or any static derivative. Additionally, it highlights a real-world cryptographic vulnerability: **passive private key recovery via nonce reuse**.

---

## Table of Contents
- [Architecture & Protocol Flow](#architecture--protocol-flow)
- [Mathematical Foundations](#mathematical-foundations)
- [Cryptographic Vulnerability (Nonce Reuse Attack)](#cryptographic-vulnerability-nonce-reuse-attack)
- [Project Directory](#project-directory)
- [Getting Started & Quickstart](#getting-started--quickstart)
- [Key Improvements & Security Roadmap](#key-improvements--security-roadmap)

---

## Architecture & Protocol Flow

The protocol follows an interactive **Schnorr Identification Scheme** over elliptic curve secp256k1:

```
  CLIENT (Prover)                                     SERVER (Verifier)
-------------------                                 -------------------
1. x = SHA256(password) mod N
   X = x * G  [Public Key]  --- Register X --->  Stores (user -> X)

2. Login Request           --- Login "neha" ---> Generates server_nonce
                           <-- server_nonce --- 

3. k = HMAC_x(server_nonce)
   R = k * G  [Commitment] --- Commitment R ---> Validates R is on curve
                           <-- Challenge e  --- Generates random e in [1, N-1]

4. s = (k + e * x) mod N
   Proof Response          --- Response s   ---> Computes:
                                                   sG = s * G
                                                   R_plus_eX = R + e * X
                                                 Checks: sG == R_plus_eX
                                                 Logs (user, R, e, s) to sessions.log
```

---

## Mathematical Foundations

### 1. Elliptic Curve Parameters (`secp256k1`)
- **Field Characteristic $p$**: `0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F`
- **Curve Equation**: $y^2 = x^3 + 7 \pmod p$
- **Base Generator $G$**: $(G_x, G_y)$
- **Group Order $N$**: `0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141`

### 2. Schnorr Proof Correctness
The server verifies the proof equation:
$$s \cdot G \stackrel{?}{=} R + e \cdot X$$

**Proof:**
$$s \cdot G = ((k + e \cdot x) \bmod N) \cdot G = k \cdot G + e \cdot (x \cdot G) = R + e \cdot X$$

---

## Cryptographic Vulnerability (Nonce Reuse Attack)

When `--vulnerable` mode is enabled, the client generates its nonce $k$ deterministically without incorporating the server's session randomness:
$$k = \text{HMAC}_x(\epsilon)$$

If a client logs in twice with the same vulnerable implementation, it reuses $k$, resulting in duplicate commitment points $R = k \cdot G$ across two sessions.

An eavesdropper reading only public wire transcripts from `sessions.log`:
- Session 1 transcript: $(R, e_1, s_1)$ where $s_1 = k + e_1 x \pmod N$
- Session 2 transcript: $(R, e_2, s_2)$ where $s_2 = k + e_2 x \pmod N$

By subtracting the two equations:
$$s_1 - s_2 \equiv (e_1 - e_2) x \pmod N$$

Because $e_1 \neq e_2$, $(e_1 - e_2)$ is invertible modulo $N$. The attacker extracts the private key $x$ directly:
$$x \equiv (s_1 - s_2) \cdot (e_1 - e_2)^{-1} \pmod N$$

---

## Project Directory

| File | Description |
|---|---|
| [`eckit.py`](file:///c:/Users/NAEHA/ZPK-/eckit.py) | From-scratch secp256k1 elliptic curve arithmetic, point addition, scalar multiplication, and modular inverses. |
| [`zkserver.py`](file:///c:/Users/NAEHA/ZPK-/zkserver.py) | TCP verifier server. Manages user registration, issues challenges, verifies proofs, and appends network transcripts to `sessions.log`. |
| [`zkclient.py`](file:///c:/Users/NAEHA/ZPK-/zkclient.py) | Prover client CLI. Supports user registration, secure login (RFC 6979 style nonces), and `--vulnerable` login mode. |
| [`recover_attack.py`](file:///c:/Users/NAEHA/ZPK-/recover_attack.py) | Eavesdropper attack script. Parses `sessions.log` for repeated commitments and recovers private keys algebraically. |

---

## Getting Started & Quickstart

### Prerequisites
- Python 3.8 or higher. No external pip dependencies required.

### 1. Launch the Server
```bash
python zkserver.py
```

### 2. Register a User
```bash
python zkclient.py register --user neha --password "hunter2"
```

### 3. Perform a Secure Login
```bash
python zkclient.py login --user neha --password "hunter2"
```

### 4. Simulate Nonce Reuse Vulnerability
Run two consecutive logins with the `--vulnerable` flag:
```bash
python zkclient.py login --user neha --password "hunter2" --vulnerable
python zkclient.py login --user neha --password "hunter2" --vulnerable
```

### 5. Execute Passive Key Recovery Attack
```bash
python recover_attack.py --verify-password "hunter2"
```

---

## Key Improvements & Security Roadmap

### Security & Cryptographic Robustness
1. **Fiat-Shamir Transformation (Non-Interactive ZKP)**:
   Convert the 3-pass interactive protocol into a 1-pass non-interactive proof by deriving the challenge scalar $e$ using a cryptographic hash:
   $$e = \text{SHA-256}(G \parallel X \parallel R \parallel \text{timestamp})$$
2. **Hardened Key Derivation Function (KDF)**:
   Replace plain single-pass `SHA-256(password)` with Argon2id or PBKDF2-HMAC-SHA256 with user-specific salts to mitigate dictionary and pre-computation table attacks.
3. **Constant-Time Elliptic Curve Operations**:
   Replace basic double-and-add scalar multiplication with Montgomery Ladder or fixed-window regular scalar multiplication to prevent timing side-channel attacks.
4. **Transport Layer Security (TLS)**:
   Wrap raw TCP socket communications in TLS (`ssl.SSLContext`) to enforce confidentiality, server authentication, and tamper resistance.

### Architecture & Operational Quality
5. **Database & Storage Abstraction**:
   Migrate user store and session logs from raw JSON files to SQLite or PostgreSQL with proper connection pooling and transactional integrity.
6. **Replay & Timed Challenge Expiration**:
   Enforce non-reusable session tokens and TTL (Time-to-Live) bounds on challenges to prevent replay or delayed response attacks.
7. **Comprehensive Unit & Integration Test Suite**:
   Add `unittest`/`pytest` suites validating curve arithmetic corner cases (point at infinity, order bounds, invalid curve attacks).
