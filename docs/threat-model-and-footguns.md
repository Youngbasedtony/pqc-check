# Threat Model, Priorities, and Footguns

A 10-item post-quantum checklist can make every item feel equally urgent. In practice, quantum risk does not hit all cryptography at the same time. Doing the wrong step first can lock you out of servers or break key security in worse ways than a quantum computer would.

## 1. Why Key Exchange Comes First (Harvest-Now, Decrypt-Later)

A future cryptographically relevant quantum computer (CRQC) running Shor's algorithm breaks classical asymmetric key exchange (X25519, ECDH, DH, RSA key transport) and classical digital signatures (RSA, ECDSA, Ed25519).

The timing difference is huge:

- **Confidentiality (key exchange) is exposed today.** An adversary can record your SSH, TLS, VPN, and encrypted email traffic now and decrypt it years later when quantum hardware matures. That is Harvest-Now, Decrypt-Later (HNDL).
- **Authentication (signatures / certificates) cannot be broken retroactively.** Recording a signed TLS handshake or Git commit today does not let an attacker forge a signature in the past. Authentication breaks only once a CRQC exists in real time.

Prioritize in this order:
1. **Transport confidentiality (Items 1, 2, 5, 4):** OpenSSH hybrid KEX, TLS 1.3 hybrid KEX, WireGuard 256-bit PSKs, PQ messengers.
2. **Email and long-lived secrets (Items 3, 6):** Stop sending highly sensitive data via classical PGP/S/MIME. Rotate long-lived credentials that crossed classical-only SSH/TLS.
3. **Symmetric crypto and legacy fallbacks (Items 9, 10):** Prefer AES-256 / ChaCha20 and SHA-384+. Audit and isolate RSA < 3072 or legacy endpoints.
4. **PKI and signing transitions (Items 7, 8):** Migrate internal PKI first. Plan crypto-agility for public WebPKI and code signing.

## 2. Major Footguns to Avoid

### Footgun A: Disabling classical SSH KEX globally before testing hosts
Setting `KexAlgorithms mlkem768x25519-sha256` in global `~/.ssh/config` or `/etc/ssh/sshd_config` will immediately break connections to any host or client running OpenSSH < 9.9 (or non-OpenSSH appliances like routers, switches, and older Git hosts).

**Safe approach:**
- Upgrade client and server to OpenSSH 10.0+ first (it negotiates `mlkem768x25519-sha256` automatically by default).
- Test each server with `ssh -vv` to confirm the negotiated KEX.
- Disable classical fallbacks on servers you control only after confirming all authorized admin clients support OpenSSH 9.9+, and keep a second SSH session open while reloading `sshd`.
- On your laptop, scope strict `KexAlgorithms` to specific `Host` blocks or keep an explicit `Host legacy-*` exception block.

### Footgun B: Pinning classical curves in Nginx or Caddy
Older TLS hardening guides include lines like `ssl_ecdh_curve X25519;` in Nginx or custom `curves` in Caddy/Go. On OpenSSL 3.5+ and Go 1.24+, those old directives **silently disable** `X25519MLKEM768`. Either omit the directive to use the modern PQC default, or explicitly list `X25519MLKEM768` first.

### Footgun C: Using stateful hash-based signing (LMS/HSS, XMSS/XMSS-MT) without an HSM
Item 8 recommends stateful hash-based signatures (LMS, HSS, XMSS, XMSS-MT) for hardware and software signing, which aligns with NSA CNSA 2.0 for firmware and software release infrastructure.

**Critical warning:** Stateful schemes use one-time signing leaves tracked by an internal state counter. If that state is ever reused (for example, restoring a VM snapshot, copying a key onto two CI runners, or recovering a backup), the signing key is **catastrophically compromised** against classical attackers today.

- Only use LMS/HSS or XMSS/XMSS-MT inside a dedicated HSM or purpose-built signing service that enforces monotonic state in hardware.
- For individual developers, laptops, and ephemeral CI runners, use **stateless** post-quantum signatures instead: **ML-DSA (FIPS 204)** or **SLH-DSA (FIPS 205)**.

### Footgun D: Treating AES-128 as broken tomorrow
Grover's algorithm gives a theoretical quadratic speedup against symmetric ciphers and hash preimages, which reduces idealized security bits by half (AES-128 to ~64 bits in an idealized oracle model). In reality, Grover's algorithm does not parallelize well and requires massive circuit depth, so AES-128 is far less exposed than RSA/ECC. Still, migrating to **AES-256** or **ChaCha20** and **SHA-384 / SHA-512 / SHA-3 / BLAKE2b / BLAKE3** is good defense-in-depth and aligns with CNSA 2.0. Never sacrifice hybrid PQC key exchange to chase AES-128 first.

### Footgun E: Expecting public browsers to trust ML-DSA leaf certs everywhere
OpenSSL 3.5 natively supports ML-DSA (FIPS 204) and SLH-DSA (FIPS 205), so you can build an internal PQC CA today for mTLS, VPNs, and internal services. Public WebPKI (public CAs and browser root programs) rolls out on CA/B Forum timelines. For public HTTPS endpoints, focus on **TLS 1.3 hybrid KEX (`X25519MLKEM768`)** right now and keep your certificate automation ready for PQC chains as public CAs enable them.

## 3. Reference Standards

- **FIPS 203 (ML-KEM):** Module-Lattice-Based Key-Encapsulation Mechanism (`https://csrc.nist.gov/pubs/fips/203/final`)
- **FIPS 204 (ML-DSA):** Module-Lattice-Based Digital Signature Standard (`https://csrc.nist.gov/pubs/fips/204/final`)
- **FIPS 205 (SLH-DSA):** Stateless Hash-Based Digital Signature Standard (`https://csrc.nist.gov/pubs/fips/205/final`)
- **NSA CNSA 2.0:** Commercial National Security Algorithm Suite 2.0 (`https://media.defense.gov/2022/Sep/07/2003071834/-1/-1/0/CSA_CNSA_2.0_ALGORITHMS_.PDF`)
- **OpenSSH 10.0 Release Notes:** Default `mlkem768x25519-sha256` KEX (`https://www.openssh.com/txt/release-10.0`)
- **OpenSSL 3.5 Release Notes:** Native ML-KEM, ML-DSA, SLH-DSA (`https://openssl-library.org/news/openssl-3.5-notes/`)
- **WireGuard Protocol:** Pre-shared symmetric key mode (`https://www.wireguard.com/protocol/`)
- **Apple PQ3:** Post-quantum iMessage protocol (`https://security.apple.com/blog/imessage-pq3/`)
- **Signal SPQR & RingRTC:** Post-quantum ratchet (`https://signal.org/blog/spqr/`) and CVE-2026-113380 RingRTC >= 2.72.0 fix
