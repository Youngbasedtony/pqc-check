# Credential Rotation Inventory (Item 6)

Copy this file to `credential-inventory.local.md` (already gitignored) before filling it in. **Never paste actual secrets, tokens, private keys, or passwords into this file.** Track only the credential name, where it lives, whether its transport is now PQ-safe, and when it was rotated.

## Rule of Order

**Upgrade transport first, rotate second.** Rotating a credential over a classical-only TLS or SSH session defeats the point. Verify Item 1 (SSH) and Item 2 (TLS) on the target endpoint before issuing the new secret.

## Priority Order

1. **Long-lived root / admin credentials** (cloud IAM keys, SSH keys with sudo/root access, database master passwords, VPN private keys + PSKs).
2. **API tokens & CI/CD secrets** (GitHub PATs, npm/PyPI publish tokens, container registry tokens, webhook secrets).
3. **Interactive passwords & session cookies** (password manager master account, email, registrar, DNS, hosting panels).

## Tracking Table

| Priority | System / Service | Credential Type | Transport PQ-Safe? (SSH/TLS) | Rotated Date | Old Credential Revoked? | Notes |
|---|---|---|---|---|---|---|
| P1 | Example: Production SSH host | SSH key / sudo password | [ ] Verified (`mlkem768x25519-sha256`) | YYYY-MM-DD | [ ] Yes | Replace `~/.ssh/id_*` and update `authorized_keys` |
| P1 | Example: AWS / GCP / Cloud | Access key / Service account | [ ] Verified (`X25519MLKEM768`) | YYYY-MM-DD | [ ] Yes | Prefer short-lived OIDC / SSO over static keys |
| P1 | Example: WireGuard peers | Peer keys + 256-bit PSK | [ ] PSK added | YYYY-MM-DD | [ ] Yes | Generate with `wg genpsk` |
| P2 | Example: GitHub / GitLab | SSH key / PAT | [ ] Verified | YYYY-MM-DD | [ ] Yes | Prefer fine-grained, short-lived tokens |
| P2 | Example: Database | App & admin passwords | [ ] Verified | YYYY-MM-DD | [ ] Yes | Rotate after DB TLS 1.3 PQC or WireGuard tunnel |
| P2 | Example: CI/CD secrets | Deploy keys / registry tokens | [ ] Verified | YYYY-MM-DD | [ ] Yes | Rotate in GitHub Actions / Vault / secret store |
| P3 | Example: Package registries | npm / PyPI / Docker tokens | [ ] Verified | YYYY-MM-DD | [ ] Yes | Use Trusted Publishers (OIDC) where available |
