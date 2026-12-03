# Contributing

PRs and issues are welcome. People paste `README.md` into coding agents and run `pqc-check.sh` on real laptops and servers, so every check and template has to be safe and accurate.

## Rules

- **Checks are strictly read-only.** Anything that changes files, installs packages, or restarts services belongs in Phase 2 fixes or `templates/`, never in `pqc-check.sh` or Phase 1.
- **Never print secrets.** Do not output private keys, WireGuard PSKs, API tokens, process arguments, or raw config values. Count items or report presence only.
- **Cite public sources.** Every version requirement, CVE, or algorithm recommendation needs a public reference (NIST FIPS, NSA CNSA 2.0, OpenSSH release notes, OpenSSL release notes, vendor advisories).
- **Keep `pqc-check.sh` portable.** It must run on macOS default `/bin/bash` (Bash 3.2) and Linux Bash 4+ with standard POSIX utilities. Avoid GNU-only flags (`grep -P`, `sed -i` without fallback) and Bash 4+ features (`declare -A`, `mapfile`).
- **Protect against lockouts.** Any SSH, TLS, or VPN hardening guide must include a dry-run test, a rollback step, and a warning about breaking legacy clients or hosts.
- **Test before submitting.** Run `bash -n pqc-check.sh` and execute `./pqc-check.sh` on your machine. Include OS and tool versions in your PR description.
- **Plain, short sentences.** Avoid hype and keep instructions direct.

## Platform support

`README.md` and `pqc-check.sh` cover macOS and Linux. PRs adding Windows (PowerShell) equivalents as `windows.md` and `pqc-check.ps1` with the same read-only contract are welcome.
