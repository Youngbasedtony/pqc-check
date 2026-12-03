#!/usr/bin/env bash
# pqc-site-check.sh - Check websites where you have accounts for Post-Quantum TLS
#                     and transport/certificate vulnerabilities.
#
# Safety & Privacy contract:
#   - Passive, read-only TLS handshake + optional HTTPS HEAD check for HSTS.
#   - Never logs in, never sends credentials, never fuzzes or exploits sites.
#   - 100% local: your site list never leaves your machine (except the normal
#     TLS handshake directly to each site you ask to check).
#   - Portable: works on macOS default Bash 3.2 and Linux Bash 4+.
#
# Usage:
#   ./pqc-site-check.sh                              # Interactive prompt
#   ./pqc-site-check.sh github.com cloudflare.com    # Check listed domains
#   ./pqc-site-check.sh --file sites.local.txt       # Batch check from file
#   ./pqc-site-check.sh --file sites.local.txt --html pqc-site-report.html

set -u

FORMAT="screen"
INPUT_FILE=""
HTML_OUT=""
INTERACTIVE=0
CHECK_HSTS=1
TIMEOUT_SECS=8
RAW_SITES=()
SITES=()

# Parallel arrays for Bash 3.2 compatibility
R_SITE=()
R_VERDICT=()
R_TLS=()
R_KEX=()
R_CIPHER=()
R_CERT=()
R_HSTS=()
R_ISSUES=()

usage() {
    cat <<'EOF'
pqc-site-check.sh - Account Website Post-Quantum & TLS Vulnerability Checker

Usage:
  ./pqc-site-check.sh [options] [domain_or_url ...]

Options:
  --interactive                  Prompt to paste/type websites interactively
  --file <path>                  Read domains or URLs from a file (one per line)
  --format screen|table|markdown|json
                                 Terminal output format (default: screen)
  --html <path>                  Write a self-contained interactive HTML report
  --no-hsts                      Skip HTTPS HEAD check for HSTS header
  --timeout <seconds>            Per-site network timeout (default: 8)
  -h, --help                     Show this help

Examples:
  ./pqc-site-check.sh
  ./pqc-site-check.sh github.com https://cloudflare.com signal.org
  ./pqc-site-check.sh --file sites.local.txt --html pqc-site-report.html
  cat my-sites.txt | ./pqc-site-check.sh --format markdown

Verdicts:
  PQ-SAFE      TLS 1.3 + hybrid ML-KEM KEX + 256-bit cipher + valid cert + HSTS
  PQ-PARTIAL   TLS 1.3 + hybrid ML-KEM KEX + valid cert, with minor hardening notes
  AT-RISK      Classical-only KEX (HNDL exposure), TLS < 1.3, weak/invalid cert, or SHA-1
  UNREACHABLE  DNS failure, connection refused, timeout, or offline/sandboxed
EOF
}

while [ $# -gt 0 ]; do
    case "$1" in
        --interactive|-i)
            INTERACTIVE=1
            shift
            ;;
        --file|-f)
            if [ $# -lt 2 ]; then
                echo "Error: --file requires a path." >&2
                exit 1
            fi
            INPUT_FILE="$2"
            shift 2
            ;;
        --format)
            if [ $# -lt 2 ]; then
                echo "Error: --format requires screen|table|markdown|json." >&2
                exit 1
            fi
            FORMAT="$2"
            shift 2
            ;;
        --html)
            if [ $# -lt 2 ]; then
                echo "Error: --html requires an output file path." >&2
                exit 1
            fi
            HTML_OUT="$2"
            shift 2
            ;;
        --no-hsts)
            CHECK_HSTS=0
            shift
            ;;
        --timeout)
            if [ $# -lt 2 ]; then
                echo "Error: --timeout requires a number of seconds." >&2
                exit 1
            fi
            TIMEOUT_SECS="$2"
            shift 2
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        -*)
            echo "Unknown option: $1" >&2
            usage >&2
            exit 1
            ;;
        *)
            RAW_SITES[${#RAW_SITES[@]}]="$1"
            shift
            ;;
    esac
done

case "$FORMAT" in
    screen|table|markdown|json) ;;
    *)
        echo "Error: invalid format '$FORMAT'. Use screen, table, markdown, or json." >&2
        exit 1
        ;;
esac

# Colors for screen output (only when writing to a TTY)
C_RESET="" C_BOLD="" C_DIM="" C_GREEN="" C_YELLOW="" C_RED="" C_CYAN="" C_GRAY=""
if [ "$FORMAT" = "screen" ] && [ -t 1 ] && [ -z "${NO_COLOR:-}" ]; then
    C_RESET="$(printf '\033[0m')"
    C_BOLD="$(printf '\033[1m')"
    C_DIM="$(printf '\033[2m')"
    C_GREEN="$(printf '\033[32m')"
    C_YELLOW="$(printf '\033[33m')"
    C_RED="$(printf '\033[31m')"
    C_CYAN="$(printf '\033[36m')"
    C_GRAY="$(printf '\033[90m')"
fi

# Find best OpenSSL 3.5+ binary with ML-KEM support
OPENSSL_BIN=""
OPENSSL_VER=""
OPENSSL_HAS_MLKEM=0

find_openssl() {
    local cand
    local candidates=()
    if command -v openssl >/dev/null 2>&1; then
        candidates[${#candidates[@]}]="$(command -v openssl)"
    fi
    for cand in /opt/homebrew/opt/openssl@3/bin/openssl /opt/homebrew/bin/openssl /usr/local/opt/openssl@3/bin/openssl /usr/local/bin/openssl /usr/bin/openssl; do
        if [ -x "$cand" ]; then
            candidates[${#candidates[@]}]="$cand"
        fi
    done

    local seen=" "
    for cand in "${candidates[@]}"; do
        case "$seen" in
            *" $cand "*) continue ;;
        esac
        seen="${seen}${cand} "
        if "$cand" list -kem-algorithms 2>/dev/null | grep -qi 'ML-KEM-768'; then
            OPENSSL_BIN="$cand"
            OPENSSL_VER="$("$cand" version 2>/dev/null | head -n1)"
            OPENSSL_HAS_MLKEM=1
            return
        fi
        if [ -z "$OPENSSL_BIN" ]; then
            OPENSSL_BIN="$cand"
            OPENSSL_VER="$("$cand" version 2>/dev/null | head -n1)"
        fi
    done
}

find_openssl
if [ -z "$OPENSSL_BIN" ]; then
    echo "Error: openssl is required but was not found in PATH." >&2
    exit 1
fi
if [ "$OPENSSL_HAS_MLKEM" -ne 1 ]; then
    echo "Warning: ${OPENSSL_VER} lacks ML-KEM-768 support. Install OpenSSL 3.5+ (macOS: 'brew install openssl@3') for accurate PQC checks." >&2
fi

# Portable timeout runner
run_with_timeout() {
    local secs="$1"
    shift
    if command -v timeout >/dev/null 2>&1; then
        timeout "$secs" "$@"
    elif command -v gtimeout >/dev/null 2>&1; then
        gtimeout "$secs" "$@"
    elif command -v perl >/dev/null 2>&1; then
        perl -e 'alarm shift; exec @ARGV' "$secs" "$@"
    else
        "$@"
    fi
}

# Normalize URL or domain into host:port (lowercase, deduplicated)
SEEN_SITES=" "
add_normalized_site() {
    local raw="$1"
    # Strip inline comments and whitespace
    raw="$(printf '%s' "$raw" | sed -e 's/#.*$//' -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//')"
    [ -z "$raw" ] && return

    # Strip scheme, userinfo, path, query, fragment
    local cleaned
    cleaned="$(printf '%s' "$raw" | sed -e 's|^[a-zA-Z][a-zA-Z0-9+.-]*://||' -e 's|^[^/]*@||' -e 's|[/?#].*$||' | tr '[:upper:]' '[:lower:]')"
    [ -z "$cleaned" ] && return

    # Basic validation: must look like a hostname[:port]
    if ! printf '%s' "$cleaned" | grep -qE '^[a-z0-9.-]+(:[0-9]+)?$'; then
        echo "Skipping invalid entry: $raw" >&2
        return
    fi

    local host port
    case "$cleaned" in
        *:*)
            host="${cleaned%:*}"
            port="${cleaned##*:}"
            ;;
        *)
            host="$cleaned"
            port="443"
            ;;
    esac

    # Require at least one dot (or localhost)
    case "$host" in
        *.*|localhost) ;;
        *)
            echo "Skipping invalid hostname: $raw" >&2
            return
            ;;
    esac

    local norm="${host}:${port}"
    case "$SEEN_SITES" in
        *" $norm "*) return ;;
    esac
    SEEN_SITES="${SEEN_SITES}${norm} "
    SITES[${#SITES[@]}]="$norm"
}

# Gather sites from --file
if [ -n "$INPUT_FILE" ]; then
    if [ ! -r "$INPUT_FILE" ]; then
        echo "Error: cannot read file '$INPUT_FILE'." >&2
        exit 1
    fi
    while IFS= read -r line || [ -n "$line" ]; do
        # Allow comma or space separated items on a line too
        line_clean="$(printf '%s' "$line" | sed 's/#.*$//' | tr ',' ' ')"
        for tok in $line_clean; do
            add_normalized_site "$tok"
        done
    done < "$INPUT_FILE"
fi

# Gather sites from CLI arguments
if [ "${#RAW_SITES[@]}" -gt 0 ]; then
    for s in "${RAW_SITES[@]}"; do
        s_clean="$(printf '%s' "$s" | tr ',' ' ')"
        for tok in $s_clean; do
            add_normalized_site "$tok"
        done
    done
fi

# If no sites provided yet: read piped stdin, or enter interactive mode on TTY
if [ "${#SITES[@]}" -eq 0 ]; then
    if [ "$INTERACTIVE" -eq 0 ] && [ ! -t 0 ]; then
        while IFS= read -r line || [ -n "$line" ]; do
            line_clean="$(printf '%s' "$line" | sed 's/#.*$//' | tr ',' ' ')"
            for tok in $line_clean; do
                add_normalized_site "$tok"
            done
        done
    else
        INTERACTIVE=1
    fi
fi

if [ "$INTERACTIVE" -eq 1 ]; then
    printf '%s\n' "${C_BOLD}${C_CYAN}=== Account Website Post-Quantum & TLS Screen Check ===${C_RESET}" >&2
    printf '%s\n' "Enter or paste websites where you have accounts (one per line, or comma/space separated)." >&2
    printf '%s\n' "Full URLs (https://example.com/login) or bare domains (example.com) both work." >&2
    printf '%s\n\n' "${C_DIM}Press Enter on an empty line when finished:${C_RESET}" >&2
    while IFS= read -r -p "> " line; do
        trimmed="$(printf '%s' "$line" | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//')"
        [ -z "$trimmed" ] && break
        line_clean="$(printf '%s' "$trimmed" | tr ',' ' ')"
        for tok in $line_clean; do
            add_normalized_site "$tok"
        done
    done
fi

if [ "${#SITES[@]}" -eq 0 ]; then
    echo "No valid websites provided. Run with --help for usage." >&2
    exit 1
fi

# CA bundle detection (macOS / Linux) for accurate certificate verification
CA_ARGS=""
for ca in /etc/ssl/cert.pem /etc/ssl/certs/ca-certificates.crt /etc/pki/tls/certs/ca-bundle.crt; do
    if [ -r "$ca" ]; then
        CA_ARGS="-CAfile $ca"
        break
    fi
done

json_escape() {
    printf '%s' "$1" | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g' -e 's/	/\\t/g' | tr '\n' ' '
}

md_escape() {
    printf '%s' "$1" | sed -e 's/|/\\|/g' | tr '\n' ' '
}

html_escape() {
    printf '%s' "$1" | sed -e 's/&/\&amp;/g' -e 's/</\&lt;/g' -e 's/>/\&gt;/g' -e 's/"/\&quot;/g'
}

check_one_site() {
    local target="$1"
    local host="${target%:*}"
    local port="${target##*:}"
    local display="$host"
    [ "$port" != "443" ] && display="$target"

    local out="" proto="" kex="" cipher="" verify_line="" verify_code=""
    local cert_pem="" cert_text="" pub_alg="" pub_bits="" sig_alg="" not_after=""
    local hsts_state="skipped"
    local issues=""
    local has_critical=0 has_warn=0

    # 1. Try TLS 1.3 handshake offering X25519MLKEM768 first, then classical fallbacks
    # shellcheck disable=SC2086
    if [ "$OPENSSL_HAS_MLKEM" -eq 1 ]; then
        out="$(run_with_timeout "$TIMEOUT_SECS" "$OPENSSL_BIN" s_client -connect "$target" -servername "$host" -tls1_3 -groups X25519MLKEM768:X25519:P-256 $CA_ARGS </dev/null 2>&1 || true)"
    else
        out="$(run_with_timeout "$TIMEOUT_SECS" "$OPENSSL_BIN" s_client -connect "$target" -servername "$host" -tls1_3 $CA_ARGS </dev/null 2>&1 || true)"
    fi

    proto="$(printf '%s\n' "$out" | awk -F': ' '/^[[:space:]]*Protocol[[:space:]]*:/{gsub(/^[[:space:]]+/,"",$2); print $2; exit}')"
    if [ -z "$proto" ]; then
        proto="$(printf '%s\n' "$out" | sed -n 's/^New, \([^,]*\), Cipher is .*/\1/p' | head -n1)"
    fi

    # Fallback handshake without -tls1_3 in case server only supports TLS 1.2 or older
    if [ -z "$proto" ]; then
        # shellcheck disable=SC2086
        out="$(run_with_timeout "$TIMEOUT_SECS" "$OPENSSL_BIN" s_client -connect "$target" -servername "$host" $CA_ARGS </dev/null 2>&1 || true)"
        proto="$(printf '%s\n' "$out" | awk -F': ' '/^[[:space:]]*Protocol[[:space:]]*:/{gsub(/^[[:space:]]+/,"",$2); print $2; exit}')"
        if [ -z "$proto" ]; then
            proto="$(printf '%s\n' "$out" | sed -n 's/^New, \([^,]*\), Cipher is .*/\1/p' | head -n1)"
        fi
    fi

    if [ -z "$proto" ]; then
        local idx="${#R_SITE[@]}"
        R_SITE[$idx]="$display"
        R_VERDICT[$idx]="UNREACHABLE"
        R_TLS[$idx]="-"
        R_KEX[$idx]="-"
        R_CIPHER[$idx]="-"
        R_CERT[$idx]="-"
        R_HSTS[$idx]="-"
        R_ISSUES[$idx]="Connection failed or timed out after ${TIMEOUT_SECS}s (DNS/firewall/offline?)"
        return
    fi

    # Extract KEX / Group
    kex="$(printf '%s\n' "$out" | awk -F': ' '/Negotiated TLS1\.3 group:/{print $2; exit}')"
    if [ -z "$kex" ]; then
        kex="$(printf '%s\n' "$out" | awk -F': ' '/Peer Temp Key:|Server Temp Key:/{print $2; exit}')"
    fi
    [ -z "$kex" ] && kex="classical-unknown"

    # Extract Cipher
    cipher="$(printf '%s\n' "$out" | awk -F': ' '/^[[:space:]]*Cipher[[:space:]]*:/{gsub(/^[[:space:]]+/,"",$2); print $2; exit}')"
    if [ -z "$cipher" ]; then
        cipher="$(printf '%s\n' "$out" | sed -n 's/^New, [^,]*, Cipher is \(.*\)/\1/p' | head -n1)"
    fi
    [ -z "$cipher" ] && cipher="unknown"

    # Extract Certificate Verify status
    verify_line="$(printf '%s\n' "$out" | grep -m1 'Verify return code:' | sed 's/^[[:space:]]*Verify return code:[[:space:]]*//' || true)"
    verify_code="$(printf '%s' "$verify_line" | awk '{print $1}')"

    # Extract Leaf Certificate info
    cert_pem="$(printf '%s\n' "$out" | sed -n '/-----BEGIN CERTIFICATE-----/,/-----END CERTIFICATE-----/p')"
    local cert_summary="unknown"
    if [ -n "$cert_pem" ]; then
        cert_text="$(printf '%s\n' "$cert_pem" | "$OPENSSL_BIN" x509 -noout -text -enddate 2>/dev/null || true)"
        pub_alg="$(printf '%s\n' "$cert_text" | awk -F': ' '/Public Key Algorithm:/{gsub(/^[[:space:]]+/,"",$2); print $2; exit}')"
        pub_bits="$(printf '%s\n' "$cert_text" | sed -n 's/.*Public-Key: (\([0-9][0-9]*\) bit).*/\1/p' | head -n1)"
        sig_alg="$(printf '%s\n' "$cert_text" | awk -F': ' '/Signature Algorithm:/{gsub(/^[[:space:]]+/,"",$2); print $2; exit}')"
        not_after="$(printf '%s\n' "$cert_text" | sed -n 's/^notAfter=//p' | head -n1)"

        case "$pub_alg" in
            *id-ecPublicKey*|*EC*) pub_alg="ECDSA" ;;
            *rsaEncryption*|*RSA*) pub_alg="RSA" ;;
        esac
        if [ -n "$pub_bits" ]; then
            cert_summary="${pub_alg}-${pub_bits}"
        else
            cert_summary="${pub_alg:-unknown}"
        fi
        [ -n "$not_after" ] && cert_summary="${cert_summary} (exp ${not_after})"
    fi

    # Evaluate vulnerabilities & PQC posture
    if [ "$proto" != "TLSv1.3" ]; then
        has_critical=1
        issues="${issues}No TLS 1.3 (${proto} only); "
    fi

    if printf '%s' "$kex" | grep -qi 'MLKEM'; then
        :
    elif [ "$OPENSSL_HAS_MLKEM" -ne 1 ]; then
        has_warn=1
        issues="${issues}Local OpenSSL lacks ML-KEM (could not test PQC KEX); "
    else
        has_critical=1
        issues="${issues}No post-quantum KEX (classical ${kex} - Harvest-Now Decrypt-Later risk); "
    fi

    if [ -n "$verify_code" ] && [ "$verify_code" != "0" ]; then
        has_critical=1
        issues="${issues}Certificate verification error (${verify_line}); "
    fi

    if printf '%s' "$sig_alg" | grep -qiE 'sha1|md5'; then
        has_critical=1
        issues="${issues}Weak certificate signature (${sig_alg}); "
    fi

    if [ "$pub_alg" = "RSA" ] && [ -n "$pub_bits" ]; then
        if [ "$pub_bits" -lt 2048 ]; then
            has_critical=1
            issues="${issues}Critically weak RSA-${pub_bits} certificate; "
        elif [ "$pub_bits" -lt 3072 ]; then
            has_warn=1
            issues="${issues}RSA-${pub_bits} cert (< 3072-bit CNSA 2.0 fallback target); "
        fi
    fi

    if printf '%s' "$cipher" | grep -qiE 'RC4|3DES|DES|NULL|EXPORT|MD5'; then
        has_critical=1
        issues="${issues}Weak/broken cipher (${cipher}); "
    elif printf '%s' "$cipher" | grep -qi '128'; then
        has_warn=1
        issues="${issues}128-bit symmetric cipher (${cipher}, prefer AES-256 or ChaCha20); "
    fi

    # Optional HSTS header check
    if [ "$CHECK_HSTS" -eq 1 ] && command -v curl >/dev/null 2>&1; then
        local hdrs hsts_val
        hdrs="$(curl -sI -L --max-redirs 2 --connect-timeout "$TIMEOUT_SECS" --max-time "$TIMEOUT_SECS" "https://${host}:${port}/" 2>/dev/null || true)"
        hsts_val="$(printf '%s\n' "$hdrs" | tr -d '\r' | grep -i '^strict-transport-security:' | tail -n1 || true)"
        if [ -n "$hsts_val" ]; then
            hsts_state="Yes"
        elif [ -n "$hdrs" ]; then
            hsts_state="No"
            has_warn=1
            issues="${issues}Missing HSTS header; "
        else
            hsts_state="Unknown"
        fi
    fi

    local verdict="PQ-SAFE"
    if [ "$has_critical" -eq 1 ]; then
        verdict="AT-RISK"
    elif [ "$has_warn" -eq 1 ]; then
        verdict="PQ-PARTIAL"
    fi

    if [ -z "$issues" ]; then
        issues="No transport issues found (hybrid PQ TLS 1.3 active)"
    else
        issues="${issues%; }"
    fi

    local idx="${#R_SITE[@]}"
    R_SITE[$idx]="$display"
    R_VERDICT[$idx]="$verdict"
    R_TLS[$idx]="$proto"
    R_KEX[$idx]="$kex"
    R_CIPHER[$idx]="$cipher"
    R_CERT[$idx]="$cert_summary"
    R_HSTS[$idx]="$hsts_state"
    R_ISSUES[$idx]="$issues"
}

TOTAL="${#SITES[@]}"
cur=0
for s in "${SITES[@]}"; do
    cur=$((cur + 1))
    if [ "$FORMAT" = "screen" ] && [ -t 2 ]; then
        printf '\r%s[%d/%d]%s Checking %-40s' "$C_CYAN" "$cur" "$TOTAL" "$C_RESET" "$s" >&2
    fi
    check_one_site "$s"
done
if [ "$FORMAT" = "screen" ] && [ -t 2 ]; then
    printf '\r%65s\r' '' >&2
fi

# Tally counts
safe_c=0 partial_c=0 risk_c=0 unreach_c=0
i=0
while [ "$i" -lt "${#R_SITE[@]}" ]; do
    case "${R_VERDICT[$i]}" in
        PQ-SAFE) safe_c=$((safe_c + 1)) ;;
        PQ-PARTIAL) partial_c=$((partial_c + 1)) ;;
        AT-RISK) risk_c=$((risk_c + 1)) ;;
        *) unreach_c=$((unreach_c + 1)) ;;
    esac
    i=$((i + 1))
done

# Render terminal output
if [ "$FORMAT" = "json" ]; then
    printf '{\n'
    printf '  "scanner": "%s",\n' "$(json_escape "$OPENSSL_VER")"
    printf '  "timestamp_utc": "%s",\n' "$(date -u '+%Y-%m-%dT%H:%M:%SZ')"
    printf '  "summary": {"total": %d, "pq_safe": %d, "pq_partial": %d, "at_risk": %d, "unreachable": %d},\n' "$TOTAL" "$safe_c" "$partial_c" "$risk_c" "$unreach_c"
    printf '  "sites": [\n'
    i=0
    while [ "$i" -lt "${#R_SITE[@]}" ]; do
        comma=","
        [ "$i" -eq "$(( ${#R_SITE[@]} - 1 ))" ] && comma=""
        printf '    {"site": "%s", "verdict": "%s", "tls": "%s", "kex": "%s", "cipher": "%s", "cert": "%s", "hsts": "%s", "findings": "%s"}%s\n' \
            "$(json_escape "${R_SITE[$i]}")" \
            "$(json_escape "${R_VERDICT[$i]}")" \
            "$(json_escape "${R_TLS[$i]}")" \
            "$(json_escape "${R_KEX[$i]}")" \
            "$(json_escape "${R_CIPHER[$i]}")" \
            "$(json_escape "${R_CERT[$i]}")" \
            "$(json_escape "${R_HSTS[$i]}")" \
            "$(json_escape "${R_ISSUES[$i]}")" \
            "$comma"
        i=$((i + 1))
    done
    printf '  ]\n'
    printf '}\n'
elif [ "$FORMAT" = "markdown" ]; then
    printf '# Account Website PQC & TLS Screen Check\n\n'
    printf 'Scanned **%d** site(s) using `%s`.\n\n' "$TOTAL" "$OPENSSL_VER"
    printf 'Summary: **%d PQ-SAFE** | **%d PQ-PARTIAL** | **%d AT-RISK** | **%d UNREACHABLE**\n\n' "$safe_c" "$partial_c" "$risk_c" "$unreach_c"
    printf '| Site | Verdict | TLS | Key Exchange | Cipher | HSTS | Findings |\n'
    printf '|---|---|---|---|---|---|---|\n'
    i=0
    while [ "$i" -lt "${#R_SITE[@]}" ]; do
        printf '| %s | `%s` | %s | %s | %s | %s | %s |\n' \
            "$(md_escape "${R_SITE[$i]}")" \
            "$(md_escape "${R_VERDICT[$i]}")" \
            "$(md_escape "${R_TLS[$i]}")" \
            "$(md_escape "${R_KEX[$i]}")" \
            "$(md_escape "${R_CIPHER[$i]}")" \
            "$(md_escape "${R_HSTS[$i]}")" \
            "$(md_escape "${R_ISSUES[$i]}")"
        i=$((i + 1))
    done
    printf '\n> Note: Checks transport/TLS cryptography (PQC KEX, TLS version, ciphers, cert validity, HSTS). It is not a web app scanner or breach lookup.\n'
elif [ "$FORMAT" = "table" ]; then
    printf '=== Account Website PQC & TLS Check (%d sites) ===\n' "$TOTAL"
    printf 'Summary: PQ-SAFE=%d  PQ-PARTIAL=%d  AT-RISK=%d  UNREACHABLE=%d\n\n' "$safe_c" "$partial_c" "$risk_c" "$unreach_c"
    printf '%-28s %-11s %-7s %-20s %s\n' 'SITE' 'VERDICT' 'TLS' 'KEX' 'FINDINGS'
    printf '%-28s %-11s %-7s %-20s %s\n' '----------------------------' '-----------' '-------' '--------------------' '----------------------------------------'
    i=0
    while [ "$i" -lt "${#R_SITE[@]}" ]; do
        printf '%-28s %-11s %-7s %-20s %s\n' \
            "${R_SITE[$i]}" "${R_VERDICT[$i]}" "${R_TLS[$i]}" "${R_KEX[$i]}" "${R_ISSUES[$i]}"
        i=$((i + 1))
    done
else
    # Screen view (rich terminal UI)
    printf '\n%s=== Account Website PQC & TLS Screen Check ===%s\n' "${C_BOLD}${C_CYAN}" "$C_RESET"
    printf '%sScanner:%s %s\n' "$C_DIM" "$C_RESET" "$OPENSSL_VER"
    printf '%sChecked:%s %d site(s)   ' "$C_BOLD" "$C_RESET" "$TOTAL"
    printf '%sPQ-SAFE: %d%s  ' "$C_GREEN" "$safe_c" "$C_RESET"
    printf '%sPQ-PARTIAL: %d%s  ' "$C_YELLOW" "$partial_c" "$C_RESET"
    printf '%sAT-RISK: %d%s  ' "$C_RED" "$risk_c" "$C_RESET"
    printf '%sUNREACHABLE: %d%s\n' "$C_GRAY" "$unreach_c" "$C_RESET"
    printf '========================================================================\n'

    i=0
    while [ "$i" -lt "${#R_SITE[@]}" ]; do
        vcol="$C_GRAY"
        case "${R_VERDICT[$i]}" in
            PQ-SAFE) vcol="$C_GREEN" ;;
            PQ-PARTIAL) vcol="$C_YELLOW" ;;
            AT-RISK) vcol="$C_RED" ;;
        esac
        printf '\n%s[%-11s]%s %s%s%s\n' "${C_BOLD}${vcol}" "${R_VERDICT[$i]}" "$C_RESET" "$C_BOLD" "${R_SITE[$i]}" "$C_RESET"
        printf '  %sTransport:%s %s | KEX: %s | Cipher: %s | HSTS: %s\n' "$C_DIM" "$C_RESET" "${R_TLS[$i]}" "${R_KEX[$i]}" "${R_CIPHER[$i]}" "${R_HSTS[$i]}"
        printf '  %sCert:%s      %s\n' "$C_DIM" "$C_RESET" "${R_CERT[$i]}"
        printf '  %sFindings:%s  %s%s%s\n' "$C_DIM" "$C_RESET" "$vcol" "${R_ISSUES[$i]}" "$C_RESET"
        i=$((i + 1))
    done

    printf '\n========================================================================\n'
    printf '%sScope:%s Passive TLS/HTTPS crypto check (PQC KEX, TLS 1.3, ciphers, cert, HSTS).\n' "$C_DIM" "$C_RESET"
    printf '%sTip:%s   For AT-RISK sites, avoid sending highly sensitive long-lived secrets over\n' "$C_DIM" "$C_RESET"
    printf '       classical-only sessions, and rotate passwords once the site enables PQC.\n'
fi

# Optional self-contained interactive HTML screen report
if [ -n "$HTML_OUT" ]; then
    NOW_UTC="$(date -u '+%Y-%m-%d %H:%M UTC')"
    {
        cat <<EOF
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>PQC Account Website Screen Check</title>
<style>
  :root { --bg:#0d1117; --card:#161b22; --border:#30363d; --text:#e6edf3; --muted:#8b949e; --green:#3fb950; --yellow:#d29922; --red:#f85149; --gray:#6e7681; --accent:#58a6ff; }
  * { box-sizing: border-box; }
  body { margin:0; padding:24px; background:var(--bg); color:var(--text); font:14px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif; }
  .wrap { max-width:1120px; margin:0 auto; }
  h1 { margin:0 0 6px; font-size:22px; }
  .sub { color:var(--muted); margin:0 0 20px; font-size:13px; }
  .cards { display:grid; grid-template-columns:repeat(auto-fit,minmax(160px,1fr)); gap:12px; margin-bottom:20px; }
  .card { background:var(--card); border:1px solid var(--border); border-radius:10px; padding:14px 16px; }
  .card .num { font-size:26px; font-weight:700; }
  .card .lbl { color:var(--muted); font-size:12px; text-transform:uppercase; letter-spacing:.04em; }
  .c-green .num { color:var(--green); } .c-yellow .num { color:var(--yellow); } .c-red .num { color:var(--red); } .c-gray .num { color:var(--gray); }
  .bar { display:flex; flex-wrap:wrap; gap:8px; align-items:center; margin-bottom:14px; }
  .pill { background:var(--card); color:var(--text); border:1px solid var(--border); border-radius:999px; padding:6px 12px; cursor:pointer; font-size:13px; }
  .pill.active { border-color:var(--accent); color:var(--accent); }
  input[type=search] { margin-left:auto; background:var(--card); color:var(--text); border:1px solid var(--border); border-radius:8px; padding:7px 12px; min-width:220px; font-size:13px; }
  table { width:100%; border-collapse:collapse; background:var(--card); border:1px solid var(--border); border-radius:10px; overflow:hidden; }
  th, td { text-align:left; padding:11px 12px; border-bottom:1px solid var(--border); vertical-align:top; }
  th { font-size:12px; color:var(--muted); text-transform:uppercase; letter-spacing:.04em; background:#12171f; }
  tr:last-child td { border-bottom:none; }
  .badge { display:inline-block; padding:2px 8px; border-radius:999px; font-size:11px; font-weight:700; letter-spacing:.03em; }
  .b-PQ-SAFE { background:rgba(63,185,80,.16); color:var(--green); border:1px solid rgba(63,185,80,.4); }
  .b-PQ-PARTIAL { background:rgba(210,153,34,.16); color:var(--yellow); border:1px solid rgba(210,153,34,.4); }
  .b-AT-RISK { background:rgba(248,81,73,.16); color:var(--red); border:1px solid rgba(248,81,73,.4); }
  .b-UNREACHABLE { background:rgba(110,118,129,.18); color:var(--gray); border:1px solid rgba(110,118,129,.4); }
  .mono { font-family:ui-monospace,SFMono-Regular,Menlo,monospace; font-size:12px; }
  .foot { margin-top:16px; color:var(--muted); font-size:12px; }
</style>
</head>
<body>
<div class="wrap">
  <h1>Post-Quantum &amp; TLS Account Website Check</h1>
  <p class="sub">Generated ${NOW_UTC} &middot; Scanner: $(html_escape "$OPENSSL_VER") &middot; 100% local report</p>
  <div class="cards">
    <div class="card"><div class="num">${TOTAL}</div><div class="lbl">Sites Checked</div></div>
    <div class="card c-green"><div class="num">${safe_c}</div><div class="lbl">PQ-Safe</div></div>
    <div class="card c-yellow"><div class="num">${partial_c}</div><div class="lbl">PQ-Partial</div></div>
    <div class="card c-red"><div class="num">${risk_c}</div><div class="lbl">At Risk</div></div>
    <div class="card c-gray"><div class="num">${unreach_c}</div><div class="lbl">Unreachable</div></div>
  </div>
  <div class="bar">
    <button class="pill active" data-filter="ALL">All (${TOTAL})</button>
    <button class="pill" data-filter="AT-RISK">At Risk (${risk_c})</button>
    <button class="pill" data-filter="PQ-PARTIAL">PQ-Partial (${partial_c})</button>
    <button class="pill" data-filter="PQ-SAFE">PQ-Safe (${safe_c})</button>
    <button class="pill" data-filter="UNREACHABLE">Unreachable (${unreach_c})</button>
    <input id="q" type="search" placeholder="Filter by domain or finding...">
  </div>
  <table>
    <thead><tr><th>Site</th><th>Verdict</th><th>TLS / KEX</th><th>Cipher &amp; Cert</th><th>HSTS</th><th>Findings</th></tr></thead>
    <tbody id="rows">
EOF
        i=0
        while [ "$i" -lt "${#R_SITE[@]}" ]; do
            printf '      <tr data-verdict="%s"><td><strong>%s</strong></td><td><span class="badge b-%s">%s</span></td><td class="mono">%s<br>%s</td><td class="mono">%s<br>%s</td><td>%s</td><td>%s</td></tr>\n' \
                "$(html_escape "${R_VERDICT[$i]}")" \
                "$(html_escape "${R_SITE[$i]}")" \
                "$(html_escape "${R_VERDICT[$i]}")" \
                "$(html_escape "${R_VERDICT[$i]}")" \
                "$(html_escape "${R_TLS[$i]}")" \
                "$(html_escape "${R_KEX[$i]}")" \
                "$(html_escape "${R_CIPHER[$i]}")" \
                "$(html_escape "${R_CERT[$i]}")" \
                "$(html_escape "${R_HSTS[$i]}")" \
                "$(html_escape "${R_ISSUES[$i]}")"
            i=$((i + 1))
        done
        cat <<'EOF'
    </tbody>
  </table>
  <p class="foot">Scope: Passive TLS/HTTPS cryptographic audit (TLS 1.3, hybrid ML-KEM key exchange, symmetric cipher strength, certificate validity/key size, HSTS). Does not test application logic or check credential breach databases. Rotate passwords on AT-RISK sites after they upgrade to post-quantum TLS.</p>
</div>
<script>
(function(){
  var filter='ALL', q=document.getElementById('q'), rows=document.querySelectorAll('#rows tr'), pills=document.querySelectorAll('.pill');
  function apply(){
    var term=(q.value||'').toLowerCase();
    rows.forEach(function(r){
      var v=r.getAttribute('data-verdict');
      var okF=(filter==='ALL'||v===filter);
      var okQ=(!term||r.textContent.toLowerCase().indexOf(term)!==-1);
      r.style.display=(okF&&okQ)?'':'none';
    });
  }
  pills.forEach(function(p){
    p.addEventListener('click',function(){
      pills.forEach(function(x){x.classList.remove('active');});
      p.classList.add('active'); filter=p.getAttribute('data-filter'); apply();
    });
  });
  q.addEventListener('input',apply);
})();
</script>
</body>
</html>
EOF
    } > "$HTML_OUT"
    printf 'Saved interactive HTML screen report to: %s\n' "$HTML_OUT" >&2
fi
