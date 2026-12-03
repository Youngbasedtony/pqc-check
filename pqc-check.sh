#!/usr/bin/env bash
# pqc-check.sh - Read-only Post-Quantum Cryptography (PQC) audit for macOS & Linux.
#
# Safety contract:
#   - Strictly read-only: changes nothing on disk, installs nothing, never calls sudo.
#   - Never prints secrets: no private keys, PSKs, tokens, emails, or process arguments.
#   - Portable: works on macOS default Bash 3.2 and Linux Bash 4+.
#
# Usage:
#   ./pqc-check.sh [--format table|markdown|json] [--tls-host host[:port]]... [--ssh-host alias]...

set -u

FORMAT="table"
TLS_HOSTS=()
SSH_HOSTS=()

# Parallel arrays for Bash 3.2 compatibility
ITEM_IDS=()
ITEM_NAMES=()
ITEM_STATUSES=()
ITEM_EVIDENCE=()

usage() {
    cat <<'EOF'
pqc-check.sh - Read-only post-quantum readiness audit (macOS & Linux)

Usage:
  ./pqc-check.sh [options]

Options:
  --format table|markdown|json   Output format (default: table)
  --tls-host host[:port]         Probe a TLS endpoint for X25519MLKEM768 (repeatable)
  --ssh-host alias               Inspect effective SSH KEX/cipher config via `ssh -G` (repeatable)
  -h, --help                     Show this help

Statuses:
  ok        Meets post-quantum or hardened target on this check
  partial   Hybrid PQC supported, but classical fallbacks or partial gaps remain
  at-risk   Classical-only or weak/unpatched component detected
  manual    Requires human inventory or architectural decision
  unknown   Could not inspect (missing tool or needs elevated permissions)
EOF
}

while [ $# -gt 0 ]; do
    case "$1" in
        --format)
            if [ $# -lt 2 ]; then
                echo "Error: --format requires an argument (table|markdown|json)." >&2
                exit 1
            fi
            FORMAT="$2"
            shift 2
            ;;
        --tls-host)
            if [ $# -lt 2 ]; then
                echo "Error: --tls-host requires a host[:port] argument." >&2
                exit 1
            fi
            TLS_HOSTS[${#TLS_HOSTS[@]}]="$2"
            shift 2
            ;;
        --ssh-host)
            if [ $# -lt 2 ]; then
                echo "Error: --ssh-host requires a host or alias argument." >&2
                exit 1
            fi
            SSH_HOSTS[${#SSH_HOSTS[@]}]="$2"
            shift 2
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "Unknown option: $1" >&2
            usage >&2
            exit 1
            ;;
    esac
done

case "$FORMAT" in
    table|markdown|json) ;;
    *)
        echo "Error: invalid format '$FORMAT'. Use table, markdown, or json." >&2
        exit 1
        ;;
esac

OS_NAME="$(uname -s 2>/dev/null || echo unknown)"
HOST_OS="$OS_NAME"
if [ "$OS_NAME" = "Darwin" ] && command -v sw_vers >/dev/null 2>&1; then
    HOST_OS="macOS $(sw_vers -productVersion 2>/dev/null || echo unknown)"
elif [ -r /etc/os-release ]; then
    PRETTY="$(grep -m1 '^PRETTY_NAME=' /etc/os-release 2>/dev/null | cut -d= -f2- | tr -d '"')"
    if [ -n "$PRETTY" ]; then
        HOST_OS="$PRETTY"
    fi
fi

add_result() {
    local idx="${#ITEM_IDS[@]}"
    ITEM_IDS[$idx]="$1"
    ITEM_NAMES[$idx]="$2"
    ITEM_STATUSES[$idx]="$3"
    ITEM_EVIDENCE[$idx]="$4"
}

json_escape() {
    printf '%s' "$1" | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g' -e 's/	/\\t/g' | tr '\n' ' '
}

md_escape() {
    printf '%s' "$1" | sed -e 's/|/\\|/g' | tr '\n' ' '
}

# Helper: find best OpenSSL binary (macOS often ships LibreSSL at /usr/bin/openssl
# while Homebrew installs OpenSSL 3.5+ in /opt/homebrew/opt/openssl@3/bin/openssl).
BEST_OPENSSL=""
BEST_OPENSSL_VER=""
BEST_OPENSSL_HAS_MLKEM=0
BEST_OPENSSL_HAS_MLDSA=0
BEST_OPENSSL_HAS_SLHDSA=0

detect_openssl() {
    local cand ver
    local candidates=()
    if command -v openssl >/dev/null 2>&1; then
        candidates[${#candidates[@]}]="$(command -v openssl)"
    fi
    for cand in /opt/homebrew/opt/openssl@3/bin/openssl /usr/local/opt/openssl@3/bin/openssl /usr/bin/openssl; do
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
        ver="$("$cand" version 2>/dev/null || true)"
        if [ -z "$BEST_OPENSSL" ]; then
            BEST_OPENSSL="$cand"
            BEST_OPENSSL_VER="$ver"
        fi
        if "$cand" list -kem-algorithms 2>/dev/null | grep -qi 'ML-KEM-768'; then
            BEST_OPENSSL="$cand"
            BEST_OPENSSL_VER="$ver"
            BEST_OPENSSL_HAS_MLKEM=1
            if "$cand" list -signature-algorithms 2>/dev/null | grep -qi 'ML-DSA-65'; then
                BEST_OPENSSL_HAS_MLDSA=1
            fi
            if "$cand" list -signature-algorithms 2>/dev/null | grep -qi 'SLH-DSA'; then
                BEST_OPENSSL_HAS_SLHDSA=1
            fi
            break
        fi
    done
}

# Compare dotted major.minor version >= target_major.target_minor
version_ge() {
    local v="$1" req_maj="$2" req_min="$3"
    local maj min
    maj="$(printf '%s' "$v" | awk -F. '{print $1 + 0}')"
    min="$(printf '%s' "$v" | awk -F. '{print $2 + 0}')"
    if [ "$maj" -gt "$req_maj" ]; then
        return 0
    elif [ "$maj" -eq "$req_maj" ] && [ "$min" -ge "$req_min" ]; then
        return 0
    fi
    return 1
}

# ---------------------------------------------------------------------------
# Check 1: OpenSSH 10.0+ & Hybrid PQC KEX
# ---------------------------------------------------------------------------
check_ssh() {
    if ! command -v ssh >/dev/null 2>&1; then
        add_result "1" "OpenSSH client & KEX" "unknown" "ssh not found in PATH"
        return
    fi

    local ssh_bin ssh_ver_raw ssh_num kex_list eff_kex first_kex
    ssh_bin="$(command -v ssh)"
    ssh_ver_raw="$(ssh -V 2>&1 | head -n1)"
    ssh_num="$(printf '%s' "$ssh_ver_raw" | sed -n 's/.*OpenSSH_\([0-9][0-9]*\.[0-9][0-9]*\).*/\1/p')"
    kex_list="$(ssh -Q kex 2>/dev/null || true)"
    eff_kex="$(ssh -G localhost 2>/dev/null | awk '$1=="kexalgorithms"{print $2; exit}')"
    first_kex="$(printf '%s' "$eff_kex" | cut -d, -f1)"

    local has_mlkem=0 has_sntrup=0 has_classical_fallback=0
    printf '%s\n' "$kex_list" | grep -qx 'mlkem768x25519-sha256' && has_mlkem=1
    printf '%s\n' "$kex_list" | grep -q 'sntrup761x25519-sha512' && has_sntrup=1

    # Check if effective kexalgorithms contains any non-PQ entries
    local alg
    local old_ifs="$IFS"
    IFS=','
    for alg in $eff_kex; do
        case "$alg" in
            mlkem768x25519-sha256|sntrup761x25519-sha512|sntrup761x25519-sha512@openssh.com)
                ;;
            "")
                ;;
            *)
                has_classical_fallback=1
                ;;
        esac
    done
    IFS="$old_ifs"

    # Check if Homebrew ssh exists when active ssh is older
    local alt_note=""
    for alt in /opt/homebrew/bin/ssh /usr/local/bin/ssh; do
        if [ -x "$alt" ] && [ "$alt" != "$ssh_bin" ]; then
            local alt_ver
            alt_ver="$("$alt" -V 2>&1 | head -n1)"
            alt_note="; alt found: $alt ($alt_ver)"
            break
        fi
    done

    local status="at-risk"
    local ev="${ssh_ver_raw} (${ssh_bin}); default KEX=${first_kex:-unknown}"
    if [ "$has_mlkem" -eq 1 ]; then
        if [ "$has_classical_fallback" -eq 0 ] && [ -n "$eff_kex" ]; then
            status="ok"
            ev="${ev}; mlkem768x25519-sha256 enforced, classical fallbacks disabled${alt_note}"
        elif [ -n "$ssh_num" ] && version_ge "$ssh_num" 10 0; then
            status="partial"
            ev="${ev}; OpenSSH 10.0+ default hybrid PQ KEX active, classical fallbacks still enabled${alt_note}"
        else
            status="partial"
            ev="${ev}; mlkem768x25519-sha256 supported, upgrade to 10.0+ and review classical fallbacks${alt_note}"
        fi
    elif [ "$has_sntrup" -eq 1 ]; then
        status="partial"
        ev="${ev}; only sntrup761x25519 available (no mlkem768x25519-sha256), upgrade to OpenSSH 10.0+${alt_note}"
    else
        status="at-risk"
        ev="${ev}; no post-quantum KEX supported, upgrade to OpenSSH 10.0+${alt_note}"
    fi

    add_result "1" "OpenSSH client & KEX" "$status" "$ev"

    # Optional sshd server check
    local sshd_bin=""
    for cand in /opt/homebrew/sbin/sshd /usr/local/sbin/sshd /usr/sbin/sshd; do
        if [ -x "$cand" ]; then
            sshd_bin="$cand"
            break
        fi
    done
    if [ -n "$sshd_bin" ]; then
        local sshd_ver sshd_running=0 sshd_cfg_note="sshd_config not readable without sudo"
        sshd_ver="$("$sshd_bin" -V 2>&1 | head -n1 || true)"
        pgrep -x sshd >/dev/null 2>&1 && sshd_running=1
        if [ -r /etc/ssh/sshd_config ]; then
            local kex_line
            kex_line="$(grep -E '^[[:space:]]*KexAlgorithms[[:space:]]+' /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf 2>/dev/null | head -n1 || true)"
            if [ -n "$kex_line" ]; then
                sshd_cfg_note="explicit KexAlgorithms configured"
            else
                sshd_cfg_note="using default sshd KexAlgorithms"
            fi
        fi
        local sshd_num sshd_status="partial"
        sshd_num="$(printf '%s' "$sshd_ver" | sed -n 's/.*OpenSSH_\([0-9][0-9]*\.[0-9][0-9]*\).*/\1/p')"
        if [ "$sshd_running" -eq 0 ]; then
            sshd_status="ok"
            sshd_cfg_note="sshd not running (Remote Login off or stopped)"
        elif [ -n "$sshd_num" ] && version_ge "$sshd_num" 10 0; then
            sshd_status="partial"
        elif [ -n "$sshd_num" ]; then
            sshd_status="at-risk"
        else
            sshd_status="unknown"
        fi
        add_result "1b" "OpenSSH server (sshd)" "$sshd_status" "${sshd_ver:-unknown} (${sshd_bin}); ${sshd_cfg_note}"
    fi

    # Optional per-host SSH config inspection (--ssh-host)
    if [ "${#SSH_HOSTS[@]}" -gt 0 ]; then
        local h hk hc
        for h in "${SSH_HOSTS[@]}"; do
            hk="$(ssh -G "$h" 2>/dev/null | awk '$1=="kexalgorithms"{print $2; exit}')"
            hc="$(ssh -G "$h" 2>/dev/null | awk '$1=="ciphers"{print $2; exit}')"
            if printf '%s' "$hk" | grep -q 'mlkem768x25519-sha256'; then
                if printf '%s' "$hk" | tr ',' '\n' | grep -qvE '^(mlkem768x25519-sha256|sntrup761x25519-sha512(@openssh\.com)?)$'; then
                    add_result "1-host" "SSH host config: $h" "partial" "KEX includes mlkem768x25519-sha256 with classical fallback; ciphers=$(printf '%s' "$hc" | cut -d, -f1-2)"
                else
                    add_result "1-host" "SSH host config: $h" "ok" "KEX PQ-only ($hk); ciphers=$(printf '%s' "$hc" | cut -d, -f1-2)"
                fi
            else
                add_result "1-host" "SSH host config: $h" "at-risk" "KEX lacks mlkem768x25519-sha256 (first=$(printf '%s' "$hk" | cut -d, -f1))"
            fi
        done
    fi
}

# ---------------------------------------------------------------------------
# Check 2: TLS 1.3 & Hybrid PQC KEX (OpenSSL, curl, nginx/caddy, remote probes)
# ---------------------------------------------------------------------------
check_tls() {
    detect_openssl

    local path_ssl_ver="none"
    if command -v openssl >/dev/null 2>&1; then
        path_ssl_ver="$(openssl version 2>/dev/null | head -n1 || echo unknown)"
    fi

    local curl_info="curl not installed"
    if command -v curl >/dev/null 2>&1; then
        curl_info="$(curl --version 2>/dev/null | head -n1)"
    fi

    local status="at-risk"
    local ev="PATH openssl=${path_ssl_ver}"
    if [ "$BEST_OPENSSL_HAS_MLKEM" -eq 1 ]; then
        local has_1024="no"
        "$BEST_OPENSSL" list -kem-algorithms 2>/dev/null | grep -qi 'ML-KEM-1024' && has_1024="yes"
        if [ "$(command -v openssl 2>/dev/null || true)" = "$BEST_OPENSSL" ]; then
            status="ok"
            ev="${BEST_OPENSSL_VER} (${BEST_OPENSSL}); ML-KEM-768=yes, ML-KEM-1024=${has_1024}; ${curl_info}"
        else
            status="partial"
            ev="PATH openssl=${path_ssl_ver}, but PQC-capable ${BEST_OPENSSL_VER} found at ${BEST_OPENSSL} (ML-KEM-768=yes, ML-KEM-1024=${has_1024}); ${curl_info}"
        fi
    else
        status="at-risk"
        ev="${ev}; no OpenSSL 3.5+ with ML-KEM found; ${curl_info}"
    fi
    add_result "2" "TLS 1.3 & local OpenSSL PQC" "$status" "$ev"

    # Check local web servers if installed
    if command -v nginx >/dev/null 2>&1; then
        local ng_ver ng_ssl
        ng_ver="$(nginx -v 2>&1 | head -n1)"
        ng_ssl="$(nginx -V 2>&1 | grep -i 'built with' | head -n1 || true)"
        if printf '%s' "$ng_ssl" | grep -qE 'OpenSSL 3\.[5-9]|OpenSSL [4-9]\.'; then
            add_result "2b" "Local Nginx TLS stack" "ok" "${ng_ver}; ${ng_ssl}"
        else
            add_result "2b" "Local Nginx TLS stack" "at-risk" "${ng_ver}; ${ng_ssl:-OpenSSL < 3.5 or unknown}"
        fi
    fi

    if command -v caddy >/dev/null 2>&1; then
        local cd_ver cd_go
        cd_ver="$(caddy version 2>/dev/null | head -n1)"
        cd_go="$(caddy build-info 2>/dev/null | grep -m1 '^go' || true)"
        add_result "2c" "Local Caddy TLS stack" "partial" "${cd_ver} (${cd_go:-check Go >= 1.24}); verify Caddyfile does not pin classical curves"
    fi

    # Check installed desktop browsers on macOS (for TLS 1.3 X25519MLKEM768)
    if [ "$OS_NAME" = "Darwin" ]; then
        local browsers="" bapp bname bver
        for bapp in "/Applications/Safari.app" "/Applications/Google Chrome.app" "/Applications/Firefox.app" "/Applications/Brave Browser.app" "/Applications/Arc.app" "/Applications/Microsoft Edge.app"; do
            if [ -r "$bapp/Contents/Info.plist" ]; then
                bname="$(basename "$bapp" .app)"
                bver="$(/usr/libexec/PlistBuddy -c 'Print :CFBundleShortVersionString' "$bapp/Contents/Info.plist" 2>/dev/null || echo unknown)"
                browsers="${browsers}${bname}=${bver}, "
            fi
        done
        if [ -n "$browsers" ]; then
            browsers="${browsers%, }"
            add_result "2d" "Desktop browsers (TLS PQC)" "ok" "${browsers} (verify live at https://pq.cloudflareresearch.com)"
        fi
    fi

    # Optional remote TLS endpoint probes (--tls-host)
    if [ "${#TLS_HOSTS[@]}" -gt 0 ]; then
        local th target out group proto
        for th in "${TLS_HOSTS[@]}"; do
            target="$th"
            case "$target" in
                *:*) ;;
                *) target="${target}:443" ;;
            esac
            if [ "$BEST_OPENSSL_HAS_MLKEM" -ne 1 ]; then
                add_result "2-host" "TLS probe: $target" "unknown" "OpenSSL 3.5+ required locally to probe X25519MLKEM768"
                continue
            fi
            local sni="${target%:*}"
            out="$("$BEST_OPENSSL" s_client -connect "$target" -servername "$sni" -tls1_3 -groups X25519MLKEM768:X25519:P-256 -brief </dev/null 2>&1 || true)"
            group="$(printf '%s\n' "$out" | grep -i 'Negotiated TLS1.3 group:' | head -n1 | awk -F': ' '{print $2}')"
            proto="$(printf '%s\n' "$out" | grep -i 'Protocol version:' | head -n1 | awk -F': ' '{print $2}')"
            if printf '%s' "$group" | grep -qi 'MLKEM'; then
                add_result "2-host" "TLS probe: $target" "ok" "${proto:-TLSv1.3} negotiated group=${group}"
            elif [ -n "$proto" ]; then
                add_result "2-host" "TLS probe: $target" "at-risk" "${proto} negotiated group=${group:-classical-only} (no X25519MLKEM768)"
            else
                # Fallback check without -tls1_3 in case server only supports TLS 1.2
                out="$("$BEST_OPENSSL" s_client -connect "$target" -servername "$sni" -brief </dev/null 2>&1 || true)"
                proto="$(printf '%s\n' "$out" | grep -i 'Protocol version:' | head -n1 | awk -F': ' '{print $2}')"
                if [ -n "$proto" ]; then
                    add_result "2-host" "TLS probe: $target" "at-risk" "${proto} only (no TLS 1.3 / no X25519MLKEM768)"
                else
                    add_result "2-host" "TLS probe: $target" "unknown" "TLS handshake failed or timed out (offline/sandbox/firewall?)"
                fi
            fi
        done
    fi
}

# ---------------------------------------------------------------------------
# Check 3: Email encryption (PGP / S/MIME)
# ---------------------------------------------------------------------------
check_email_crypto() {
    local smime_note="" smime_count=0
    if [ "$OS_NAME" = "Darwin" ] && command -v security >/dev/null 2>&1; then
        smime_count="$(security find-identity -v -p smime 2>/dev/null | tail -n1 | awk '{print $1 + 0}')"
        smime_note="; macOS Keychain S/MIME identities=${smime_count}"
    fi

    if ! command -v gpg >/dev/null 2>&1; then
        if [ "$smime_count" -gt 0 ]; then
            add_result "3" "Email crypto (PGP / S/MIME)" "at-risk" "gpg not installed${smime_note} - classical S/MIME certs are vulnerable to HNDL"
        else
            add_result "3" "Email crypto (PGP / S/MIME)" "ok" "gpg not installed${smime_note}; avoid classical PGP/S/MIME for sensitive email"
        fi
        return
    fi

    local gpg_ver sec_count pub_count classical_sec
    gpg_ver="$(gpg --version 2>/dev/null | head -n1)"
    sec_count="$(gpg --list-secret-keys --with-colons 2>/dev/null | grep -c '^sec:' || true)"
    pub_count="$(gpg --list-keys --with-colons 2>/dev/null | grep -c '^pub:' || true)"
    # Algorithm field 4 in --with-colons: 1/2/3=RSA, 16=ElGamal, 17=DSA, 18=ECDH, 19=ECDSA, 22=EdDSA
    classical_sec="$(gpg --list-secret-keys --with-colons 2>/dev/null | awk -F: '($1=="sec"||$1=="ssb") && ($4==1||$4==2||$4==3||$4==16||$4==17||$4==18||$4==19||$4==22){c++} END{print c+0}')"

    if [ "${sec_count:-0}" -eq 0 ] && [ "$smime_count" -eq 0 ]; then
        add_result "3" "Email crypto (PGP / S/MIME)" "ok" "${gpg_ver}; 0 secret PGP keys (${pub_count} public keys)${smime_note}; avoid classical PGP/S/MIME for sensitive email"
    elif [ "${classical_sec:-0}" -gt 0 ] || [ "$smime_count" -gt 0 ]; then
        add_result "3" "Email crypto (PGP / S/MIME)" "at-risk" "${gpg_ver}; ${sec_count} secret key(s) with ${classical_sec} classical RSA/ECC key/subkey(s)${smime_note} - do not encrypt highly sensitive email with classical PGP/S/MIME"
    else
        add_result "3" "Email crypto (PGP / S/MIME)" "partial" "${gpg_ver}; ${sec_count} secret key(s) found${smime_note} - verify recipients and mail clients support PQC end-to-end"
    fi
}

# ---------------------------------------------------------------------------
# Check 4: Post-quantum messengers (Signal, iMessage PQ3, SimpleX)
# ---------------------------------------------------------------------------
check_messengers() {
    local notes=""
    local status="manual"
    local has_pq_app=0
    local unpatched_signal=0

    if [ "$OS_NAME" = "Darwin" ]; then
        local mac_ver
        mac_ver="$(sw_vers -productVersion 2>/dev/null || echo 0.0)"
        if version_ge "$mac_ver" 14 4; then
            notes="macOS ${mac_ver} (supports Apple iMessage PQ3)"
            has_pq_app=1
        else
            notes="macOS ${mac_ver} (< 14.4, lacks iMessage PQ3)"
        fi

        if [ -r /Applications/Signal.app/Contents/Info.plist ]; then
            local sig_ver
            sig_ver="$(/usr/libexec/PlistBuddy -c 'Print :CFBundleShortVersionString' /Applications/Signal.app/Contents/Info.plist 2>/dev/null || echo unknown)"
            local ringrtc_ver="" rf
            if [ -r /Applications/Signal.app/Contents/Resources/app.asar ]; then
                ringrtc_ver="$(LC_ALL=C grep -aoE '"@signalapp/ringrtc":[[:space:]]*"[0-9]+\.[0-9]+\.[0-9]+' /Applications/Signal.app/Contents/Resources/app.asar 2>/dev/null | head -n1 | sed -n 's/.*"@signalapp\/ringrtc":[[:space:]]*"\([0-9][0-9]*\.[0-9][0-9]*\.[0-9][0-9]*\).*/\1/p')"
            fi
            if [ -z "$ringrtc_ver" ]; then
                for rf in /Applications/Signal.app/Contents/Resources/app.asar.unpacked/node_modules/@signalapp/ringrtc/build/darwin/libringrtc-*.node; do
                    if [ -r "$rf" ]; then
                        ringrtc_ver="$(LC_ALL=C grep -aoE 'RingRTC v[0-9]+\.[0-9]+\.[0-9]+' "$rf" 2>/dev/null | head -n1 | sed 's/RingRTC v//')"
                        [ -n "$ringrtc_ver" ] && break
                    fi
                done
            fi
            if [ -n "$ringrtc_ver" ]; then
                if version_ge "$ringrtc_ver" 2 72; then
                    notes="${notes}; Signal ${sig_ver} (RingRTC v${ringrtc_ver} >= 2.72.0)"
                    has_pq_app=1
                else
                    notes="${notes}; Signal ${sig_ver} (RingRTC v${ringrtc_ver} < 2.72.0, vulnerable to CVE-2026-113380 - update Signal!)"
                    unpatched_signal=1
                fi
            else
                notes="${notes}; Signal ${sig_ver} installed (verify RingRTC >= 2.72.0 / CVE-2026-113380)"
                has_pq_app=1
            fi
        fi

        if [ -d /Applications/SimpleX.app ] || command -v simplex-chat >/dev/null 2>&1; then
            notes="${notes}; SimpleX Chat installed"
            has_pq_app=1
        fi
    else
        if command -v signal-desktop >/dev/null 2>&1 || [ -d /opt/Signal ]; then
            local lasar="" lrf="" lrv=""
            for lasar in /opt/Signal/resources/app.asar /usr/lib/signal-desktop/resources/app.asar; do
                if [ -r "$lasar" ]; then
                    lrv="$(LC_ALL=C grep -aoE '"@signalapp/ringrtc":[[:space:]]*"[0-9]+\.[0-9]+\.[0-9]+' "$lasar" 2>/dev/null | head -n1 | sed -n 's/.*"@signalapp\/ringrtc":[[:space:]]*"\([0-9][0-9]*\.[0-9][0-9]*\.[0-9][0-9]*\).*/\1/p')"
                    [ -n "$lrv" ] && break
                fi
            done
            if [ -z "$lrv" ]; then
                for lrf in /opt/Signal/resources/app.asar.unpacked/node_modules/@signalapp/ringrtc/build/linux/libringrtc-*.node /usr/lib/signal-desktop/resources/app.asar.unpacked/node_modules/@signalapp/ringrtc/build/linux/libringrtc-*.node; do
                    if [ -r "$lrf" ]; then
                        lrv="$(LC_ALL=C grep -aoE 'RingRTC v[0-9]+\.[0-9]+\.[0-9]+' "$lrf" 2>/dev/null | head -n1 | sed 's/RingRTC v//')"
                        [ -n "$lrv" ] && break
                    fi
                done
            fi
            if [ -n "$lrv" ]; then
                if version_ge "$lrv" 2 72; then
                    notes="Signal Desktop (RingRTC v${lrv} >= 2.72.0)"
                    has_pq_app=1
                else
                    notes="Signal Desktop (RingRTC v${lrv} < 2.72.0, vulnerable to CVE-2026-113380 - update Signal!)"
                    unpatched_signal=1
                fi
            else
                notes="signal-desktop installed (verify RingRTC >= 2.72.0 / CVE-2026-113380)"
                has_pq_app=1
            fi
        fi
        if command -v simplex-chat >/dev/null 2>&1; then
            notes="${notes:+${notes}; }simplex-chat installed"
            has_pq_app=1
        fi
        if [ -z "$notes" ]; then
            notes="no desktop PQ messenger detected locally (check mobile: Signal PQXDH+SPQR, SimpleX PQDR, or iMessage PQ3)"
        fi
    fi

    if [ "$unpatched_signal" -eq 1 ]; then
        status="at-risk"
    elif [ "$has_pq_app" -eq 1 ]; then
        status="ok"
    else
        status="manual"
    fi
    add_result "4" "PQ messengers (Signal/PQ3/SimpleX)" "$status" "$notes"
}

# ---------------------------------------------------------------------------
# Check 5: VPN 256-bit PSKs (WireGuard / Tailscale / IPsec / OpenVPN)
# ---------------------------------------------------------------------------
check_vpn() {
    local tools=""
    command -v wg >/dev/null 2>&1 && tools="${tools}wg "
    command -v tailscale >/dev/null 2>&1 && tools="${tools}tailscale "
    command -v mullvad >/dev/null 2>&1 && tools="${tools}mullvad "
    command -v openvpn >/dev/null 2>&1 && tools="${tools}openvpn "
    command -v swanctl >/dev/null 2>&1 && tools="${tools}strongSwan "

    # Check Tailscale version for native ML-KEM-768 WireGuard PQ handshakes (v1.106+)
    local ts_ver="" ts_note="" ts_outdated=0
    if [ "$OS_NAME" = "Darwin" ] && [ -r /Applications/Tailscale.app/Contents/Info.plist ]; then
        ts_ver="$(/usr/libexec/PlistBuddy -c 'Print :CFBundleShortVersionString' /Applications/Tailscale.app/Contents/Info.plist 2>/dev/null || true)"
    elif command -v tailscale >/dev/null 2>&1; then
        ts_ver="$(tailscale version 2>/dev/null | head -n1 | grep -Eo '[0-9]+\.[0-9]+\.[0-9]+' || true)"
    fi
    if [ -n "$ts_ver" ]; then
        if version_ge "$ts_ver" 1 106; then
            ts_note="Tailscale ${ts_ver} (>= 1.106, native ML-KEM-768 PQ handshakes supported; ensure peers are also >= 1.106)"
        else
            ts_note="Tailscale ${ts_ver} (< 1.106, lacks native ML-KEM-768 PQ WireGuard handshakes - update Tailscale!)"
            ts_outdated=1
        fi
    fi

    local wg_files=0 wg_peers=0 wg_psks=0 unreadable_wg=0
    local dir f
    for dir in /etc/wireguard "$HOME/.config/wireguard" "/opt/homebrew/etc/wireguard" "/usr/local/etc/wireguard"; do
        if [ -d "$dir" ]; then
            if [ ! -r "$dir" ] || [ ! -x "$dir" ]; then
                unreadable_wg=1
                continue
            fi
            for f in "$dir"/*.conf; do
                [ -e "$f" ] || continue
                if [ ! -r "$f" ]; then
                    unreadable_wg=1
                    continue
                fi
                wg_files=$((wg_files + 1))
                local p k
                p="$(grep -ci '^[[:space:]]*\[Peer\]' "$f" 2>/dev/null || true)"
                k="$(grep -ci '^[[:space:]]*PresharedKey[[:space:]]*=' "$f" 2>/dev/null || true)"
                wg_peers=$((wg_peers + p))
                wg_psks=$((wg_psks + k))
            done
        fi
    done

    local status="manual"
    local ev=""
    if [ "$wg_files" -gt 0 ]; then
        if [ "$wg_peers" -gt 0 ] && [ "$wg_psks" -ge "$wg_peers" ] && [ "$unreadable_wg" -eq 0 ] && [ "$ts_outdated" -eq 0 ]; then
            status="ok"
            ev="tools=[${tools% }]; WireGuard configs=${wg_files}, peers=${wg_peers}, PresharedKey entries=${wg_psks}${ts_note:+; $ts_note}"
        else
            status="at-risk"
            ev="tools=[${tools% }]; WireGuard configs=${wg_files}, peers=${wg_peers}, PresharedKey entries=${wg_psks}${ts_note:+; $ts_note}"
        fi
    elif [ "$ts_outdated" -eq 1 ]; then
        status="at-risk"
        ev="${ts_note}"
    elif [ -n "$ts_note" ]; then
        status="partial"
        ev="${ts_note}"
    elif [ "$unreadable_wg" -eq 1 ]; then
        status="unknown"
        ev="tools=[${tools:-none}]; /etc/wireguard requires sudo to inspect for PresharedKey lines"
    elif [ -n "$tools" ]; then
        status="manual"
        ev="VPN tools detected=[${tools% }]; no readable local WireGuard .conf files - verify 256-bit PSK / Rosenpass / PQ tunnel status"
    else
        status="manual"
        ev="no local VPN CLI detected; if using a GUI VPN app (WireGuard/Tailscale/Mullvad), verify 256-bit PSK or PQ tunnel"
    fi
    add_result "5" "VPN 256-bit PSKs / PQ tunnels" "$status" "$ev"
}

# ---------------------------------------------------------------------------
# Check 6: Credential rotation inventory (counts only, never prints secrets)
# ---------------------------------------------------------------------------
check_credentials() {
    local found=""
    local ssh_pub_count=0
    if [ -d "$HOME/.ssh" ]; then
        local pk
        for pk in "$HOME/.ssh"/*.pub; do
            [ -f "$pk" ] && ssh_pub_count=$((ssh_pub_count + 1))
        done
    fi
    [ "$ssh_pub_count" -gt 0 ] && found="${found}ssh_keys=${ssh_pub_count} "
    [ -f "$HOME/.aws/credentials" ] && found="${found}aws_creds "
    [ -f "$HOME/.kube/config" ] && found="${found}kubeconfig "
    [ -f "$HOME/.netrc" ] && found="${found}netrc "
    [ -f "$HOME/.docker/config.json" ] && found="${found}docker_cfg "
    [ -f "$HOME/.npmrc" ] && found="${found}npmrc "
    [ -f "$HOME/.pypirc" ] && found="${found}pypirc "

    local git_helper=""
    if command -v git >/dev/null 2>&1; then
        git_helper="$(git config --global credential.helper 2>/dev/null || true)"
        [ -n "$git_helper" ] && found="${found}git_helper=${git_helper} "
    fi

    if [ -z "$found" ]; then
        add_result "6" "Credential rotation inventory" "manual" "no common plaintext credential files found in ~; track cloud/SaaS rotation in docs/credential-rotation-template.md"
    else
        add_result "6" "Credential rotation inventory" "manual" "detected stores=[${found% }] - rotate after SSH/TLS PQC transport is verified"
    fi
}

# ---------------------------------------------------------------------------
# Check 7: PKI & Signatures (ML-DSA / SLH-DSA)
# ---------------------------------------------------------------------------
check_pki() {
    local step_note=""
    if command -v step >/dev/null 2>&1; then
        step_note="; step=$(step version 2>/dev/null | head -n1)"
    fi

    if [ "$BEST_OPENSSL_HAS_MLDSA" -eq 1 ] && [ "$BEST_OPENSSL_HAS_SLHDSA" -eq 1 ]; then
        add_result "7" "PKI & signatures (ML-DSA/SLH-DSA)" "ok" "${BEST_OPENSSL_VER} supports ML-DSA (FIPS 204) & SLH-DSA (FIPS 205)${step_note}; ready for internal PKI migration"
    elif [ "$BEST_OPENSSL_HAS_MLDSA" -eq 1 ]; then
        add_result "7" "PKI & signatures (ML-DSA/SLH-DSA)" "partial" "${BEST_OPENSSL_VER} supports ML-DSA (SLH-DSA not listed)${step_note}"
    else
        add_result "7" "PKI & signatures (ML-DSA/SLH-DSA)" "at-risk" "no local OpenSSL 3.5+ with ML-DSA/SLH-DSA found${step_note}"
    fi
}

# ---------------------------------------------------------------------------
# Check 8: Code & firmware signing posture
# ---------------------------------------------------------------------------
check_code_signing() {
    local git_sign="unset" git_fmt="default(openpgp)"
    if command -v git >/dev/null 2>&1; then
        git_sign="$(git config --global commit.gpgsign 2>/dev/null || echo false)"
        git_fmt="$(git config --global gpg.format 2>/dev/null || echo openpgp)"
    fi
    local cosign_note=""
    if command -v cosign >/dev/null 2>&1; then
        cosign_note="; cosign installed"
    fi
    add_result "8" "Code / firmware signing" "manual" "git commit.gpgsign=${git_sign}, gpg.format=${git_fmt}${cosign_note}; use HSM-backed LMS/XMSS for firmware or stateless ML-DSA/SLH-DSA for software (never non-HSM stateful LMS/XMSS)"
}

# ---------------------------------------------------------------------------
# Check 9: Symmetric crypto & hashes (AES-256 / ChaCha20 / SHA-384+ / Disk)
# ---------------------------------------------------------------------------
check_symmetric() {
    local disk_note="disk encryption unknown"
    local disk_state="unknown"
    if [ "$OS_NAME" = "Darwin" ] && command -v fdesetup >/dev/null 2>&1; then
        local fde
        fde="$(fdesetup status 2>/dev/null | head -n1 || true)"
        if printf '%s' "$fde" | grep -qi 'FileVault is On'; then
            disk_note="FileVault: On"
            disk_state="on"
        elif printf '%s' "$fde" | grep -qi 'FileVault is Off'; then
            disk_note="FileVault: Off"
            disk_state="off"
        else
            disk_note="FileVault: unknown (check outside sandbox with 'fdesetup status')"
            disk_state="unknown"
        fi
    elif command -v lsblk >/dev/null 2>&1; then
        if lsblk -no FSTYPE 2>/dev/null | grep -qi 'crypto_LUKS'; then
            disk_note="Linux LUKS volume detected (verify AES-256 cipher with sudo cryptsetup luksDump)"
            disk_state="on"
        else
            disk_note="no crypto_LUKS volume detected via lsblk"
            disk_state="off"
        fi
    fi

    local ssh_ciphers="" ssh_macs="" has_aes128=0 has_sha1=0
    if command -v ssh >/dev/null 2>&1; then
        ssh_ciphers="$(ssh -G localhost 2>/dev/null | awk '$1=="ciphers"{print $2; exit}')"
        ssh_macs="$(ssh -G localhost 2>/dev/null | awk '$1=="macs"{print $2; exit}')"
        printf '%s' "$ssh_ciphers" | grep -qi 'aes128' && has_aes128=1
        printf '%s' "$ssh_macs" | grep -qiE 'sha1|md5' && has_sha1=1
    fi

    local tm_note="" tm_unencrypted=0
    if [ "$OS_NAME" = "Darwin" ] && command -v tmutil >/dev/null 2>&1 && command -v diskutil >/dev/null 2>&1; then
        local tm_mnt
        tm_mnt="$(tmutil destinationinfo 2>/dev/null | awk -F': ' '/Mount Point/{print $2; exit}')"
        if [ -n "$tm_mnt" ]; then
            local tm_enc
            tm_enc="$(diskutil info "$tm_mnt" 2>/dev/null | awk -F': ' '/^[[:space:]]*Encrypted:/{gsub(/^[[:space:]]+/,"",$2); print $2; exit}')"
            if [ "$tm_enc" = "No" ]; then
                tm_note="; Time Machine backup volume is UNENCRYPTED"
                tm_unencrypted=1
            elif [ "$tm_enc" = "Yes" ]; then
                tm_note="; Time Machine backup volume=Encrypted"
            else
                tm_note="; Time Machine destination configured (check encryption outside sandbox)"
            fi
        fi
    fi

    local status="ok"
    if [ "$disk_state" = "off" ] || [ "$tm_unencrypted" -eq 1 ]; then
        status="at-risk"
    elif [ "$has_aes128" -eq 1 ] || [ "$has_sha1" -eq 1 ]; then
        status="partial"
    elif [ "$disk_state" = "unknown" ]; then
        status="unknown"
    fi

    local ev="${disk_note}${tm_note}; SSH ciphers has_aes128=${has_aes128}, MACs has_sha1_md5=${has_sha1}"
    add_result "9" "Symmetric crypto & disk/backup" "$status" "$ev"
}

# ---------------------------------------------------------------------------
# Check 10: Classical key hygiene & fallback isolation
# ---------------------------------------------------------------------------
check_classical_fallbacks() {
    local total=0 weak=0 ed25519=0 rsa_ok=0 ecdsa_ok=0 other=0
    if [ -d "$HOME/.ssh" ] && command -v ssh-keygen >/dev/null 2>&1; then
        local f info bits ktype
        for f in "$HOME/.ssh"/*.pub; do
            [ -f "$f" ] || continue
            total=$((total + 1))
            info="$(ssh-keygen -lf "$f" 2>/dev/null || true)"
            bits="$(printf '%s' "$info" | awk '{print $1 + 0}')"
            ktype="$(printf '%s' "$info" | sed -n 's/.*(\([^)]*\)).*/\1/p')"
            case "$ktype" in
                DSA)
                    weak=$((weak + 1))
                    ;;
                RSA)
                    if [ "$bits" -lt 3072 ]; then
                        weak=$((weak + 1))
                    else
                        rsa_ok=$((rsa_ok + 1))
                    fi
                    ;;
                ECDSA|ECDSA-SK)
                    if [ "$bits" -lt 384 ]; then
                        weak=$((weak + 1))
                    else
                        ecdsa_ok=$((ecdsa_ok + 1))
                    fi
                    ;;
                ED25519|ED25519-SK)
                    ed25519=$((ed25519 + 1))
                    ;;
                *)
                    other=$((other + 1))
                    ;;
            esac
        done
    fi

    local host_blocks=0
    if [ -r "$HOME/.ssh/config" ]; then
        host_blocks="$(grep -ci '^[[:space:]]*Host[[:space:]]\+' "$HOME/.ssh/config" 2>/dev/null || true)"
    fi

    if [ "$weak" -gt 0 ]; then
        add_result "10" "Classical fallbacks & SSH key hygiene" "at-risk" "SSH pubkeys=${total} (weak RSA<3072/DSA/P-256=${weak}, RSA>=3072=${rsa_ok}, P-384+=${ecdsa_ok}, Ed25519=${ed25519}); ~/.ssh/config Host blocks=${host_blocks}"
    elif [ "$total" -eq 0 ]; then
        add_result "10" "Classical fallbacks & SSH key hygiene" "ok" "0 local ~/.ssh/*.pub keys; ~/.ssh/config Host blocks=${host_blocks}"
    else
        add_result "10" "Classical fallbacks & SSH key hygiene" "ok" "SSH pubkeys=${total} (0 weak keys; RSA>=3072=${rsa_ok}, P-384+=${ecdsa_ok}, Ed25519=${ed25519}); ~/.ssh/config Host blocks=${host_blocks}"
    fi
}

# Run all read-only checks
check_ssh
check_tls
check_email_crypto
check_messengers
check_vpn
check_credentials
check_pki
check_code_signing
check_symmetric
check_classical_fallbacks

# Output formatting
ok_c=0 partial_c=0 risk_c=0 manual_c=0 unk_c=0
i=0
while [ "$i" -lt "${#ITEM_IDS[@]}" ]; do
    case "${ITEM_STATUSES[$i]}" in
        ok) ok_c=$((ok_c + 1)) ;;
        partial) partial_c=$((partial_c + 1)) ;;
        at-risk) risk_c=$((risk_c + 1)) ;;
        manual) manual_c=$((manual_c + 1)) ;;
        *) unk_c=$((unk_c + 1)) ;;
    esac
    i=$((i + 1))
done

if [ "$FORMAT" = "json" ]; then
    printf '{\n'
    printf '  "host_os": "%s",\n' "$(json_escape "$HOST_OS")"
    printf '  "timestamp_utc": "%s",\n' "$(date -u '+%Y-%m-%dT%H:%M:%SZ')"
    printf '  "summary": {"ok": %d, "partial": %d, "at_risk": %d, "manual": %d, "unknown": %d},\n' "$ok_c" "$partial_c" "$risk_c" "$manual_c" "$unk_c"
    printf '  "checks": [\n'
    i=0
    while [ "$i" -lt "${#ITEM_IDS[@]}" ]; do
        comma=","
        [ "$i" -eq "$(( ${#ITEM_IDS[@]} - 1 ))" ] && comma=""
        printf '    {"id": "%s", "item": "%s", "status": "%s", "evidence": "%s"}%s\n' \
            "$(json_escape "${ITEM_IDS[$i]}")" \
            "$(json_escape "${ITEM_NAMES[$i]}")" \
            "$(json_escape "${ITEM_STATUSES[$i]}")" \
            "$(json_escape "${ITEM_EVIDENCE[$i]}")" \
            "$comma"
        i=$((i + 1))
    done
    printf '  ]\n'
    printf '}\n'
elif [ "$FORMAT" = "markdown" ]; then
    printf '# PQC Readiness Audit (%s)\n\n' "$HOST_OS"
    printf 'Summary: **%d ok** | **%d partial** | **%d at-risk** | **%d manual** | **%d unknown**\n\n' "$ok_c" "$partial_c" "$risk_c" "$manual_c" "$unk_c"
    printf '| # | Item | Status | Evidence |\n'
    printf '|---|---|---|---|\n'
    i=0
    while [ "$i" -lt "${#ITEM_IDS[@]}" ]; do
        printf '| %s | %s | `%s` | %s |\n' \
            "$(md_escape "${ITEM_IDS[$i]}")" \
            "$(md_escape "${ITEM_NAMES[$i]}")" \
            "$(md_escape "${ITEM_STATUSES[$i]}")" \
            "$(md_escape "${ITEM_EVIDENCE[$i]}")"
        i=$((i + 1))
    done
else
    printf '=== PQC Readiness Audit (%s) ===\n' "$HOST_OS"
    printf 'Summary: ok=%d  partial=%d  at-risk=%d  manual=%d  unknown=%d\n\n' "$ok_c" "$partial_c" "$risk_c" "$manual_c" "$unk_c"
    printf '%-6s %-38s %-9s %s\n' 'ID' 'ITEM' 'STATUS' 'EVIDENCE'
    printf '%-6s %-38s %-9s %s\n' '------' '--------------------------------------' '---------' '----------------------------------------'
    i=0
    while [ "$i" -lt "${#ITEM_IDS[@]}" ]; do
        printf '%-6s %-38s %-9s %s\n' \
            "${ITEM_IDS[$i]}" \
            "${ITEM_NAMES[$i]}" \
            "${ITEM_STATUSES[$i]}" \
            "${ITEM_EVIDENCE[$i]}"
        i=$((i + 1))
    done
fi
