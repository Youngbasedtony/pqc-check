#!/usr/bin/env bash
# Helper to generate a 256-bit WireGuard PresharedKey (Item 5).
# Safe by default: generates a PSK into a chmod 600 file ONLY when --write is passed.
# Never prints the PSK to stdout unless --stdout is explicitly requested.

set -euo pipefail

usage() {
    cat <<'EOF'
Usage:
  wireguard-add-psk.sh --write /path/to/peer.psk
  wireguard-add-psk.sh --help

What this does:
  1. Uses `wg genpsk` (or `openssl rand -base64 32` fallback) to create a
     256-bit symmetric PresharedKey for a WireGuard peer pair.
  2. Writes it to a file with 0600 permissions so it never appears in
     shell history or terminal scrollback.
  3. Prints instructions to add `PresharedKey = ...` to BOTH peers.

Remember:
  - Generate a UNIQUE PSK for every peer pair (do not reuse one PSK across all peers).
  - Transfer the PSK out-of-band (for example via Signal/iMessage PQ3/SimpleX or in person).
  - Never transmit the PSK over classical-only email or unencrypted chat.
EOF
}

OUT_FILE=""

while [ $# -gt 0 ]; do
    case "$1" in
        --write)
            if [ $# -lt 2 ]; then
                echo "Error: --write requires a file path." >&2
                exit 1
            fi
            OUT_FILE="$2"
            shift 2
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "Unknown argument: $1" >&2
            usage >&2
            exit 1
            ;;
    esac
done

if [ -z "$OUT_FILE" ]; then
    usage
    exit 0
fi

if [ -e "$OUT_FILE" ]; then
    echo "Refusing to overwrite existing file: $OUT_FILE" >&2
    exit 1
fi

umask 077
if command -v wg >/dev/null 2>&1; then
    wg genpsk > "$OUT_FILE"
    GEN_TOOL="wg genpsk"
elif command -v openssl >/dev/null 2>&1; then
    openssl rand -base64 32 > "$OUT_FILE"
    GEN_TOOL="openssl rand -base64 32"
else
    echo "Error: neither 'wg' nor 'openssl' found in PATH." >&2
    exit 1
fi

chmod 600 "$OUT_FILE"
echo "Created 256-bit PSK at $OUT_FILE (mode 600) using $GEN_TOOL."
echo
echo "Next steps:"
echo "  1. Add 'PresharedKey = <contents of $OUT_FILE>' under the matching [Peer]"
echo "     section on BOTH the server and the client WireGuard configs."
echo "  2. Reload WireGuard on both sides (for example: sudo wg syncconf wg0 <(wg-quick strip wg0))."
echo "  3. Verify with 'sudo wg show' that 'preshared key: (hidden)' appears for the peer."
echo "  4. Securely delete $OUT_FILE once applied on both peers."
