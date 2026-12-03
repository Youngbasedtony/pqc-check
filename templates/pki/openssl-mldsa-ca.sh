#!/usr/bin/env bash
# Self-contained OpenSSL 3.5+ Internal PKI Lab: ML-DSA-87 Root CA + ML-DSA-65 Leaf Cert (Item 7)
#
# Creates a test CA and server certificate in ./pqc-ca-lab (gitignored).
# Use this to test internal mTLS, services, and tooling before migrating internal PKI.
# Public browsers do not trust self-signed ML-DSA roots unless explicitly installed.

set -euo pipefail

OPENSSL_BIN="${OPENSSL_BIN:-}"
if [ -z "$OPENSSL_BIN" ]; then
    for cand in /opt/homebrew/opt/openssl@3/bin/openssl /usr/local/opt/openssl@3/bin/openssl "$(command -v openssl 2>/dev/null || true)"; do
        if [ -n "$cand" ] && [ -x "$cand" ]; then
            if "$cand" list -signature-algorithms 2>/dev/null | grep -qi 'ML-DSA-65'; then
                OPENSSL_BIN="$cand"
                break
            fi
        fi
    done
fi

if [ -z "$OPENSSL_BIN" ]; then
    echo "Error: No OpenSSL 3.5+ binary with ML-DSA support found." >&2
    echo "Install OpenSSL 3.5+ (macOS: 'brew install openssl@3') or set OPENSSL_BIN=/path/to/openssl." >&2
    exit 1
fi

OUT_DIR="${1:-./pqc-ca-lab}"
if [ -e "$OUT_DIR" ]; then
    echo "Refusing to overwrite existing directory: $OUT_DIR" >&2
    exit 1
fi

umask 077
mkdir -p "$OUT_DIR"

echo "Using: $("$OPENSSL_BIN" version)"
echo "Output directory: $OUT_DIR"

# 1. Generate ML-DSA-87 Root CA (FIPS 204, NIST Category 5)
"$OPENSSL_BIN" genpkey -algorithm ML-DSA-87 -out "$OUT_DIR/root-ca.key"
"$OPENSSL_BIN" req -x509 -new \
    -key "$OUT_DIR/root-ca.key" \
    -out "$OUT_DIR/root-ca.crt" \
    -days 3650 \
    -subj "/CN=Internal PQC Root CA (ML-DSA-87)" \
    -addext "basicConstraints=critical,CA:TRUE,pathlen:0" \
    -addext "keyUsage=critical,keyCertSign,cRLSign"

# 2. Generate ML-DSA-65 Server Key + CSR (FIPS 204, NIST Category 3)
"$OPENSSL_BIN" genpkey -algorithm ML-DSA-65 -out "$OUT_DIR/server.key"
"$OPENSSL_BIN" req -new \
    -key "$OUT_DIR/server.key" \
    -out "$OUT_DIR/server.csr" \
    -subj "/CN=internal.example.local"

# 3. Sign Server Certificate with ML-DSA-87 Root CA
cat > "$OUT_DIR/server-ext.cnf" <<'EOF'
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth,clientAuth
subjectAltName=DNS:internal.example.local,DNS:localhost,IP:127.0.0.1
EOF

"$OPENSSL_BIN" x509 -req \
    -in "$OUT_DIR/server.csr" \
    -CA "$OUT_DIR/root-ca.crt" \
    -CAkey "$OUT_DIR/root-ca.key" \
    -CAcreateserial \
    -out "$OUT_DIR/server.crt" \
    -days 365 \
    -extfile "$OUT_DIR/server-ext.cnf"

# 4. Verify the chain
echo
echo "Verifying certificate chain:"
"$OPENSSL_BIN" verify -CAfile "$OUT_DIR/root-ca.crt" "$OUT_DIR/server.crt"

echo
echo "Server certificate summary:"
"$OPENSSL_BIN" x509 -in "$OUT_DIR/server.crt" -noout -subject -issuer -dates -text \
    | grep -E 'Subject:|Issuer:|Not Before|Not After|Public Key Algorithm:|Signature Algorithm:' | head -n 8
