#!/usr/bin/env python3
"""
pqc-web.py - Local browser UI for Post-Quantum & TLS Account Website Checking.

Features:
  - Paste line-by-line websites or drag-and-drop / import CSV files (including
    password manager CSV exports - parsed 100% in browser JS so usernames and
    passwords are discarded immediately and never sent to the local server).
  - Concurrent scanning (ThreadPoolExecutor, 16 workers by default) designed to
    scan 300+ sites in ~20-30 seconds with live streaming progress.
  - Strictly bound to 127.0.0.1 with per-session CSRF token; zero external deps.
  - Export filtered results to CSV or JSON.

Usage:
  ./pqc-web.py                # Starts on http://127.0.0.1:8765 and opens browser
  ./pqc-web.py --port 8765 --no-open
"""

from __future__ import annotations

import argparse
import concurrent.futures
import http.server
import json
import os
import re
import secrets
import shutil
import socket
import subprocess
import sys
import threading
import webbrowser
from typing import Dict, List, Optional, Tuple

HOST_RE = re.compile(
    r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+(?::[0-9]{1,5})?$"
)

SESSION_TOKEN = secrets.token_hex(16)
MAX_SITES_PER_SCAN = 2000


def detect_openssl() -> Tuple[Optional[str], str, bool]:
    candidates: List[str] = []
    which_ssl = shutil.which("openssl")
    if which_ssl:
        candidates.append(which_ssl)
    for cand in (
        "/opt/homebrew/opt/openssl@3/bin/openssl",
        "/opt/homebrew/bin/openssl",
        "/usr/local/opt/openssl@3/bin/openssl",
        "/usr/local/bin/openssl",
        "/usr/bin/openssl",
    ):
        if os.path.isfile(cand) and os.access(cand, os.X_OK) and cand not in candidates:
            candidates.append(cand)

    fallback: Tuple[Optional[str], str, bool] = (None, "not found", False)
    for cand in candidates:
        try:
            ver = subprocess.run(
                [cand, "version"],
                capture_output=True,
                text=True,
                timeout=3,
                check=False,
            ).stdout.strip().splitlines()[0]
        except Exception:
            ver = "unknown"

        if fallback[0] is None:
            fallback = (cand, ver, False)

        try:
            kems = subprocess.run(
                [cand, "list", "-kem-algorithms"],
                capture_output=True,
                text=True,
                timeout=3,
                check=False,
            ).stdout
            if "ml-kem-768" in kems.lower():
                return (cand, ver, True)
        except Exception:
            continue

    return fallback


def detect_ca_file() -> Optional[str]:
    for ca in (
        "/etc/ssl/cert.pem",
        "/etc/ssl/certs/ca-certificates.crt",
        "/etc/pki/tls/certs/ca-bundle.crt",
    ):
        if os.path.isfile(ca) and os.access(ca, os.R_OK):
            return ca
    return None


OPENSSL_BIN, OPENSSL_VER, OPENSSL_HAS_MLKEM = detect_openssl()
CA_FILE = detect_ca_file()
CURL_BIN = shutil.which("curl")


def normalize_target(raw: str) -> Optional[str]:
    s = raw.strip()
    if not s:
        return None
    s = re.sub(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", "", s)
    s = re.sub(r"^[^/]*@", "", s)
    s = re.split(r"[/?#\s]", s, maxsplit=1)[0].lower().rstrip(".")
    if not s:
        return None
    if ":" in s:
        host, port_s = s.rsplit(":", 1)
        if not port_s.isdigit():
            return None
        port = int(port_s)
        if port < 1 or port > 65535:
            return None
        target = f"{host}:{port}"
    else:
        host = s
        target = f"{host}:443"
    if not HOST_RE.match(target):
        return None
    return target


def run_s_client(host: str, port: str, tls13_only: bool, timeout_s: int) -> str:
    assert OPENSSL_BIN is not None
    cmd = [OPENSSL_BIN, "s_client", "-connect", f"{host}:{port}", "-servername", host]
    if tls13_only:
        cmd.append("-tls1_3")
        if OPENSSL_HAS_MLKEM:
            cmd.extend(["-groups", "X25519MLKEM768:X25519:P-256"])
    if CA_FILE:
        cmd.extend(["-CAfile", CA_FILE])
    try:
        proc = subprocess.run(
            cmd,
            input="",
            capture_output=True,
            text=True,
            timeout=timeout_s,
            check=False,
        )
        return (proc.stdout or "") + "\n" + (proc.stderr or "")
    except subprocess.TimeoutExpired:
        return ""
    except Exception:
        return ""


def parse_cert(cert_pem: str) -> Tuple[str, str, Optional[int], str]:
    """Returns (summary, pub_alg, pub_bits, sig_alg)."""
    if not cert_pem or not OPENSSL_BIN:
        return ("unknown", "", None, "")
    try:
        proc = subprocess.run(
            [OPENSSL_BIN, "x509", "-noout", "-text", "-enddate"],
            input=cert_pem,
            capture_output=True,
            text=True,
            timeout=4,
            check=False,
        )
        text = proc.stdout or ""
    except Exception:
        return ("unknown", "", None, "")

    pub_alg = ""
    m = re.search(r"Public Key Algorithm:\s*(.+)", text)
    if m:
        raw_alg = m.group(1).strip()
        if "ec" in raw_alg.lower():
            pub_alg = "ECDSA"
        elif "rsa" in raw_alg.lower():
            pub_alg = "RSA"
        else:
            pub_alg = raw_alg

    pub_bits: Optional[int] = None
    m_bits = re.search(r"Public-Key:\s*\((\d+)\s*bit\)", text)
    if m_bits:
        pub_bits = int(m_bits.group(1))

    curve = ""
    m_curve = re.search(r"NIST CURVE:\s*(\S+)", text)
    if m_curve:
        curve = m_curve.group(1).strip()

    sig_alg = ""
    m_sig = re.search(r"Signature Algorithm:\s*(.+)", text)
    if m_sig:
        sig_alg = m_sig.group(1).strip()

    not_after = ""
    m_exp = re.search(r"^notAfter=(.+)$", text, re.MULTILINE)
    if m_exp:
        not_after = m_exp.group(1).strip()

    if pub_alg == "ECDSA" and curve:
        label = f"ECDSA {curve}"
    elif pub_alg and pub_bits:
        label = f"{pub_alg}-{pub_bits}"
    else:
        label = pub_alg or "unknown"

    if not_after:
        label = f"{label} (exp {not_after})"
    return (label, pub_alg, pub_bits, sig_alg)


def check_site(target: str, check_hsts: bool, timeout_s: int) -> Dict[str, str]:
    host, port = target.rsplit(":", 1)
    display = host if port == "443" else target

    if not OPENSSL_BIN:
        return {
            "site": display,
            "verdict": "UNREACHABLE",
            "tls": "-",
            "kex": "-",
            "cipher": "-",
            "cert": "-",
            "hsts": "-",
            "findings": "openssl binary not found on local machine",
        }

    out = run_s_client(host, port, tls13_only=True, timeout_s=timeout_s)

    def extract_proto(txt: str) -> str:
        m = re.search(r"^\s*Protocol\s*:\s*(\S+)", txt, re.MULTILINE)
        if m:
            return m.group(1).strip()
        m2 = re.search(r"^New,\s*([^,]+),\s*Cipher is ", txt, re.MULTILINE)
        return m2.group(1).strip() if m2 else ""

    proto = extract_proto(out)
    if not proto:
        out = run_s_client(host, port, tls13_only=False, timeout_s=timeout_s)
        proto = extract_proto(out)

    if not proto:
        return {
            "site": display,
            "verdict": "UNREACHABLE",
            "tls": "-",
            "kex": "-",
            "cipher": "-",
            "cert": "-",
            "hsts": "-",
            "findings": f"Connection failed or timed out after {timeout_s}s",
        }

    # KEX / group
    kex = ""
    m_grp = re.search(r"Negotiated TLS1\.3 group:\s*(.+)", out)
    if m_grp:
        kex = m_grp.group(1).strip()
    else:
        m_tmp = re.search(r"(?:Peer|Server) Temp Key:\s*(.+)", out)
        if m_tmp:
            kex = m_tmp.group(1).strip()
    if not kex:
        kex = "classical-unknown"

    # Cipher
    cipher = ""
    m_ciph = re.search(r"^\s*Cipher\s*:\s*(\S+)", out, re.MULTILINE)
    if m_ciph:
        cipher = m_ciph.group(1).strip()
    else:
        m_c2 = re.search(r"^New,\s*[^,]+,\s*Cipher is\s+(\S+)", out, re.MULTILINE)
        if m_c2:
            cipher = m_c2.group(1).strip()
    if not cipher:
        cipher = "unknown"

    # Verify return code
    verify_line = ""
    verify_code = ""
    m_ver = re.search(r"Verify return code:\s*(.+)", out)
    if m_ver:
        verify_line = m_ver.group(1).strip()
        verify_code = verify_line.split()[0] if verify_line else ""

    # Leaf cert
    m_pem = re.search(
        r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", out, re.DOTALL
    )
    cert_summary, pub_alg, pub_bits, sig_alg = parse_cert(m_pem.group(0) if m_pem else "")

    issues: List[str] = []
    has_critical = False
    has_warn = False

    if proto != "TLSv1.3":
        has_critical = True
        issues.append(f"No TLS 1.3 ({proto} only)")

    if "mlkem" in kex.lower():
        pass
    elif not OPENSSL_HAS_MLKEM:
        has_warn = True
        issues.append("Local OpenSSL lacks ML-KEM (install OpenSSL 3.5+)")
    else:
        has_critical = True
        issues.append(f"No post-quantum KEX (classical {kex} - HNDL risk)")

    if verify_code and verify_code != "0":
        has_critical = True
        issues.append(f"Certificate verification error ({verify_line})")

    if sig_alg and re.search(r"sha1|md5", sig_alg, re.IGNORECASE):
        has_critical = True
        issues.append(f"Weak cert signature ({sig_alg})")

    if pub_alg == "RSA" and pub_bits is not None:
        if pub_bits < 2048:
            has_critical = True
            issues.append(f"Critically weak RSA-{pub_bits} cert")
        elif pub_bits < 3072:
            has_warn = True
            issues.append(f"RSA-{pub_bits} cert (< 3072-bit fallback target)")

    if re.search(r"RC4|3DES|DES|NULL|EXPORT|MD5", cipher, re.IGNORECASE):
        has_critical = True
        issues.append(f"Weak cipher ({cipher})")
    elif "128" in cipher:
        has_warn = True
        issues.append(f"128-bit cipher ({cipher}, prefer AES-256/ChaCha20)")

    # Optional HSTS check
    hsts_state = "Skipped"
    if check_hsts and CURL_BIN:
        try:
            hp = subprocess.run(
                [
                    CURL_BIN,
                    "-sI",
                    "-L",
                    "--max-redirs",
                    "2",
                    "--connect-timeout",
                    str(timeout_s),
                    "--max-time",
                    str(timeout_s),
                    f"https://{host}:{port}/",
                ],
                capture_output=True,
                text=True,
                timeout=timeout_s + 2,
                check=False,
            )
            hdrs = hp.stdout or ""
            if re.search(r"^strict-transport-security:", hdrs, re.IGNORECASE | re.MULTILINE):
                hsts_state = "Yes"
            elif hdrs.strip():
                hsts_state = "No"
                has_warn = True
                issues.append("Missing HSTS header")
            else:
                hsts_state = "Unknown"
        except Exception:
            hsts_state = "Unknown"

    if has_critical:
        verdict = "AT-RISK"
    elif has_warn:
        verdict = "PQ-PARTIAL"
    else:
        verdict = "PQ-SAFE"

    findings = (
        "; ".join(issues)
        if issues
        else "No transport issues found (hybrid PQ TLS 1.3 active)"
    )

    return {
        "site": display,
        "verdict": verdict,
        "tls": proto,
        "kex": kex,
        "cipher": cipher,
        "cert": cert_summary,
        "hsts": hsts_state,
        "findings": findings,
    }


HTML_TEMPLATE = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>pqc-check — Account Website Vulnerability &amp; PQC Scanner</title>
<style>
  :root {
    --bg:#0d1117; --card:#161b22; --card2:#12171f; --border:#30363d;
    --text:#e6edf3; --muted:#8b949e; --green:#3fb950; --yellow:#d29922;
    --red:#f85149; --gray:#6e7681; --accent:#58a6ff;
  }
  * { box-sizing:border-box; }
  body { margin:0; padding:24px; background:var(--bg); color:var(--text); font:14px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif; }
  .wrap { max-width:1200px; margin:0 auto; }
  header { display:flex; flex-wrap:wrap; justify-content:space-between; align-items:flex-end; gap:12px; margin-bottom:18px; }
  h1 { margin:0; font-size:22px; }
  .sub { color:var(--muted); margin:4px 0 0; font-size:13px; }
  .scanner-pill { background:var(--card); border:1px solid var(--border); border-radius:999px; padding:5px 12px; font-size:12px; color:var(--muted); }
  .scanner-pill strong { color:var(--text); }
  .panel { background:var(--card); border:1px solid var(--border); border-radius:12px; padding:16px; margin-bottom:18px; }
  .input-grid { display:grid; grid-template-columns:1.4fr 1fr; gap:16px; }
  @media (max-width: 820px) { .input-grid { grid-template-columns:1fr; } }
  label { display:block; font-weight:600; font-size:13px; margin-bottom:6px; }
  textarea {
    width:100%; min-height:150px; background:#0b0f15; color:var(--text);
    border:1px solid var(--border); border-radius:8px; padding:10px 12px;
    font:13px/1.45 ui-monospace,SFMono-Regular,Menlo,monospace; resize:vertical;
  }
  textarea:focus, input:focus, select:focus { outline:none; border-color:var(--accent); }
  .dropzone {
    border:2px dashed var(--border); border-radius:10px; padding:18px;
    text-align:center; background:#0b0f15; cursor:pointer; transition:.15s;
    display:flex; flex-direction:column; justify-content:center; align-items:center; min-height:150px;
  }
  .dropzone.drag { border-color:var(--accent); background:rgba(88,166,255,.07); }
  .dropzone p { margin:4px 0; font-size:13px; color:var(--muted); }
  .dropzone .title { color:var(--text); font-weight:600; font-size:14px; }
  .privacy { margin-top:8px; font-size:12px; color:var(--green); background:rgba(63,185,80,.08); border:1px solid rgba(63,185,80,.25); border-radius:8px; padding:7px 10px; }
  .controls { display:flex; flex-wrap:wrap; gap:10px; align-items:center; margin-top:14px; }
  .btn {
    background:var(--accent); color:#0b0f15; border:none; border-radius:8px;
    padding:9px 16px; font-weight:700; font-size:13px; cursor:pointer;
  }
  .btn:disabled { opacity:.45; cursor:not-allowed; }
  .btn-sec { background:var(--card2); color:var(--text); border:1px solid var(--border); font-weight:600; }
  .btn-danger { background:rgba(248,81,73,.16); color:var(--red); border:1px solid rgba(248,81,73,.4); font-weight:600; }
  .opt { display:flex; align-items:center; gap:6px; font-size:13px; color:var(--muted); }
  select { background:#0b0f15; color:var(--text); border:1px solid var(--border); border-radius:6px; padding:5px 8px; font-size:13px; }
  .parsed-count { margin-left:auto; font-size:13px; color:var(--muted); }
  .parsed-count strong { color:var(--text); }
  .progress-wrap { display:none; margin-top:14px; }
  .progress-track { height:10px; background:#0b0f15; border:1px solid var(--border); border-radius:999px; overflow:hidden; }
  .progress-fill { height:100%; width:0%; background:linear-gradient(90deg, var(--accent), var(--green)); transition:width .15s; }
  .progress-meta { display:flex; justify-content:space-between; font-size:12px; color:var(--muted); margin-top:6px; }
  .cards { display:grid; grid-template-columns:repeat(auto-fit,minmax(160px,1fr)); gap:12px; margin-bottom:16px; }
  .card { background:var(--card); border:1px solid var(--border); border-radius:10px; padding:13px 16px; }
  .card .num { font-size:26px; font-weight:700; }
  .card .lbl { color:var(--muted); font-size:11px; text-transform:uppercase; letter-spacing:.05em; }
  .c-green .num { color:var(--green); } .c-yellow .num { color:var(--yellow); }
  .c-red .num { color:var(--red); } .c-gray .num { color:var(--gray); }
  .toolbar { display:flex; flex-wrap:wrap; gap:8px; align-items:center; margin-bottom:12px; }
  .pill { background:var(--card); color:var(--text); border:1px solid var(--border); border-radius:999px; padding:6px 12px; cursor:pointer; font-size:13px; }
  .pill.active { border-color:var(--accent); color:var(--accent); }
  input[type=search] { margin-left:auto; background:var(--card); color:var(--text); border:1px solid var(--border); border-radius:8px; padding:7px 12px; min-width:230px; font-size:13px; }
  .table-wrap { background:var(--card); border:1px solid var(--border); border-radius:10px; overflow:auto; }
  table { width:100%; border-collapse:collapse; min-width:760px; }
  th, td { text-align:left; padding:10px 12px; border-bottom:1px solid var(--border); vertical-align:top; }
  th { font-size:11px; color:var(--muted); text-transform:uppercase; letter-spacing:.05em; background:var(--card2); position:sticky; top:0; }
  tr:last-child td { border-bottom:none; }
  .badge { display:inline-block; padding:2px 8px; border-radius:999px; font-size:11px; font-weight:700; letter-spacing:.03em; white-space:nowrap; }
  .b-PQ-SAFE { background:rgba(63,185,80,.16); color:var(--green); border:1px solid rgba(63,185,80,.4); }
  .b-PQ-PARTIAL { background:rgba(210,153,34,.16); color:var(--yellow); border:1px solid rgba(210,153,34,.4); }
  .b-AT-RISK { background:rgba(248,81,73,.16); color:var(--red); border:1px solid rgba(248,81,73,.4); }
  .b-UNREACHABLE { background:rgba(110,118,129,.18); color:var(--gray); border:1px solid rgba(110,118,129,.4); }
  .mono { font-family:ui-monospace,SFMono-Regular,Menlo,monospace; font-size:12px; }
  .empty { text-align:center; padding:36px; color:var(--muted); }
  .foot { margin-top:14px; color:var(--muted); font-size:12px; }
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div>
      <h1>Account Website Post-Quantum &amp; TLS Scanner</h1>
      <p class="sub">Check hundreds of account websites in parallel for hybrid ML-KEM TLS 1.3, weak ciphers, certificate issues, and HSTS.</p>
    </div>
    <div class="scanner-pill">Local Engine: <strong>__OPENSSL_VER__</strong> &middot; <code>127.0.0.1</code> only</div>
  </header>

  <section class="panel">
    <div class="input-grid">
      <div>
        <label for="sitesInput">Paste websites line by line (domains or full URLs)</label>
        <textarea id="sitesInput" placeholder="cloudflare.com&#10;https://github.com/login&#10;chase.com&#10;proton.me&#10;...paste 300+ lines here"></textarea>
      </div>
      <div>
        <label>Or import a CSV / TXT file</label>
        <div id="dropzone" class="dropzone" tabindex="0">
          <input id="fileInput" type="file" accept=".csv,.txt,text/csv,text/plain" style="display:none">
          <div class="title">Drop CSV / TXT file here or click to browse</div>
          <p>Works with plain lists and password-manager exports (Chrome, Safari, Apple Passwords, 1Password, Bitwarden, Firefox).</p>
          <p id="fileStatus" style="color:var(--accent)"></p>
        </div>
        <div class="privacy">
          <strong>Privacy guarantee:</strong> CSV files are parsed strictly inside your browser. Only unique hostnames are sent to your local <code>127.0.0.1</code> scanner. Usernames, passwords, and notes are stripped immediately.
        </div>
      </div>
    </div>

    <div class="controls">
      <button id="scanBtn" class="btn">Scan Websites</button>
      <button id="stopBtn" class="btn btn-danger" style="display:none">Stop Scan</button>
      <button id="sampleBtn" class="btn btn-sec">Load Sample Sites</button>
      <button id="clearBtn" class="btn btn-sec">Clear</button>
      <label class="opt" style="margin:0;font-weight:400"><input id="hstsChk" type="checkbox" checked> Check HSTS</label>
      <label class="opt" style="margin:0;font-weight:400">Concurrency
        <select id="workersSel">
          <option value="8">8</option>
          <option value="16" selected>16 (fast)</option>
          <option value="24">24 (300+ sites)</option>
        </select>
      </label>
      <label class="opt" style="margin:0;font-weight:400">Timeout
        <select id="timeoutSel">
          <option value="5">5s</option>
          <option value="6" selected>6s</option>
          <option value="10">10s</option>
        </select>
      </label>
      <div class="parsed-count">Unique sites ready: <strong id="readyCount">0</strong></div>
    </div>

    <div id="progressWrap" class="progress-wrap">
      <div class="progress-track"><div id="progressFill" class="progress-fill"></div></div>
      <div class="progress-meta">
        <span id="progressText">Scanning...</span>
        <span id="elapsedText">0.0s</span>
      </div>
    </div>
  </section>

  <section class="cards">
    <div class="card"><div class="num" id="cTotal">0</div><div class="lbl">Scanned</div></div>
    <div class="card c-red"><div class="num" id="cRisk">0</div><div class="lbl">At Risk</div></div>
    <div class="card c-yellow"><div class="num" id="cPartial">0</div><div class="lbl">PQ-Partial</div></div>
    <div class="card c-green"><div class="num" id="cSafe">0</div><div class="lbl">PQ-Safe</div></div>
    <div class="card c-gray"><div class="num" id="cUnreach">0</div><div class="lbl">Unreachable</div></div>
  </section>

  <div class="toolbar">
    <button class="pill active" data-filter="ALL">All</button>
    <button class="pill" data-filter="AT-RISK">At Risk</button>
    <button class="pill" data-filter="PQ-PARTIAL">PQ-Partial</button>
    <button class="pill" data-filter="PQ-SAFE">PQ-Safe</button>
    <button class="pill" data-filter="UNREACHABLE">Unreachable</button>
    <button id="exportCsvBtn" class="btn btn-sec" disabled>Export CSV</button>
    <button id="exportJsonBtn" class="btn btn-sec" disabled>Export JSON</button>
    <input id="searchBox" type="search" placeholder="Filter domain, KEX, cipher, or finding...">
  </div>

  <div class="table-wrap">
    <table>
      <thead>
        <tr>
          <th>Site</th>
          <th>Verdict</th>
          <th>TLS / Key Exchange</th>
          <th>Cipher &amp; Certificate</th>
          <th>HSTS</th>
          <th>Findings</th>
        </tr>
      </thead>
      <tbody id="rows">
        <tr><td colspan="6" class="empty">Paste your websites or import a CSV above, then click <strong>Scan Websites</strong>.</td></tr>
      </tbody>
    </table>
  </div>

  <p class="foot">Scope: Passive TLS/HTTPS cryptographic audit (TLS 1.3, hybrid ML-KEM key exchange, symmetric cipher strength, certificate validity/key size, HSTS). Does not test web application logic or credential breach databases. For AT-RISK sites, rotate passwords after the site upgrades to post-quantum TLS.</p>
</div>

<script>
(function(){
  const TOKEN = "__SESSION_TOKEN__";
  const HOST_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+(?::[0-9]{1,5})?$/;
  const URL_HEADERS = new Set(["url","uri","website","websites","domain","domains","host","hostname","site","sites","origin_url","login_uri","url/ip","address","web address","link"]);

  const sitesInput = document.getElementById("sitesInput");
  const dropzone = document.getElementById("dropzone");
  const fileInput = document.getElementById("fileInput");
  const fileStatus = document.getElementById("fileStatus");
  const scanBtn = document.getElementById("scanBtn");
  const stopBtn = document.getElementById("stopBtn");
  const sampleBtn = document.getElementById("sampleBtn");
  const clearBtn = document.getElementById("clearBtn");
  const hstsChk = document.getElementById("hstsChk");
  const workersSel = document.getElementById("workersSel");
  const timeoutSel = document.getElementById("timeoutSel");
  const readyCount = document.getElementById("readyCount");
  const progressWrap = document.getElementById("progressWrap");
  const progressFill = document.getElementById("progressFill");
  const progressText = document.getElementById("progressText");
  const elapsedText = document.getElementById("elapsedText");
  const rowsEl = document.getElementById("rows");
  const searchBox = document.getElementById("searchBox");
  const exportCsvBtn = document.getElementById("exportCsvBtn");
  const exportJsonBtn = document.getElementById("exportJsonBtn");
  const pills = document.querySelectorAll(".pill");

  let results = [];
  let activeFilter = "ALL";
  let abortCtrl = null;
  let timerId = null;

  function normalizeHost(raw) {
    if (!raw) return null;
    let s = String(raw).trim().replace(/^["']+|["']+$/g, "");
    if (!s || s.startsWith("#")) return null;
    s = s.replace(/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//, "");
    s = s.replace(/^[^/]*@/, "");
    s = s.split(/[/?#\s]/)[0].toLowerCase().replace(/\.+$/, "");
    if (!s || !HOST_RE.test(s)) return null;
    return s;
  }

  function parseCsvRows(text) {
    const rows = [];
    let row = [], cell = "", inQuotes = false;
    for (let i = 0; i < text.length; i++) {
      const ch = text[i];
      if (inQuotes) {
        if (ch === '"' && text[i+1] === '"') { cell += '"'; i++; }
        else if (ch === '"') { inQuotes = false; }
        else { cell += ch; }
      } else {
        if (ch === '"') { inQuotes = true; }
        else if (ch === ',') { row.push(cell); cell = ""; }
        else if (ch === '\r') { /* ignore */ }
        else if (ch === '\n') { row.push(cell); rows.push(row); row = []; cell = ""; }
        else { cell += ch; }
      }
    }
    if (cell.length || row.length) { row.push(cell); rows.push(row); }
    return rows;
  }

  function extractHostsFromCsv(text) {
    const rows = parseCsvRows(text);
    const out = new Set();
    if (!rows.length) return [];

    // Detect if first row is a header containing a known URL/domain column
    const header = rows[0].map(c => c.trim().toLowerCase());
    let urlCols = [];
    header.forEach((h, idx) => {
      if (URL_HEADERS.has(h) || h.includes("url") || h.includes("domain") || h.includes("website") || h.includes("host")) {
        urlCols.push(idx);
      }
    });

    const startRow = urlCols.length > 0 ? 1 : 0;
    for (let r = startRow; r < rows.length; r++) {
      const cols = rows[r];
      if (urlCols.length > 0) {
        for (const ci of urlCols) {
          if (ci < cols.length) {
            const parts = cols[ci].split(/[\s;]+/);
            for (const p of parts) {
              const h = normalizeHost(p);
              if (h) out.add(h);
            }
          }
        }
      } else {
        // Plain list or headerless CSV: check column 0 first, or any cell that looks like a URL/domain
        for (let ci = 0; ci < cols.length; ci++) {
          const val = cols[ci].trim();
          if (ci === 0 || /^https?:\/\//i.test(val) || HOST_RE.test(val.toLowerCase())) {
            const h = normalizeHost(val);
            if (h) out.add(h);
          }
        }
      }
    }
    return Array.from(out);
  }

  function getUniqueSitesFromBox() {
    const lines = sitesInput.value.split(/[\r\n,;\t ]+/);
    const out = new Set();
    for (const line of lines) {
      const h = normalizeHost(line);
      if (h) out.add(h);
    }
    return Array.from(out);
  }

  function refreshReadyCount() {
    readyCount.textContent = String(getUniqueSitesFromBox().length);
  }

  sitesInput.addEventListener("input", refreshReadyCount);

  function handleFile(file) {
    if (!file) return;
    const reader = new FileReader();
    reader.onload = () => {
      const text = String(reader.result || "");
      const extracted = extractHostsFromCsv(text);
      const existing = new Set(getUniqueSitesFromBox());
      extracted.forEach(h => existing.add(h));
      sitesInput.value = Array.from(existing).join("\n");
      refreshReadyCount();
      fileStatus.textContent = `Imported ${extracted.length} unique domain(s) from "${file.name}" (secrets stripped locally).`;
    };
    reader.readAsText(file);
  }

  dropzone.addEventListener("click", () => fileInput.click());
  dropzone.addEventListener("keydown", e => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); fileInput.click(); } });
  fileInput.addEventListener("change", () => { if (fileInput.files[0]) handleFile(fileInput.files[0]); fileInput.value = ""; });
  dropzone.addEventListener("dragover", e => { e.preventDefault(); dropzone.classList.add("drag"); });
  dropzone.addEventListener("dragleave", () => dropzone.classList.remove("drag"));
  dropzone.addEventListener("drop", e => {
    e.preventDefault();
    dropzone.classList.remove("drag");
    if (e.dataTransfer.files[0]) handleFile(e.dataTransfer.files[0]);
  });

  sampleBtn.addEventListener("click", () => {
    sitesInput.value = ["cloudflare.com","apple.com","proton.me","google.com","signal.org","1password.com","paypal.com","aws.amazon.com","github.com","chase.com"].join("\n");
    fileStatus.textContent = "";
    refreshReadyCount();
  });

  clearBtn.addEventListener("click", () => {
    sitesInput.value = "";
    fileStatus.textContent = "";
    refreshReadyCount();
  });

  function esc(s) {
    return String(s).replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;").replace(/"/g,"&quot;");
  }

  const ORDER = { "AT-RISK": 0, "PQ-PARTIAL": 1, "UNREACHABLE": 2, "PQ-SAFE": 3 };

  function updateCounters() {
    let safe=0, partial=0, risk=0, unreach=0;
    for (const r of results) {
      if (r.verdict === "PQ-SAFE") safe++;
      else if (r.verdict === "PQ-PARTIAL") partial++;
      else if (r.verdict === "AT-RISK") risk++;
      else unreach++;
    }
    document.getElementById("cTotal").textContent = results.length;
    document.getElementById("cRisk").textContent = risk;
    document.getElementById("cPartial").textContent = partial;
    document.getElementById("cSafe").textContent = safe;
    document.getElementById("cUnreach").textContent = unreach;
    exportCsvBtn.disabled = results.length === 0;
    exportJsonBtn.disabled = results.length === 0;
  }

  function filteredResults() {
    const term = (searchBox.value || "").trim().toLowerCase();
    return results
      .filter(r => activeFilter === "ALL" || r.verdict === activeFilter)
      .filter(r => !term || (r.site + " " + r.tls + " " + r.kex + " " + r.cipher + " " + r.cert + " " + r.findings).toLowerCase().includes(term))
      .sort((a, b) => (ORDER[a.verdict] ?? 9) - (ORDER[b.verdict] ?? 9) || a.site.localeCompare(b.site));
  }

  function renderTable() {
    const list = filteredResults();
    if (!list.length) {
      rowsEl.innerHTML = `<tr><td colspan="6" class="empty">${results.length ? "No sites match the current filter." : "No results yet."}</td></tr>`;
      return;
    }
    rowsEl.innerHTML = list.map(r => `
      <tr>
        <td><strong>${esc(r.site)}</strong></td>
        <td><span class="badge b-${esc(r.verdict)}">${esc(r.verdict)}</span></td>
        <td class="mono">${esc(r.tls)}<br>${esc(r.kex)}</td>
        <td class="mono">${esc(r.cipher)}<br>${esc(r.cert)}</td>
        <td>${esc(r.hsts)}</td>
        <td>${esc(r.findings)}</td>
      </tr>
    `).join("");
  }

  pills.forEach(p => p.addEventListener("click", () => {
    pills.forEach(x => x.classList.remove("active"));
    p.classList.add("active");
    activeFilter = p.dataset.filter;
    renderTable();
  }));
  searchBox.addEventListener("input", renderTable);

  function downloadFile(name, mime, content) {
    const blob = new Blob([content], { type: mime });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = name;
    a.click();
    setTimeout(() => URL.revokeObjectURL(a.href), 1000);
  }

  exportCsvBtn.addEventListener("click", () => {
    const list = filteredResults();
    const header = ["site","verdict","tls","kex","cipher","cert","hsts","findings"];
    const lines = [header.join(",")].concat(list.map(r =>
      header.map(k => '"' + String(r[k] ?? "").replace(/"/g,'""') + '"').join(",")
    ));
    downloadFile("pqc-site-results.csv", "text/csv;charset=utf-8", lines.join("\n"));
  });

  exportJsonBtn.addEventListener("click", () => {
    downloadFile("pqc-site-results.json", "application/json", JSON.stringify(filteredResults(), null, 2));
  });

  stopBtn.addEventListener("click", () => {
    if (abortCtrl) abortCtrl.abort();
  });

  scanBtn.addEventListener("click", async () => {
    const sites = getUniqueSitesFromBox();
    if (!sites.length) {
      alert("Please paste at least one valid website or import a CSV file.");
      return;
    }
    if (sites.length > __MAX_SITES__) {
      alert("Maximum __MAX_SITES__ sites per scan. Split your list into smaller batches.");
      return;
    }

    results = [];
    updateCounters();
    renderTable();

    scanBtn.disabled = true;
    stopBtn.style.display = "inline-block";
    progressWrap.style.display = "block";
    progressFill.style.width = "0%";
    progressText.textContent = `0 / ${sites.length} scanned (0%)`;
    const startedAt = performance.now();
    timerId = setInterval(() => {
      elapsedText.textContent = ((performance.now() - startedAt) / 1000).toFixed(1) + "s";
    }, 200);

    abortCtrl = new AbortController();
    let renderPending = false;
    function scheduleRender() {
      if (renderPending) return;
      renderPending = true;
      requestAnimationFrame(() => {
        renderPending = false;
        updateCounters();
        renderTable();
      });
    }

    try {
      const resp = await fetch("/api/scan", {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-PQC-Token": TOKEN },
        body: JSON.stringify({
          sites,
          check_hsts: hstsChk.checked,
          workers: parseInt(workersSel.value, 10) || 16,
          timeout: parseInt(timeoutSel.value, 10) || 6
        }),
        signal: abortCtrl.signal
      });
      if (!resp.ok) {
        const errTxt = await resp.text();
        throw new Error(errTxt || ("HTTP " + resp.status));
      }

      const reader = resp.body.getReader();
      const decoder = new TextDecoder();
      let buf = "";
      while (true) {
        const { value, done } = await reader.read();
        if (done) break;
        buf += decoder.decode(value, { stream: true });
        let nl;
        while ((nl = buf.indexOf("\n")) !== -1) {
          const line = buf.slice(0, nl).trim();
          buf = buf.slice(nl + 1);
          if (!line) continue;
          const obj = JSON.parse(line);
          if (obj.type === "result") {
            results.push(obj.data);
            const pct = Math.round((results.length / sites.length) * 100);
            progressFill.style.width = pct + "%";
            progressText.textContent = `${results.length} / ${sites.length} scanned (${pct}%) — latest: ${obj.data.site}`;
            scheduleRender();
          }
        }
      }
      progressText.textContent = `Done: ${results.length} / ${sites.length} sites scanned.`;
    } catch (err) {
      if (err.name === "AbortError") {
        progressText.textContent = `Stopped at ${results.length} / ${sites.length} sites.`;
      } else {
        progressText.textContent = `Error: ${err.message}`;
      }
    } finally {
      clearInterval(timerId);
      elapsedText.textContent = ((performance.now() - startedAt) / 1000).toFixed(1) + "s";
      scanBtn.disabled = false;
      stopBtn.style.display = "none";
      abortCtrl = null;
      updateCounters();
      renderTable();
    }
  });
})();
</script>
</body>
</html>
"""


class PqcRequestHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt: str, *args) -> None:
        # Keep terminal quiet and never log site lists
        pass

    def _send_text(self, code: int, body: str, ctype: str = "text/plain; charset=utf-8") -> None:
        data = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self) -> None:
        if self.path in ("/", "/index.html"):
            html = (
                HTML_TEMPLATE.replace("__SESSION_TOKEN__", SESSION_TOKEN)
                .replace("__OPENSSL_VER__", OPENSSL_VER.replace("&", "&amp;").replace("<", "&lt;"))
                .replace("__MAX_SITES__", str(MAX_SITES_PER_SCAN))
            )
            self._send_text(200, html, "text/html; charset=utf-8")
        elif self.path == "/api/health":
            payload = json.dumps(
                {
                    "ok": True,
                    "openssl": OPENSSL_VER,
                    "ml_kem_supported": OPENSSL_HAS_MLKEM,
                }
            )
            self._send_text(200, payload, "application/json")
        else:
            self._send_text(404, "Not found")

    def do_POST(self) -> None:
        if self.path != "/api/scan":
            self._send_text(404, "Not found")
            return

        if self.headers.get("X-PQC-Token") != SESSION_TOKEN:
            self._send_text(403, "Invalid session token")
            return

        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            self._send_text(400, "Invalid Content-Length")
            return

        if length <= 0 or length > 2_000_000:
            self._send_text(400, "Invalid request size")
            return

        try:
            payload = json.loads(self.rfile.read(length).decode("utf-8"))
        except Exception:
            self._send_text(400, "Invalid JSON")
            return

        raw_sites = payload.get("sites")
        if not isinstance(raw_sites, list):
            self._send_text(400, "'sites' must be a list")
            return

        targets: List[str] = []
        seen = set()
        for item in raw_sites:
            if not isinstance(item, str):
                continue
            norm = normalize_target(item)
            if norm and norm not in seen:
                seen.add(norm)
                targets.append(norm)
            if len(targets) >= MAX_SITES_PER_SCAN:
                break

        if not targets:
            self._send_text(400, "No valid hostnames provided")
            return

        check_hsts = bool(payload.get("check_hsts", True))
        workers = max(1, min(32, int(payload.get("workers", 16) or 16)))
        timeout_s = max(2, min(15, int(payload.get("timeout", 6) or 6)))

        # Stream NDJSON chunked response so browser updates live per site
        self.send_response(200)
        self.send_header("Content-Type", "application/x-ndjson; charset=utf-8")
        self.send_header("Transfer-Encoding", "chunked")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()

        def write_chunk(obj: Dict) -> bool:
            line = (json.dumps(obj) + "\n").encode("utf-8")
            chunk = f"{len(line):x}\r\n".encode("ascii") + line + b"\r\n"
            try:
                self.wfile.write(chunk)
                self.wfile.flush()
                return True
            except (BrokenPipeError, ConnectionResetError, OSError):
                return False

        cancel = threading.Event()
        with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
            futs = [
                pool.submit(check_site, t, check_hsts, timeout_s) for t in targets
            ]
            for fut in concurrent.futures.as_completed(futs):
                if cancel.is_set():
                    fut.cancel()
                    continue
                try:
                    res = fut.result()
                except Exception as exc:
                    res = {
                        "site": "unknown",
                        "verdict": "UNREACHABLE",
                        "tls": "-",
                        "kex": "-",
                        "cipher": "-",
                        "cert": "-",
                        "hsts": "-",
                        "findings": f"Scanner error: {exc}",
                    }
                if not write_chunk({"type": "result", "data": res}):
                    cancel.set()
                    for rem in futs:
                        rem.cancel()
                    break

        if not cancel.is_set():
            try:
                self.wfile.write(b"0\r\n\r\n")
                self.wfile.flush()
            except OSError:
                pass


def pick_port(preferred: int) -> int:
    for port in range(preferred, preferred + 20):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            try:
                s.bind(("127.0.0.1", port))
                return port
            except OSError:
                continue
    raise RuntimeError("Could not find an available loopback port")


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Local web dashboard for checking account websites for PQC & TLS issues."
    )
    parser.add_argument("--port", type=int, default=8765, help="Loopback port (default: 8765)")
    parser.add_argument("--no-open", action="store_true", help="Do not auto-open browser")
    args = parser.parse_args()

    port = pick_port(args.port)
    server = http.server.ThreadingHTTPServer(("127.0.0.1", port), PqcRequestHandler)
    url = f"http://127.0.0.1:{port}/"

    print(f"pqc-web running at {url} (bound to 127.0.0.1 only)")
    print(f"OpenSSL engine: {OPENSSL_VER} (ML-KEM={OPENSSL_HAS_MLKEM})")
    print("Press Ctrl+C to stop.", flush=True)

    if not args.no_open:
        threading.Timer(0.4, lambda: webbrowser.open(url)).start()

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
