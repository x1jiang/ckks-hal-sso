# Step-by-Step Testing & Plug-and-Play Integration Tutorial

This guide walks you through testing **CKKS-HAL-SSO** from zero-install live API verification all the way to running the **3-process Zero-Trust Wire Split** (where secret keys physically stay on the workstation) and plugging it into **Microsoft Entra ID**, **Keycloak**, or **REDCap / OIDC** in safe **Shadow Mode**.

---

## Table of Contents

1. [Test 1: Live Hosted Demo (Zero Install, 30 Seconds)](#test-1-live-hosted-demo-zero-install-30-seconds)
2. [Test 2: One-Command Docker Build & Self-Test](#test-2-one-command-docker-build--self-test)
3. [Test 3: Plug-and-Play OIDC Provider & Shadow Mode (No Lockout Pilot)](#test-3-plug-and-play-oidc-provider--shadow-mode-no-lockout-pilot)
4. [Test 4: True 3-Process Zero-Trust Wire Split (Keys Stay on Workstation)](#test-4-true-3-process-zero-trust-wire-split-keys-stay-on-workstation)
5. [Test 5: Native C++ (`15/15`) & Python (`21/21`) Test Suites](#test-5-native-c-1515--python-2121-test-suites)
6. [Test 6: Connecting Existing Hospital / Research SSO (Entra ID, Keycloak, REDCap)](#test-6-connecting-existing-hospital--research-sso-entra-id-keycloak-redcap)

---

## Test 1: Live Hosted Demo (Zero Install, 30 Seconds)

You can inspect every cryptographic invariant right now against the live Cloud Run deployment (`https://ckkssso.cloud.run`).

### Step 1.1: Open the Visual Workbench & Simplified Overview
- **Interactive Workbench:** https://ckkssso.cloud.run/
- **Simplified Visual Explanation:** https://ckkssso.cloud.run/overview

Try selecting **"Attack: Flip 1 bit of ciphertext (c₁)"** or **(c₂)** in the UI and clicking **Run Login** to watch HAL `CF13` abort before decryption.

### Step 1.2: Verify 128-Bit Post-Quantum Engine & OIDC Discovery
```bash
# 1. Inspect OpenFHE 128-bit PQ parameters
curl -s https://ckkssso.cloud.run/api/status | python3 -m json.tool | head -n 25

# 2. Inspect standard OIDC Discovery document (RFC 8414)
curl -s https://ckkssso.cloud.run/.well-known/openid-configuration | python3 -m json.tool

# 3. Inspect published ES256 JWKS signing key
curl -s https://ckkssso.cloud.run/oauth2/jwks.json | python3 -m json.tool
```

**Expected highlights:**
- `"security_level": "HEStd_128_quantum"`, `"ring_dimension": 16384`, `"total_log2_q": 110.0` (301 bits below the 411-bit quantum ceiling).
- Discovery exposes `/oauth2/authorize`, `/oauth2/token`, `/oauth2/userinfo`, `/oauth2/jwks.json` (publishing both `ES256` and NIST FIPS 204 `ML-DSA-65` JWKs), `/oauth2/uppresso/blind-eval`, `/api/cloud/enroll`, `/api/cloud/eval`, `/api/cloud/enroll-bin`, and `/api/cloud/eval-bin`.

### Step 1.3: Run an Honest Login vs. a `c₂` Ciphertext Tamper Attack
```bash
# Honest login (294,912 checks pass -> OpenFHE::Decrypt runs -> SD-JWT issued)
curl -s -X POST https://ckkssso.cloud.run/api/sso/login \
  -H "Content-Type: application/json" \
  -d '{
    "user_id": "dr.chen",
    "rp_id": "ehr.healthcenter.example",
    "probe_scenario": "normal_shift",
    "circuit_mode": "squared_diff",
    "tamper_mode": "none",
    "threshold": 0.15
  }' | python3 -c '
import json, sys
j = json.load(sys.stdin)
print("Outcome:", j["outcome"])
print("Polys checked:", j["crypto"]["hal_poly_components_checked"], "| Total checks:", j["crypto"]["hal_total_checks"])
print("Decrypt invoked:", j["crypto"]["decrypt_invoked"], "| Score:", j["crypto"]["ckks_decrypted_score"])
print("IdP saw plaintext RP:", j["sso"]["idp_observed_plaintext_rp"], "| RP opening ok:", j["sso"]["uppresso_rp_opening_verified"])
'

# Active 1-bit flip on c2 polynomial (Verify-Before-Decrypt aborts -> decrypt_invoked=False)
curl -s -X POST https://ckkssso.cloud.run/api/sso/login \
  -H "Content-Type: application/json" \
  -d '{
    "user_id": "dr.chen",
    "rp_id": "epcs.healthcenter.example",
    "probe_scenario": "normal_shift",
    "circuit_mode": "squared_diff",
    "tamper_mode": "bitflip_c2",
    "threshold": 0.15
  }' | python3 -c '
import json, sys
j = json.load(sys.stdin)
print("Outcome:", j["outcome"], "| hal_verified:", j["crypto"]["hal_verified"], "| decrypt_invoked:", j["crypto"]["decrypt_invoked"])
'
```

**Expected output:**
```text
Outcome: SSO_AUTHENTICATED
Polys checked: 3 | Total checks: 294912
Decrypt invoked: True | Score: 0.0001...
IdP saw plaintext RP: False | RP opening ok: True

Outcome: BLOCKED_AT_HAL_VERIFY | hal_verified: False | decrypt_invoked: False
```

---

## Test 2: One-Command Docker Build & Self-Test

Requires only Docker (zero local C++/OpenFHE setup).

```bash
git clone https://github.com/x1jiang/ckks-hal-sso.git
cd ckks-hal-sso

# Builds OpenFHE v1.6.1 + libckks_hal.so and automatically runs all 13 C++ security tests during build
docker build -t ckks-hal-sso .

# Launch locally on http://127.0.0.1:8080 (start in Shadow Mode for safe testing)
docker run --rm -p 8080:8080 -e CKKS_HAL_ENFORCEMENT_MODE=shadow ckks-hal-sso
```

Open http://127.0.0.1:8080 in your browser (or http://127.0.0.1:8080/oauth2/authorize?client_id=entra-eam-pilot&redirect_uri=http://127.0.0.1:8787/callback to see the interactive OIDC authorization page).

---

## Test 3: Plug-and-Play OIDC Provider & Shadow Mode (No Lockout Pilot)

With the server running on `http://127.0.0.1:8080` (or `https://ckkssso.cloud.run`), test the full **OAuth 2.1 + PKCE `S256` + Shadow Mode** lifecycle:

### Step 3.1: Toggle Shadow Mode On (Safe Observe-Only Pilot)
```bash
curl -s -X POST http://127.0.0.1:8080/api/oidc/config \
  -H "Content-Type: application/json" \
  -d '{"enforcement_mode": "shadow"}' | python3 -m json.tool
```

### Step 3.2: Test a High-Risk Login in Shadow Mode vs. Enforce Mode
```bash
# Generate a real PKCE S256 verifier + challenge
python3 - <<'PY'
import base64, hashlib, json, secrets, urllib.request

BASE = "http://127.0.0.1:8080"
verifier = base64.urlsafe_b64encode(secrets.token_bytes(32)).rstrip(b"=").decode()
challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()

def post(path, body):
    req = urllib.request.Request(BASE + path, data=json.dumps(body).encode(), headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req) as r:
            return r.status, json.loads(r.read().decode())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read().decode())

# 1. High-risk stolen_account in SHADOW mode (enabled in Step 3.1 via /api/oidc/config) -> code issued with shadow_would_block=True
s, auth_shadow = post("/oauth2/authorize", {
    "client_id": "entra-eam-pilot",
    "redirect_uri": "http://127.0.0.1:8787/callback",
    "code_challenge": challenge,
    "code_challenge_method": "S256",
    "user_id": "dr.chen",
    "probe_scenario": "stolen_account",
})
print("[Shadow - High Risk]", s, "code_issued:", auth_shadow["ok"], "shadow_would_block:", auth_shadow["shadow_would_block"])

# Exchange code for signed ID token
s2, tok = post("/oauth2/token", {
    "grant_type": "authorization_code",
    "code": auth_shadow["code"],
    "redirect_uri": "http://127.0.0.1:8787/callback",
    "client_id": "entra-eam-pilot",
    "code_verifier": verifier,
})
print("[Token Exchange]", s2, "telemetry:", tok["ckks_hal_telemetry"])

# 2. Active ciphertext tamper (bitflip_c1) in SHADOW mode -> STILL HARD-BLOCKED before decrypt!
s3, tamper = post("/oauth2/authorize", {
    "client_id": "entra-eam-pilot",
    "redirect_uri": "http://127.0.0.1:8787/callback",
    "code_challenge": challenge,
    "code_challenge_method": "S256",
    "user_id": "dr.chen",
    "probe_scenario": "normal_shift",
    "tamper_mode": "bitflip_c1",
})
print("[Shadow - Tamper c1]", s3, "hal_verified:", tamper["hal_verified"], "decrypt_invoked:", tamper["decrypt_invoked"])
PY
```

### Step 3.3: Inspect the 30-Day Shadow Pilot Telemetry Summary
```bash
curl -s http://127.0.0.1:8080/api/oidc/shadow-log | python3 -m json.tool
```

---

## Test 4: True 3-Process Zero-Trust Wire Split (Keys Stay on Workstation)

This test runs **three physically separated processes** so no secret key ever enters the cloud evaluator's memory:

| Process | Role | Secret Keys Held |
|---|---|---|
| **Process 1 (`cloud-eval`, port `8081`)** | Untrusted blind OpenFHE/HAL evaluator (`webapp/cloud_eval_app.py`) | **NONE (`cloud_holds_secret_keys: false`)** |
| **Process 2 (`idp-broker`, port `8080`)** | OAuth 2.1 / OIDC IdP + Oblivious P-256 UPPRESSO (`webapp/app.py`) | IdP ES256 signing key + per-user `k_uid` (never sees `x`, `b`, or `rp_id`) |
| **Process 3 (`client_agent/agent.py`)** | Clinician workstation agent | `sk_CKKS`, `sk_HAL`, ES256 DPoP key, P-256 blinding scalar `r` |

### Option A: Launch Servers via Docker Compose
```bash
docker compose -f docker-compose.split.yml up --build -d
```

### Option B: Launch Servers Natively (3 Terminals)
```bash
# Terminal 1: Zero-Key Blind Cloud Evaluator (port 8081)
cd webapp && ../.venv/bin/uvicorn cloud_eval_app:app --host 127.0.0.1 --port 8081

# Terminal 2: OIDC Provider / IdP Broker (port 8080)
cd webapp && ../.venv/bin/uvicorn app:app --host 127.0.0.1 --port 8080
```

### Run the Workstation Agent (Terminal 3)
```bash
# 1. Confirm cloud server holds ZERO secret keys
curl -s http://127.0.0.1:8081/api/cloud/status | python3 -m json.tool

# 2. Honest wire-split enroll + login using compact binary CKWB (-25% wire bytes) + NIST FIPS 204 ML-DSA-65 + OS Keychain
.venv/bin/python client_agent/agent.py demo \
  --cloud-url http://127.0.0.1:8081 \
  --idp-url http://127.0.0.1:8080 \
  --user dr.chen \
  --rp redcap.healthcenter.example \
  --sig-alg ML-DSA-65 \
  --wire-format binary \
  --use-keystore

# 3. Active wire-split attack on c2 (aborts locally on workstation before OpenFHE::Decrypt)
.venv/bin/python client_agent/agent.py demo \
  --cloud-url http://127.0.0.1:8081 \
  --idp-url http://127.0.0.1:8080 \
  --user dr.chen \
  --rp epcs.healthcenter.example \
  --tamper bitflip_c2
```

**Expected highlights from the honest 3-process run:**
- `cloud_holds_secret_keys: false`
- `idp_observed_plaintext_rp: false`
- `uppresso.rp_opening_verified: true`
- `workstation_verify.hal_total_checks: 294912`, `hal_verified: true`, `decrypt_invoked: true`
- `id_token_jwks_verified: true`
- Measured wire payload: `upload_total_bytes: 2,097,281` (~2.0 MiB), `download_total_bytes: 5,505,144` (~5.25 MiB)
- Measured latency: `~37.3 ms` crypto compute / `~132 ms` full 3-process HTTP round-trip including Base64 serialization + OIDC PKCE + DPoP + JWKS verification.

---

## Test 5: Native C++ (`15/15`) & Python (`21/21`) Test Suites

### Step 5.1: Build & Run All 15 C++ Security Tests
```bash
cmake -S engine -B engine/build -G Ninja \
  -DCMAKE_BUILD_TYPE=Release \
  -DCMAKE_PREFIX_PATH=/path/to/openfhe-install
cmake --build engine/build
./engine/build/ckks_hal_test
```
You should see:
```text
ALL 15 C++ OPENFHE-CKKS + HARDENED HAL + WIRE-SPLIT SECURITY TESTS PASSED!
```

### Step 5.2: Run All 21 Python Integration Tests & Live OS Signal Collector
```bash
python3 -m venv .venv
.venv/bin/pip install -r webapp/requirements.txt pytest httpx
cd webapp && ../.venv/bin/pytest -v test_webapp.py
cd .. && .venv/bin/python client_agent/agent.py collect
```
You should see **`21 passed`**, covering:
- 128-bit PQ OpenFHE parameters & numerical fidelity
- Honest normal-shift, remote-consult, and stolen-account scoring
- All tamper modes (`bitflip_ciphertext` / `c₀`, `bitflip_c1`, `bitflip_c2`, `forge_score_zero`, `replay_session`, `tamper_tag`, `forged_dpop`)
- Oblivious NIST P-256 UPPRESSO blindness, determinism, and 4/4 cross-portal unlinkability
- Standard OIDC Discovery, JWKS, PKCE `S256`, RFC 9449 DPoP, and `/oauth2/userinfo`
- Shadow Mode vs. Enforce Mode (including the invariant that tampered ciphertexts still abort before decryption in Shadow Mode)
- Full Phase B Wire-Split workstation agent against zero-key cloud endpoints
- Live 5-signal local OS collector (`client_agent/collectors.py`) and policy-weighted single-signal / EPCS tier boundaries
- End-to-end NIST FIPS 204 `ML-DSA-65` post-quantum outer signatures across `/api/sso/login`, OIDC PKCE + DPoP + SD-JWT, and wire-split
- Compact binary `CKWB` v1 wire-split transport (`-25.0%` wire bytes vs. Base64 JSON) and fail-closed malformed frame rejection
- `AES-256-GCM` OS Keychain / Apple Silicon SEP-aware `WorkstationKeyStore` sealing, reload, and AAD/ciphertext tamper defense

### Step 5.3: Reproduce Paper Benchmarks
```bash
cd webapp && ../.venv/bin/python bench_jamia_paper.py
```

---

## Test 6: Connecting Existing Hospital / Research SSO (Entra ID, Keycloak, REDCap)

Ready-to-use configuration guides and import manifests live under `adapters/`:
- **Microsoft Entra ID External Authentication Method (EAM):** [adapters/entra-id-eam/README.md](adapters/entra-id-eam/README.md)
- **Keycloak Identity Broker (Research Enclaves):** [adapters/keycloak-spi/README.md](adapters/keycloak-spi/README.md)
- **Generic OIDC / REDCap / JupyterHub:** [adapters/redcap-oidc/README.md](adapters/redcap-oidc/README.md)
