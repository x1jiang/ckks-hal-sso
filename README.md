# CKKS-HAL-SSO

**Verifiable, 128-Bit Post-Quantum Encrypted Zero-Trust Healthcare Single Sign-On**

[![CI](https://github.com/x1jiang/ckks-hal-sso/actions/workflows/ci.yml/badge.svg)](https://github.com/x1jiang/ckks-hal-sso/actions/workflows/ci.yml)
[![Live Demo](https://img.shields.io/badge/Live%20Demo-ckkssso.cloud.run-0d7a5f)](https://ckkssso.cloud.run/)
[![Simplified Explanation](https://img.shields.io/badge/Simplified%20Guide-%2Foverview-0f172a)](https://ckkssso.cloud.run/overview)
[![Testing Tutorial](https://img.shields.io/badge/Step--by--Step-Testing%20Tutorial-2563eb)](TESTING_TUTORIAL.md)
[![License: MIT / BSD-2-Clause](https://img.shields.io/badge/License-MIT%20%2F%20BSD--2--Clause-blue.svg)](LICENSE)

`CKKS-HAL-SSO` is an end-to-end C++17/20 and Python implementation of verifiable, post-quantum encrypted Zero-Trust Single Sign-On designed for hospital and academic health center workflows. It scores five policy-weighted, locally collectible clinical workstation signals at login time (`t = 0`: ward Wi-Fi/VPN, managed MDM, MFA assurance/freshness, clinical hours, and hardware key/TLS) on an untrusted cloud without exposing plaintext clinician telemetry, verifies every polynomial component `(c₀, c₁, c₂)` of the returned ciphertext **before** decryption is ever invoked, and drops directly into existing enterprise SSO ecosystems via standard **OAuth 2.1 / OIDC**, **Shadow Mode**, and a **physically separated workstation-to-cloud wire split**.

- **Live interactive workbench:** https://ckkssso.cloud.run/
- **Visual simplified explanation:** https://ckkssso.cloud.run/overview
- **Step-by-step testing tutorial:** [TESTING_TUTORIAL.md](TESTING_TUTORIAL.md)
- **Full protocol specification:** [PROTOCOL.md](PROTOCOL.md)

---

## Core Architecture & Plug-and-Play Capabilities

| Layer | Implementation | Security / Deployment Guarantee |
|---|---|---|
| **Encrypted Risk Engine** | OpenFHE v1.6.1 `CKKSRNS` (`FIXEDMANUAL`, `UNIFORM_TERNARY`, $N=16{,}384$, $\log_2 Q = 110 \le 411$) | $\ge 128$-bit post-quantum RLWE confidentiality (301-bit quantum headroom); zero plaintext signals or scores at the cloud |
| **Verify-Before-Decrypt Gate** | Hardened HAL `CF13` (`engine/hal_cf13.hpp`, $t=3$ parallel RNS keys, `HMAC-SHA256` + `AES-256-CTR`, constant-time verify) | Protects the **integrity of CKKS evaluation** against a malicious evaluator: checks all **294,912** polynomial-coefficient MAC equations (`16,384 slots × 2 limbs × 3 keys × 3 degree-2 polys (c₀, c₁, c₂)`) with **147-bit algebraic forgery soundness** ($\le 2^{-147}$) backed by a 256-bit symmetric PRF (**128-bit post-quantum** under Grover search), blocking 1-bit tampering on `c₀`/`c₁`/`c₂`, forged `Risk = 0.00`, and session replay (`0/100` forged decrypts). Separately, raw approximate decryption outputs stay strictly on the secret-key holder's workstation (calibrated noise flooding required if ever shared externally to prevent `IND-CPA^D` leakage) |
| **Drop-In OIDC, FIPS 204 PQ Tokens & Shadow Mode** | `webapp/oidc_provider.py` (`/.well-known/openid-configuration`, `/oauth2/authorize`, `/oauth2/token`, `/oauth2/jwks.json`, `/oauth2/userinfo`) + dual-stack `ES256` & NIST FIPS 204 `ML-DSA-65` + `adapters/` | Connects directly to **Microsoft Entra ID EAM**, **Keycloak**, or **REDCap/JupyterHub** with zero app changes; supports both classical `ES256` and post-quantum **`ML-DSA-65`** JWS/DPoP/SD-JWT signatures (`+0.69 ms` overhead); **Shadow Mode** (`CKKS_HAL_ENFORCEMENT_MODE=shadow`) logs risk drift for 30-day pilots without clinician lockouts while still blocking active HAL tampering before decryption |
| **True Client-Cloud Binary Wire Split & Keystore** | `client_agent/agent.py` + `client_agent/keystore.py` + `webapp/cloud_eval_app.py` (`/api/cloud/enroll-bin`, `/api/cloud/eval-bin`) | Keeps `sk_CKKS`, `sk_HAL`, DPoP keys (sealed at rest under `AES-256-GCM` with macOS Keychain / Apple Silicon SEP detection or `0600` KEK), and P-256 blinding scalar `r` strictly in the workstation process; compact binary `CKWB` v1 framing cuts wire-split bytes by **25.0%** (`7.60 MB` vs. `10.14 MB` Base64 JSON) while the stateless cloud holds **zero secret keys** (`cloud_holds_secret_keys: false`) |
| **Portal-Blind Federation** | Oblivious NIST P-256 UPPRESSO (`P_blind = r · H(rp_id)`, `Q_blind = k_uid · P_blind`) + RFC 9449 DPoP + RFC 9901 SD-JWT | Unlinkable deterministic `sub_pair` per portal (`4/4` unlinkable) and minimal `{clinical_risk_cleared: true}` SD-JWT; oblivious `/oauth2/uppresso/blind-eval` withholds plaintext `rp_id` from IdP, while standard drop-in OIDC `/oauth2/authorize` preserves OIDC Core `aud == client_id` conformance (sending registered `client_id`/`redirect_uri` per spec) |

---

## Structured RLWE Resilience, CIRG Nov 2026 Assessment & Unstructured-LWE Agility

Like NIST FIPS 203 (`ML-KEM`) and FIPS 204 (`ML-DSA`), ciphertext confidentiality in `CKKS-HAL-SSO` relies on **structured Ring-LWE** over $\mathbb{Z}_Q[X]/(X^N + 1)$. Following the November 30, 2026 release of Anthropic's four Lean-4-formalized quantum lattice papers ([`anthropics/formal-math/tree/main/lattices`](https://github.com/anthropics/formal-math/tree/main/lattices)) and the 21-cryptographer [CIRG Statement #1](https://cirg.org/statements/1/) assessment:

- **Deployed `CKKSRNS` parameters remain safe today:** The new quasi-polynomial quantum algorithms target structured lattices only asymptotically with **galactic concrete cost** (`> 2^1000` quantum operations on deployed parameter sizes) and yield **zero classical speedup** and **zero quantum speedup against unstructured plain LWE**. Our depth-1 `UNIFORM_TERNARY` engine (`N = 16,384`, `log₂ Q = 110 ≤ 411`) maintains a 301-bit quantum modulus margin.
- **Login integrity has zero lattice dependence:** Even if structured RLWE confidentiality were ever weakened, an attacker still cannot forge `Risk = 0.00` approvals; Hardened HAL `CF13` relies solely on finite-field polynomial identity testing (`147`-bit algebraic soundness) and 256-bit symmetric `AES-256-CTR` / `HMAC-SHA256` masking (`128`-bit PQ PRF).
- **Unstructured plain-LWE crypto-agility path:** Because `CKKS-HAL-SSO` evaluates only a depth-1 sum of 5 weighted quadratic terms, its confidentiality backend uniquely admits an **unstructured plain-LWE fallback** (encrypting each of the 5 weighted signals as $c_i \in \mathbb{Z}_q^{n+1}$ and summing the five outer products on the cloud into one degree-2 tensor $C_{\mathrm{out}} = \sum_{i=0}^{4} (c_i - b_i) \otimes (c_i - b_i) \in \mathbb{Z}_q^{(n+1)\times(n+1)}$ without relinearization, 8 to 25 MB) while retaining exact degree-2 HAL `CF13` MAC verification over $\mathbb{Z}_q$, eliminating all ring/ideal-lattice structure if long-term risk ever warranted it.
- **Dual-stack FIPS 204 (`ML-DSA-65`) outer signatures & PQ-OPRF roadmap (Dec 3 & Dec 5, 2026 PQC statements):** Outer DPoP (`dpop+jwt`), OAuth 2.1 access/ID tokens, workstation attestation (`ckks-hal-attest+jwt`), and RFC 9901 SD-JWTs support both `ES256` and post-quantum **NIST FIPS 204 `ML-DSA-65`** today (`+0.69 ms` latency, `18.59 KB` vs. `2.23 KB` total outer JWS bytes), while oblivious `P-256` UPPRESSO blinding and root/issuer certs are scoped for post-quantum OPRF and stateless hash-based FIPS 205 (`SLH-DSA`) ahead of H1 2027/2030 PQC timelines (accelerated by the December 5, 2026 [Anthropic/OpenAI joint cryptography statement](https://www.anthropic.com/news/joint-statement-cryptography) targeting classical internet cryptography while confirming NIST PQC standards are unaffected).

---

## Verified Benchmarks

- **Local Post-Quantum (`n = 50`, Apple Silicon M-series):** `37.45 ± 1.61 ms` native C++ compute (`38.10 ± 1.64 ms` in-process Python orchestration, `p95 = 39.48 ms`).
- **Cloud Run Post-Quantum (`n = 5`, 2 vCPU warm boosted):** `41.43 ± 1.66 ms` native C++ compute (`5.95 ms` encrypt, `5.40 ms` HAL auth, `9.58 ms` blind cloud eval, `13.54 ms` HAL verify, `6.96 ms` decrypt; reproducible live via `python webapp/bench_jamia_paper.py --cloud-url https://ckkssso.cloud.run`).
- **3-Process OS-Isolated Binary Wire Split (Workstation Agent <-> Zero-Key Cloud <-> OIDC IdP over HTTP):** `~35-37 ms` crypto compute / `~115-132 ms` full end-to-end HTTP; compact binary `CKWB` v1 transport (`/api/cloud/eval-bin`) transfers **`7.60 MB` total (`2.10 MB` upload + `5.51 MB` download)** vs. `10.14 MB` Base64 JSON (**`-25.0%` wire reduction**, `-2.53 MB` saved per login) + dual-stack `ES256` or NIST FIPS 204 `ML-DSA-65` (`+0.69 ms`) OIDC PKCE + DPoP + JWKS verification.
- **Numerical Fidelity:** `≤ 8.49 × 10⁻¹²` exact absolute error (well below `< 5 × 10⁻⁷`) against deterministic plaintext `squared_diff` and `dot_product` across the 5 weighted local workstation signals (`bench_jamia_paper.py`).
- **Adversarial Defense:** `100 / 100` attacks blocked with `0 / 100` calls to `OpenFHE::Decrypt` across `bitflip_c0`, `bitflip_c1`, `bitflip_c2`, `forge_score_zero`, `replay_session`, `tamper_tag`, and `forged_dpop`, plus C++ Test 15 blocking spoofed CKCT wire decoding metadata (`noise_deg`/`level`/`slots`/`scale`) pinned to the local OpenFHE template.

---

## Repository Layout

```text
ckks_hal_sso/
├── engine/
│   ├── hal_cf13.hpp               # Hardened HAL CF13 (CSPRNG, HMAC-SHA256/AES-256-CTR, CT verify across c0,c1,c2)
│   ├── ckks_hal_engine.cpp        # OpenFHE v1.6.1 CKKSRNS + HAL C-ABI + compact RNS-NTT binary wire codec
│   ├── ckks_hal_test.cpp          # 15 C++ cryptographic, adversarial, wire-split & metadata-pinning unit tests
│   └── CMakeLists.txt             # Build configuration for libckks_hal + ckks_hal_test
├── webapp/
│   ├── app.py                     # FastAPI workbench + OIDC Provider + HSTS/security middleware
│   ├── oidc_provider.py           # OAuth 2.1/OIDC Discovery, JWKS, PKCE S256, DPoP, Shadow Mode, /api/cloud/*
│   ├── cloud_eval_app.py          # Standalone zero-key blind cloud evaluator (ZERO secret keys in RAM)
│   ├── sso_protocol.py            # OAuth 2.1, PKCE S256, ES256 & ML-DSA-65 DPoP/SD-JWT, CKWB binary codec, UPPRESSO
│   ├── test_webapp.py             # 22 end-to-end API, tamper, OIDC, ML-DSA-65, CKWB binary, keystore & policy tests
│   ├── bench_jamia_paper.py       # Reproducible benchmark & adversarial evaluation suite
│   └── static/                    # Interactive workbench (index.html) and simplified guide (overview.html)
├── client_agent/
│   ├── collectors.py              # Cross-platform local OS collector for all 5 t=0 workstation signals
│   ├── keystore.py                # AES-256-GCM OS Keychain / Apple Silicon SEP-aware signing key custody
│   └── agent.py                   # Standalone workstation agent (binary CKWB, ML-DSA-65, keystore, daemon)
├── adapters/
│   ├── entra-id-eam/              # Microsoft Entra ID External Authentication Method (EAM) pilot kit
│   ├── keycloak-spi/              # Keycloak OIDC Identity Broker import config for research enclaves
│   └── redcap-oidc/               # Generic OIDC / REDCap / JupyterHub 3-variable drop-in config
├── docker-compose.split.yml       # Two-container Zero-Trust split (zero-key cloud-eval + idp-broker)
├── Dockerfile                     # Multi-stage Linux container (builds OpenFHE v1.6.1 + runs all 15 C++ tests)
├── TESTING_TUTORIAL.md            # Complete step-by-step testing & integration tutorial
├── PROTOCOL.md                    # Full technical protocol specification
└── LICENSE                        # MIT + BSD-2-Clause third-party notice
```

---

## Quick Start (Full Walkthrough in [TESTING_TUTORIAL.md](TESTING_TUTORIAL.md))

### 1. Docker All-in-One (Zero Host Dependencies)
```bash
docker build -t ckks-hal-sso .
docker run --rm -p 8080:8080 -e CKKS_HAL_ENFORCEMENT_MODE=shadow ckks-hal-sso
```
Open http://127.0.0.1:8080 (workbench), `/overview` (simplified guide), or `/.well-known/openid-configuration` (OIDC discovery).

### 2. True 3-Process Zero-Trust Wire Split (Workstation Agent ↔ Zero-Key Cloud ↔ OIDC IdP)
```bash
# Launch zero-key cloud evaluator (:8081) + OIDC IdP broker (:8080)
docker compose -f docker-compose.split.yml up --build -d

# Inspect the 5 real local workstation signals collected from your OS at t = 0
python client_agent/agent.py collect

# Run the standalone workstation agent with NIST FIPS 204 ML-DSA-65 + binary CKWB + OS Keychain vault
python client_agent/agent.py demo --live-signals --sig-alg ML-DSA-65 --wire-format binary --use-keystore \
  --cloud-url http://127.0.0.1:8081 \
  --idp-url http://127.0.0.1:8080
```

### 3. Native C++ (`15/15`) & Python (`22/22`) Tests
```bash
cmake -S engine -B engine/build -G Ninja -DCMAKE_BUILD_TYPE=Release -DCMAKE_PREFIX_PATH=/path/to/openfhe-install
cmake --build engine/build
./engine/build/ckks_hal_test

cd webapp && ../.venv/bin/pytest -v test_webapp.py
```

---

## Cloud Run Deployment

Set your own GCP project and region via environment variables (no institutional IDs are stored in this repository):

```bash
export GCP_PROJECT="your-gcp-project-id"
export GCP_REGION="us-central1"
./deploy_cloud_run.sh
```

---

## Security Disclaimer

This repository is a research prototype demonstrating verifiable post-quantum encrypted Zero-Trust SSO. Before production clinical deployment, organizations should pair the workstation agent with hardware-backed key storage (FIDO2/TPM/PIV), complete independent cryptographic and side-channel audits, and follow institutional post-quantum migration timelines for outer OAuth `ES256` and `P-256` primitives (`ML-DSA-65`, `SLH-DSA`, and post-quantum OPRF).
