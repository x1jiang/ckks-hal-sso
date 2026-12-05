# CKKS-HAL-SSO

**Verifiable, 128-Bit Post-Quantum Encrypted Zero-Trust Healthcare Single Sign-On**

[![Live Demo](https://img.shields.io/badge/Live%20Demo-ckkssso.cloud.run-0d7a5f)](https://ckkssso.cloud.run/)
[![Simplified Explanation](https://img.shields.io/badge/Simplified%20Guide-%2Foverview-0f172a)](https://ckkssso.cloud.run/overview)
[![Testing Tutorial](https://img.shields.io/badge/Step--by--Step-Testing%20Tutorial-2563eb)](TESTING_TUTORIAL.md)
[![License: MIT / BSD-2-Clause](https://img.shields.io/badge/License-MIT%20%2F%20BSD--2--Clause-blue.svg)](LICENSE)

`CKKS-HAL-SSO` is an end-to-end C++17/20 and Python implementation of verifiable, post-quantum encrypted Zero-Trust Single Sign-On designed for hospital and academic health center workflows. It scores continuous 8-signal clinical workstation risk on an untrusted cloud without exposing plaintext clinician telemetry, verifies every polynomial component `(c₀, c₁, c₂)` of the returned ciphertext **before** decryption is ever invoked, and drops directly into existing enterprise SSO ecosystems via standard **OAuth 2.1 / OIDC**, **Shadow Mode**, and a **physically separated workstation-to-cloud wire split**.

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
| **Drop-In OIDC & Shadow Mode** | `webapp/oidc_provider.py` (`/.well-known/openid-configuration`, `/oauth2/authorize`, `/oauth2/token`, `/oauth2/jwks.json`, `/oauth2/userinfo`) + `adapters/` | Connects directly to **Microsoft Entra ID EAM**, **Keycloak**, or **REDCap/JupyterHub** with zero app changes; **Shadow Mode** (`CKKS_HAL_ENFORCEMENT_MODE=shadow`) logs risk drift for 30-day pilots without clinician lockouts while still blocking active HAL tampering before decryption |
| **True Client–Cloud Wire Split** | `client_agent/agent.py` + `webapp/cloud_eval_app.py` + `docker-compose.split.yml` | Keeps `sk_CKKS`, `sk_HAL`, DPoP key, and P-256 blinding scalar `r` strictly in the workstation process; stateless cloud evaluator holds **zero secret keys** (`cloud_holds_secret_keys: false`) |
| **Portal-Blind Federation** | Oblivious NIST P-256 UPPRESSO (`P_blind = r · H(rp_id)`, `Q_blind = k_uid · P_blind`) + RFC 9449 DPoP + RFC 9901 SD-JWT | IdP never receives plaintext `rp_id`; deterministic unlinkable `sub_pair` per portal (`4/4` unlinkable); portal receives only `{clinical_risk_cleared: true}` |

---

## Verified Benchmarks

- **Local Post-Quantum (`n = 50`, Apple Silicon M-series):** `37.45 ± 1.61 ms` native C++ (`38.10 ± 1.64 ms` single-host API, `p95 = 39.48 ms`).
- **Cloud Run Post-Quantum (`n = 5`, 2 vCPU):** `41.43 ± 1.66 ms` (`5.95 ms` encrypt, `5.40 ms` HAL auth, `9.58 ms` blind cloud eval, `13.54 ms` HAL verify, `6.96 ms` decrypt).
- **3-Process OS-Isolated Wire Split (Workstation Agent ↔ Zero-Key Cloud ↔ OIDC IdP over HTTP):** `~37.3 ms` crypto compute / `~132 ms` full end-to-end HTTP including Base64 RNS serialization (`2.00 MiB` upload, `5.25 MiB` download) + OIDC PKCE + DPoP + JWKS verification.
- **Numerical Fidelity:** `< 5 × 10⁻⁷` absolute error against plaintext `squared_diff` and `dot_product`.
- **Adversarial Defense:** `100 / 100` attacks blocked with `0 / 100` calls to `OpenFHE::Decrypt` across `bitflip_c0`, `bitflip_c1`, `bitflip_c2`, `forge_score_zero`, `replay_session`, `tamper_tag`, and `forged_dpop`.

---

## Repository Layout

```text
ckks_hal_sso/
├── engine/
│   ├── hal_cf13.hpp               # Hardened HAL CF13 (CSPRNG, HMAC-SHA256/AES-256-CTR, CT verify across c0,c1,c2)
│   ├── ckks_hal_engine.cpp        # OpenFHE v1.6.1 CKKSRNS + HAL C-ABI + compact RNS-NTT binary wire codec
│   ├── ckks_hal_test.cpp          # 14 C++ cryptographic, adversarial, and wire-split unit tests
│   └── CMakeLists.txt             # Build configuration for libckks_hal + ckks_hal_test
├── webapp/
│   ├── app.py                     # FastAPI workbench + OIDC Provider + HSTS/security middleware
│   ├── oidc_provider.py           # OAuth 2.1/OIDC Discovery, JWKS, PKCE S256, DPoP, Shadow Mode, /api/cloud/*
│   ├── cloud_eval_app.py          # Standalone zero-key blind cloud evaluator (ZERO secret keys in RAM)
│   ├── sso_protocol.py            # OAuth 2.1, PKCE S256, RFC 9449 DPoP, Oblivious P-256 UPPRESSO, SD-JWT
│   ├── test_webapp.py             # 16 end-to-end API, tamper (c0/c1/c2), OIDC, Shadow Mode & wire-split tests
│   ├── bench_jamia_paper.py       # Reproducible benchmark & adversarial evaluation suite
│   └── static/                    # Interactive workbench (index.html) and simplified guide (overview.html)
├── client_agent/
│   └── agent.py                   # Standalone workstation agent (CLI + localhost daemon; keeps all keys local)
├── adapters/
│   ├── entra-id-eam/              # Microsoft Entra ID External Authentication Method (EAM) pilot kit
│   ├── keycloak-spi/              # Keycloak OIDC Identity Broker import config for research enclaves
│   └── redcap-oidc/               # Generic OIDC / REDCap / JupyterHub 3-variable drop-in config
├── docker-compose.split.yml       # Two-container Zero-Trust split (zero-key cloud-eval + idp-broker)
├── Dockerfile                     # Multi-stage Linux container (builds OpenFHE v1.6.1 + runs all 13 C++ tests)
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

# Run the standalone workstation agent (sk_CKKS and sk_HAL never leave your machine)
python client_agent/agent.py demo \
  --cloud-url http://127.0.0.1:8081 \
  --idp-url http://127.0.0.1:8080
```

### 3. Native C++ (`14/14`) & Python (`16/16`) Tests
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
