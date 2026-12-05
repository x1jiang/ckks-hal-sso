# CKKS-HAL-SSO

**Verifiable, 128-Bit Post-Quantum Encrypted Zero-Trust Healthcare Single Sign-On**

[![Live Demo](https://img.shields.io/badge/Live%20Demo-ckkssso.cloud.run-0d7a5f)](https://ckkssso.cloud.run/)
[![Simplified Explanation](https://img.shields.io/badge/Simplified%20Guide-%2Foverview-0f172a)](https://ckkssso.cloud.run/overview)
[![License: MIT / BSD-2-Clause](https://img.shields.io/badge/License-MIT%20%2F%20BSD--2--Clause-blue.svg)](LICENSE)

`CKKS-HAL-SSO` is an end-to-end C++20 / Python prototype of verifiable, post-quantum encrypted Zero-Trust Single Sign-On designed for hospital and academic health center workflows. It evaluates continuous 8-signal clinical login risk on an untrusted cloud without exposing plaintext clinician behavior, and mathematically verifies every polynomial component of the returned ciphertext **before** decryption is ever invoked.

- **Live interactive workbench:** [https://ckkssso.cloud.run/](https://ckkssso.cloud.run/)
- **Visual simplified explanation:** [https://ckkssso.cloud.run/overview](https://ckkssso.cloud.run/overview)
- **Full protocol specification:** [PROTOCOL.md](PROTOCOL.md)

---

## Core Architecture

| Layer | Implementation | Security / Privacy Guarantee |
|---|---|---|
| **Encrypted Risk Engine** | OpenFHE v1.6.1 `CKKSRNS` (`FIXEDMANUAL`, `UNIFORM_TERNARY`, $N=16{,}384$, $\log_2 Q = 110 \le 411$) | $\ge 128$-bit post-quantum RLWE confidentiality (301-bit quantum headroom); zero plaintext signals or scores at the cloud |
| **Verify-Before-Decrypt Gate** | Hardened HAL `CF13` (`engine/hal_cf13.hpp`, $t=3$ parallel RNS keys, `HMAC-SHA256` + `AES-256-CTR`, constant-time verify) | Checks all **294,912** polynomial-coefficient MAC equations (`16,384 slots × 2 limbs × 3 keys × 3 degree-2 polys (c₀, c₁, c₂)`) with forgery bound $\le 2^{-147}$; blocks 1-bit tampering on `c₀`, `c₁`, or `c₂`, forged `Risk = 0.00`, replay, and `IND-CPA^D` key probing (`0/100` adversarial decrypts) |
| **Sender-Constrained Tokens** | OAuth 2.1 + PKCE `S256` + RFC 9449 `ES256` DPoP (`webapp/sso_protocol.py`) | Fail-closed `jkt`/`ath`/single-use `jti` check blocks stolen bearer tokens in `0.0 ms` before FHE runs |
| **Portal-Blind Federation** | Oblivious NIST P-256 UPPRESSO (`P_blind = r · H(rp_id)`, `Q_blind = k_uid · P_blind`) + RFC 9901 SD-JWT | IdP never receives plaintext `rp_id`; deterministic unlinkable `sub_pair` per portal (`4/4` unlinkable); portal receives only `{clinical_risk_cleared: true}` |

### Key Cryptographic & System Design Choices

- **Non-Biometric Clinical Context (8 Signals):** Scores `ward_wifi`, `shift_schedule`, `device_posture`, `badge_proximity`, `chart_velocity`, `geo_campus`, `time_window`, and `session_hygiene` scaled by $1/\sqrt{8}$ (no immutable biometrics).
- **Roaming Clinical Workstations:** Encrypted baselines (`ct_base`) are stored centrally in the cloud risk store while clinicians carry compact keys on a smartcard/passkey, avoiding per-workstation baseline replication.
- **Exact Degree-2 Evaluation (Mode A):** Uses `EvalSub` + `EvalMultNoRelin` (no relinearization or rotation key-switching) so HAL `CF13` operates directly over exact OpenFHE `DCRTPoly` RNS-NTT limbs. The workstation decrypts the 8 verified slots locally and sums them (`error < 5 × 10⁻⁷`).
- **Post-Quantum Migration Scope:** The CKKS evaluation core (128-bit PQ) and HAL `CF13` integrity gate (147-bit PQ, non-lattice finite-field + symmetric PRF) are post-quantum today. Outer OAuth `ES256` DPoP/SD-JWT signatures and `P-256` oblivious UPPRESSO blinding are standard classical ECC components queued for `ML-DSA-65` (FIPS 204), `SLH-DSA` (FIPS 205), and post-quantum OPRF upgrades.

---

## Verified Performance & Security Benchmarks

- **Local Post-Quantum (`n = 50`, Apple Silicon M-series):** `37.45 ± 1.61 ms` native C++ (`38.10 ± 1.64 ms` end-to-end API, `p95 = 39.48 ms`).
- **Cloud Run Post-Quantum (`n = 5`, 2 vCPU):** `41.43 ± 1.66 ms` (`4.66 ms` encrypt+auth, `16.05 ms` blind cloud eval, `13.54 ms` HAL verify, `4.98 ms` decrypt).
- **Numerical Fidelity:** `< 5 × 10⁻⁷` absolute error against plaintext `squared_diff` and `dot_product`.
- **Adversarial Defense:** `100 / 100` attacks blocked with `0 / 100` calls to `OpenFHE::Decrypt` across `bitflip_c0`, `bitflip_c1`, `bitflip_c2`, `forge_score_zero`, `replay_session`, `tamper_tag`, and `forged_dpop`.

---

## Repository Layout

```text
ckks_hal_sso/
├── engine/
│   ├── hal_cf13.hpp           # Hardened HAL CF13 (CSPRNG, HMAC-SHA256/AES-256-CTR, CT verify across c0,c1,c2)
│   ├── ckks_hal_engine.cpp    # OpenFHE v1.6.1 CKKSRNS + HAL C-ABI shared library
│   ├── ckks_hal_test.cpp      # 11 C++ cryptographic & adversarial security unit tests
│   └── CMakeLists.txt         # Build configuration for libckks_hal + ckks_hal_test
├── webapp/
│   ├── app.py                 # FastAPI backend + HSTS/security middleware
│   ├── sso_protocol.py        # OAuth 2.1, PKCE S256, RFC 9449 DPoP, Oblivious P-256 UPPRESSO, SD-JWT
│   ├── test_webapp.py         # 13 end-to-end API, tamper (c0/c1/c2), DPoP, and oblivious UPPRESSO tests
│   ├── bench_sso.py           # Quick latency benchmark script
│   ├── bench_jamia_paper.py   # Reproducible benchmark & adversarial evaluation suite
│   ├── requirements.txt       # Python dependencies
│   └── static/                # Interactive workbench (index.html) and simplified guide (overview.html)
├── Dockerfile                 # Multi-stage Linux container (builds OpenFHE v1.6.1 + libckks_hal + runs tests)
├── Dockerfile.fast            # Incremental webapp-only rebuild template
├── cloudbuild.fast.yaml       # Parameterized Cloud Build config for fast webapp updates
├── deploy_cloud_run.sh        # Parameterized Cloud Run deployment script (env vars)
├── PROTOCOL.md                # Full technical protocol specification
└── LICENSE                    # MIT + BSD-2-Clause third-party notice
```

---

## Quick Start

### Option 1: Docker (Recommended — Zero Host Dependencies)

The multi-stage `Dockerfile` builds OpenFHE v1.6.1, compiles `libckks_hal.so`, runs all 11 C++ security tests during build, and launches the interactive FastAPI workbench on port `8080`:

```bash
docker build -t ckks-hal-sso .
docker run --rm -p 8080:8080 ckks-hal-sso
```

Then open [http://127.0.0.1:8080](http://127.0.0.1:8080) (and `/overview` for the visual simplified explanation).

### Option 2: Native macOS / Linux Build

1. **Build OpenFHE v1.6.1** (or install system-wide via CMake) and point `CMAKE_PREFIX_PATH` to its install prefix.
2. **Compile the C++ Engine & Run All 11 Security Tests:**

```bash
cmake -S engine -B engine/build -G Ninja \
  -DCMAKE_BUILD_TYPE=Release \
  -DCMAKE_PREFIX_PATH=/path/to/openfhe-install
cmake --build engine/build
./engine/build/ckks_hal_test
```

3. **Run Python Integration Tests (13 Tests) & Start the Workbench:**

```bash
python3 -m venv .venv
.venv/bin/pip install -r webapp/requirements.txt pytest httpx
cd webapp
../.venv/bin/pytest -v test_webapp.py
../.venv/bin/uvicorn app:app --host 127.0.0.1 --port 8777
```

Open `http://127.0.0.1:8777`.

### Reproducing Paper Benchmarks

```bash
cd webapp
../.venv/bin/python bench_jamia_paper.py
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

This repository is a research prototype demonstrating verifiable post-quantum encrypted Zero-Trust SSO. Before production clinical deployment, organizations should pair the workstation client with hardware-backed key storage (FIDO2/TPM/PIV), complete independent side-channel and cryptographic audits, and follow institutional post-quantum migration timelines for outer OAuth `ES256` and `P-256` primitives.
