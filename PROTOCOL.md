# Healthcare CKKS-HAL-SSO Protocol Specification (v1.4)

## 1. Clinical Motivation & Roaming Workstation Architecture

Academic health centers and hospital systems operate interconnected clinical and research portals (**Clinical EHR & Chart Portals**, **Controlled-Substance Ordering (EPCS)**, **REDCap & OMOP Research Cohorts**, and **Faculty & Institutional Operations Portals**) under enterprise single sign-on (SSO). Continuous Zero-Trust Adaptive SSO evaluates every login at `t = 0` against five policy-weighted, locally collectible non-biometric workstation signals (ward Wi-Fi/VLAN, managed MDM & disk encryption, MFA assurance/freshness, clinical hours, and hardware key/TLS health), avoiding pre-login dependencies on EHR or external roster APIs.

In a hospital where clinicians roam across shared bedside terminals, workstations on wheels, and clinic rooms, storing long-term baselines on every endpoint is operationally impractical. Conversely, delegating continuous risk scoring to an external cloud IAM/UEBA vendor creates **three severe healthcare risks**:

1. **Clinician & Operational Surveillance Risk:** Sending plaintext ward subnets, MDM compliance telemetry, MFA recency, and shift hours to a third-party cloud vendor exposes hospital staffing patterns, clinical workflow metadata, and potential insider/HIPAA exposure surfaces.
2. **Compromised Risk Engine Forgery (EPCS / Bulk ePHI Breach):** If an attacker compromises the cloud risk evaluator, they can return a forged `risk = 0.00` score for a stolen credential, silently bypassing step-up MFA for controlled-substance prescribing or bulk EHR chart extraction, or corrupt/replay encrypted evaluations.
3. **Cross-Portal Tracking & Credential Replay:** Standard OIDC lets the identity provider (IdP) observe every portal a clinician or researcher opens, and lets relying parties correlate activity across clinical and institutional applications via a shared `sub`.

**Healthcare CKKS-HAL-SSO** addresses all three with post-quantum encrypted evaluation and algebraic integrity verification:

- **OpenFHE v1.6.1 `CKKSRNS` (BSD-2-Clause):** Evaluates encrypted 5-signal policy-weighted clinical context risk scoring (`squared_diff` risk deviation or `dot_product` weighted trust) at $\ge 128$-bit quantum security ($N = 16384$, $\log_2 Q = 110 \le 411$). The clinician's encrypted baseline `ct_base` is stored centrally in the cloud risk store, while the clinician's smartcard or hardware passkey holds only compact cryptographic keys.
- **Hardened HAL `CF13` (MIT):** Verifies the algebraic integrity of **all three degree-2 ciphertext polynomials `(c0, c1, c2)`** across `16,384 slots × 2 RNS limbs × 3 parallel keys × 3 polynomials = 294,912` polynomial-coefficient MAC checks (`147`-bit algebraic forgery soundness $\le 2^{-147}$, backed by a 256-bit `HMAC-SHA256`/`AES-256-CTR` PRF giving `128`-bit post-quantum security overall) **before** `OpenFHE::Decrypt` is ever invoked.
- **OAuth 2.1 + FAPI 2.0 + Dual-Stack RFC 9449 DPoP (`ES256` & NIST FIPS 204 `ML-DSA-65`) + Oblivious P-256 UPPRESSO + SD-JWT (RFC 9901):** Binds every request to the workstation's `ES256` or post-quantum `ML-DSA-65` DPoP key (sealed locally under `AES-256-GCM` OS Keychain custody via `client_agent/keystore.py`), blinds the target portal from the IdP using NIST P-256 oblivious scalar multiplication (`P_blind = r · H(rp_id)` so the IdP never receives plaintext `rp_id`), derives unlinkable deterministic pairwise subjects (`sub_pair = unblind(k_uid · P_blind)`), and discloses only `{"clinical_risk_cleared": true}` to the portal. Compact binary `CKWB` v1 framing (`/api/cloud/enroll-bin`, `/api/cloud/eval-bin`) eliminates Base64 JSON bloat (`7.60 MB` vs. `10.14 MB`, `-25.0%`).

### Trust Boundary & Architectural Scope

- **Active Defense Against Malicious Cloud + Honest-but-Curious IdP:** The cloud risk engine is modeled as actively malicious (arbitrary ciphertext modification, forged zero-risk scores, cross-session replay, tag tampering). Hardened HAL `CF13` protects the **integrity of CKKS evaluation** against this malicious evaluator before decryption runs. The IdP is modeled as honest-but-curious (cannot read `x`, `b`, risk score, or plaintext `rp_id`).
- **$\mathrm{IND\text{-}CPA}^D$ Decryption-Output Visibility (Separate from HAL Integrity):** Sharing raw approximate CKKS decryption outputs with another party can leak information about `sk_CKKS` even when evaluated ciphertexts pass HAL verification. Accordingly, raw approximate decryption in `CKKS-HAL-SSO` is restricted solely to the secret-key holder (the clinician's workstation): the cloud receives zero decryption feedback, and relying parties receive only a coarse 1-bit SD-JWT claim (`clinical_risk_cleared: true`). Any extension that releases approximate decrypted outputs to an external party must apply appropriately calibrated flooding noise prior to release.
- **Hardware-Attested Workstation Client & Wire Metadata Pinning:** The clinician's managed workstation holds `sk_CKKS` and `sk_HAL`, pins wire decoding metadata (`noise_deg`, `level`, `slots`, `scaling_factor`) strictly to the local trusted OpenFHE template in `deserialize_ct()` before verification/decryption (blocking spoofed-scale attacks), enforces `HAL.Verify` locally across all `294,912` polynomial-coefficient checks, decrypts the verified ciphertext, and asserts the threshold check alongside a DPoP-bound workstation attestation JWT. In the open-source prototype, verifying the self-contained ES256 JWK proves possession of the software-generated key and binds the authorization code to the DPoP key, whereas hardware-backed approved-device posture and clinician identity binding remain production deployment assumptions (via MDM/TPM/FIDO2 CA-chained attestation). Protecting against a fully compromised (malicious) client workstation that lies about its own local decryption is an orthogonal extension requiring a hospital-hosted confidential policy enclave or 2-party threshold CKKS decryption.
- **Five-Slot Weighted Post-Decryption Aggregation (Mode A):** To eliminate rotation key-switching noise and preserve exact algebraic compatibility with degree-2 HAL `CF13`, the workstation scales slot $i$ by $\sqrt{w_i}$ before encryption, the cloud performs elementwise $w_i (x_i - b_i)^2$ (or $w_i x_i b_i$) across slots `0..4`, and the workstation decrypts all 5 verified slots and sums them locally. This is compatible with clinician-owned baselines; if an institution requires keeping baseline weights secret from the workstation itself, an inner-product rotation-and-sum or threshold-decryption variant should be used.

---

## 2. Five Locally Collectible Workstation Signals & Policy Weighting (`t = 0`)

Each enrolled clinician or faculty member stores an encrypted normal-shift baseline $\mathbf{b} \in [0, 1]^5$ in the cloud IAM store (never in plaintext). At login time (`t = 0`, before any EHR or roster server is contacted), the workstation OS collector (`client_agent/collectors.py`) probes the live vector $\mathbf{x} \in [0, 1]^5$:

| Index | Signal Key | Weight $w_i$ | Local OS Source (`t = 0`) | Normal Shift (`~95%`) | Stolen Account (`~15%`) |
|---|---|---:|---|---|---|
| 0 | `ward_wifi` | `0.18` | OS network stack (VLAN / clinical CIDR) | Verified clinical VLAN | Unknown external IP |
| 1 | `device_posture` | `0.26` | Local MDM profile, disk encryption, OS integrity | Managed workstation | Unmanaged personal host |
| 2 | `mfa_freshness` | `0.20` | Passkey/FIDO2, Push, PIV/Badge, or SMS/TOTP recency | Fresh strong MFA | Expired / no recent MFA |
| 3 | `time_window` | `0.12` | Local NTP clock vs. enrolled shift window | Normal care window | Off-hours (3 AM) |
| 4 | `session_hygiene` | `0.24` | Local TPM/DPoP key & clean proxy state | Hardware-bound DPoP | Suspicious proxy |

Both $\mathbf{b}$ and $\mathbf{x}$ are scaled per slot by $\sqrt{w_i}$ ($\sum_{i=0}^{4} w_i = 1$) prior to CKKS encoding so that:
- **Risk Deviation (`squared_diff`):** $\text{Risk}(\mathbf{x}, \mathbf{b}) = \sum_{i=0}^{4} w_i (x_i - b_i)^2 \in [0, 1]$ (silent SSO when $\le 0.15$ for EHR or $\le 0.10$ for EPCS; exceeding the threshold triggers step-up MFA rather than permanent lockout).
- **Weighted Trust (`dot_product`):** $\text{Trust}(\mathbf{x}, \mathbf{b}) = \sum_{i=0}^{4} w_i x_i b_i \in [0, 1]$ (silent SSO when $\ge 0.70$).

Policy weighting prevents single-signal workflow false lockouts (an unscheduled night shift alone yields `0.0768 <= 0.10`; an SMS OTP fallback alone yields `0.0274 <= 0.15`) while ensuring critical device failures trigger step-up MFA immediately (unmanaged MDM alone yields `0.2497 > 0.15`; missing hardware key alone yields `0.2258 > 0.15`).

---

## 3. Five-Step Execution & Oblivious UPPRESSO Flow

1. **Step 1: Encrypt Context on Roaming Clinical Workstation:**
   - Workstation collects the 5 live local OS signals, scales slot $i$ by $\sqrt{w_i}$, encrypts into a 128-bit OpenFHE `CKKSRNS` ciphertext (`FIXEDMANUAL`), and computes a hardened HAL `CF13` tag bound to the session dataset ID $D_{\text{session}}$.
2. **Step 2: Privacy-Preserving SSO Token (OAuth 2.1 + DPoP + Oblivious P-256 UPPRESSO):**
   - PKCE `S256` and sender-constrained RFC 9449 `ES256` DPoP (`jkt`, `ath`, `htm`, `htu`, single-use `jti`) are verified fail-closed before touching OpenFHE.
   - **Oblivious P-256 UPPRESSO vs. Drop-In Standard OIDC:** In the oblivious UPPRESSO protocol (`/oauth2/uppresso/blind-eval` and standalone flow), the client hashes the target relying party onto NIST P-256 ($G_{\mathrm{RP}} = \mathrm{HashToP256}(\mathrm{rp\_id})$), samples fresh random scalar $r \in \mathbb{Z}_n^*$, and transmits **only** the blinded point $P_{\mathrm{blind}} = r \cdot G_{\mathrm{RP}}$ (`PID_RP`) to the IdP, which computes $Q_{\mathrm{blind}} = k_{\mathrm{uid}} \cdot P_{\mathrm{blind}}$ (`sub_blind`) without observing plaintext `rp_id`. The client unblinds $Q_{\mathrm{unblind}} = r^{-1} \cdot Q_{\mathrm{blind}} = k_{\mathrm{uid}} \cdot G_{\mathrm{RP}}$ to recover a deterministic, portal-specific `sub_pair`, and opens `(rp_id, r)` directly to the Relying Party (`r · H(rp_id) == PID_RP`). In drop-in standard OIDC authorization mode (`/oauth2/authorize`) for unmodified enterprise RPs, OIDC Core requires presenting registered `client_id` and `redirect_uri` to the IdP and validating `aud == client_id` on the ID token (with `uppresso_pid_rp` carried as an additional claim); portals still receive unlinkable pairwise subjects and minimal-disclosure RFC 9901 SD-JWTs, while full IdP-blindness requires the oblivious UPPRESSO flow without standard redirect registration.
   - Session binding: $D_{\text{session}} = \text{SHA-256}(\text{"CKKS-HAL-SSO-v1|SESSION|"} \parallel \text{tenant} \parallel \text{sub\_blind} \parallel \text{jti} \parallel \text{circuit\_hash})$.
3. **Step 3: Blind Cloud Risk Scoring:**
   - The untrusted cloud risk engine runs `EvalSub` + `EvalMultNoRelin` (or `EvalMultNoRelin`) on degree-1 RNS ciphertexts to produce a degree-2 ciphertext `(c0, c1, c2)` plus its homomorphically evaluated HAL `CF13` proof, seeing only pseudorandom RNS polynomials.
4. **Step 4: Constant-Time HAL Verify-Before-Decrypt Gate:**
   - The workstation verifies all `16,384 × 2 × 3 × 3 = 294,912` polynomial-coefficient MAC checks across `(c0, c1, c2)` against $D_{\text{session}}$ in constant time. Any 1-bit flip in `c0`, `c1`, or `c2`, forged `risk = 0.00`, cross-session replay, or tag tamper aborts immediately with `decrypt_invoked = false`.
5. **Step 5: Decrypt Verified Slots, Sum Locally & Unlock Portal:**
   - Only after `HAL.Verify == true` does `OpenFHE::Decrypt` run (CKKS error $< 5 \times 10^{-7}$). The workstation sums the 5 weighted verified slots locally; if within policy threshold, it presents the minimal-disclosure RFC 9901 SD-JWT (`clinical_risk_cleared: true`, HIPAA `45 CFR 164.312(d)`) and UPPRESSO opening `(rp_id, r)` to the target portal (otherwise triggering step-up MFA).

---

## 4. Compliance & Parameter Summary

| Control | Active Implementation | Standard / Regulatory Mapping |
|---|---|---|
| RLWE Security | OpenFHE v1.6.1 `CKKSRNS`, $N=16384$, $\log_2 Q = 110$ (`UNIFORM_TERNARY`) | HomomorphicEncryption.org 128-bit Quantum ($\le 411$ bits; 301-bit margin) |
| Ciphertext Integrity | Hardened HAL `CF13` ($t=3$ parallel RNS keys, `294,912` checks across `(c0,c1,c2)`, $147$-bit algebraic soundness / $128$-bit PQ PRF) | Verify-Before-Decrypt (protects CKKS evaluation integrity against malicious cloud; raw decryption outputs stay local to sk holder, with calibrated noise flooding required if ever shared externally) |
| Token Binding & PQ Outer Sigs | OAuth 2.1 + PKCE `S256` + Dual-Stack RFC 9449 DPoP (`ES256` + NIST FIPS 204 `ML-DSA-65`) + OS Keychain `AES-256-GCM` custody | FAPI 2.0 / NIST SP 800-63B + NIST FIPS 204 post-quantum outer tokens (`SLH-DSA` & PQ-OPRF scoped for root certs & UPPRESSO) |
| Healthcare Privacy | Encrypted clinical context + Oblivious P-256 UPPRESSO `PID_RP` + SD-JWT | HIPAA `45 CFR 164.312(d)`, DEA EPCS step-up governance, zero staff surveillance |

---

## 5. Structured RLWE Resilience & Unstructured Plain-LWE Fallback

1. **Nov 30, 2026 Structured-Lattice Assessment ([CIRG Statement #1](https://cirg.org/statements/1/)):** Ciphertext confidentiality in `CKKS-HAL-SSO` rests on structured RLWE over $\mathbb{Z}_Q[X]/(X^N + 1)$ (`N = 16,384`, `log_2 Q = 110 <= 411`, dense `UNIFORM_TERNARY` secrets). Anthropic's November 30, 2026 Lean-4-formalized quantum algorithms ([`anthropics/formal-math/tree/main/lattices`](https://github.com/anthropics/formal-math/tree/main/lattices)) introduce an asymptotic quasi-polynomial quantum speedup on certain structured module/cyclotomic lattices, but CIRG verified that they provide **zero classical speedup**, **zero quantum speedup on unstructured plain LWE**, and incur a strictly galactic quantum cost (`> 2^1000` operations) on deployed parameter sets.
2. **Non-Lattice Integrity Separation:** Hardened HAL `CF13` (`t = 3`, `294,912` constant-time checks across `(c0, c1, c2)`) derives its `147`-bit algebraic forgery bound from finite-field polynomial identity testing and its `128`-bit PQ PRF security from `AES-256-CTR` / `HMAC-SHA256`, completely independent of RLWE, MLWE, RSA, or ECC hardness.
3. **Depth-1 Unstructured Plain-LWE Crypto-Agility Fallback:** Should structured-ring hardness ever face practical quantum erosion, the depth-1 quadratic structure of `CKKS-HAL-SSO` allows replacing the RLWE confidentiality layer with **unstructured plain LWE** (Regev/BV11 over $\mathbb{Z}_q^{n+1}$, $n \approx 1024\text{–}2048$): the workstation encrypts each of the 5 weighted signals as an LWE vector $c_i \in \mathbb{Z}_q^{n+1}$, and the cloud sums the five outer products into a single degree-2 tensor ciphertext $C_{\mathrm{out}} = \sum_{i=0}^{4} (c_i - b_i) \otimes (c_i - b_i) \in \mathbb{Z}_q^{(n+1)\times(n+1)}$ without relinearization (8 to 25 MB). Because the tensor sum is bilinear over $\mathbb{Z}_q$, Hardened HAL `CF13` degree-2 MAC verification carries over directly with zero ideal-lattice assumptions.
