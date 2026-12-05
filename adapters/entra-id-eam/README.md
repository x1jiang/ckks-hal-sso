# Microsoft Entra ID External Authentication Method (EAM) Adapter

Run **CKKS-HAL-SSO** alongside an existing institutional Microsoft Entra ID (Azure AD) SSO deployment with **zero changes to existing hospital applications** (EHR, Outlook, Workday, REDCap).

## Architecture

1. **Primary Login stays on Entra ID:** Clinicians sign in with their existing institutional credentials / passkey.
2. **Conditional Access triggers CKKS-HAL-SSO EAM:** For scoped pilot apps or high-risk actions (e.g., research enclave or EPCS step-up), Entra ID invokes `CKKS-HAL-SSO` via standard OIDC (`/.well-known/openid-configuration`).
3. **Zero-Lockout Rollout via Shadow Mode:** Start with `CKKS_HAL_ENFORCEMENT_MODE=shadow` for 30 days. `CKKS-HAL-SSO` evaluates encrypted workstation risk, runs all `294,912` HAL `CF13` checks before decryption, and logs `shadow_would_block` telemetry to `GET /api/oidc/shadow-log` without locking out clinicians.
4. **Instant Rollback:** Toggling the Conditional Access policy off reverts immediately to standard institutional MFA.

## Setup Steps (5 Minutes)

1. Deploy `CKKS-HAL-SSO` (or point a test tenant at `https://ckkssso.cloud.run/`):
   ```bash
   export CKKS_HAL_ENFORCEMENT_MODE=shadow
   export CKKS_HAL_ISSUER_URL=https://your-ckks-hal-sso-host
   ```
2. In **Microsoft Entra admin center** -> **Protection** -> **Authentication methods** -> **External Authentication Methods (Preview / GA)**:
   - **Name:** `CKKS-HAL-SSO (PQ Risk Gate)`
   - **Client ID:** `entra-eam-pilot`
   - **Discovery Endpoint:** `https://your-ckks-hal-sso-host/.well-known/openid-configuration`
   - **App ID:** Create a standard multi-tenant/single-tenant Entra App Registration for the EAM provider and paste its Application (client) ID.
3. Scope the EAM to a small **Pilot Security Group** under **Conditional Access** -> **Grant** -> **Require multifactor authentication** (or custom authentication strength).
4. Monitor real latency and false-positive drift via:
   ```bash
   curl -s https://your-ckks-hal-sso-host/api/oidc/shadow-log | jq .summary
   ```
5. Switch from Shadow Mode to Enforcement when ready:
   ```bash
   curl -X POST https://your-ckks-hal-sso-host/api/oidc/config \
     -H "Content-Type: application/json" \
     -d '{"enforcement_mode":"enforce"}'
   ```
