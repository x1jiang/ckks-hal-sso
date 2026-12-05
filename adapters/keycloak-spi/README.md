# Keycloak Identity Broker Adapter (Academic Research Enclaves)

Academic health centers commonly run **Keycloak** or **Shibboleth** in front of biomedical research enclaves (OMOP/i2b2, JupyterHub, REDCap, clinical AI workbenches). This adapter imports `CKKS-HAL-SSO` as an OIDC Identity Provider with PKCE `S256` and JWKS signature verification.

## Quick Import

1. Open Keycloak Admin Console -> **Identity Providers** -> **OpenID Connect v1.0**.
2. Paste `https://your-ckks-hal-sso-host/.well-known/openid-configuration` into **Discovery endpoint** (or import `keycloak_oidc_idp_import.json`).
3. Set **Client ID** to `keycloak-broker` and verify **PKCE Method = S256**.
4. Add an **Attribute Importer Mapper** for `clinical_risk_cleared` and `hipaa_164_312_d` so downstream research apps can require `clinical_risk_cleared == true` without ever receiving raw workstation telemetry.
5. For a safe parallel rollout, leave `CKKS_HAL_ENFORCEMENT_MODE=shadow` during initial calibration, then switch to `enforce` via `POST /api/oidc/config`.
