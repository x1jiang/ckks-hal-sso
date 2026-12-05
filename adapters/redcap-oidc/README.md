# Generic OIDC / REDCap / JupyterHub Drop-In Adapter

Any web application with standard OpenID Connect support (REDCap OIDC module, JupyterHub `GenericOAuthenticator`, Grafana, Nextcloud, custom FastAPI/Next.js clinical portals) connects to `CKKS-HAL-SSO` in 3 configuration values:

1. **Discovery URL:** `https://your-ckks-hal-sso-host/.well-known/openid-configuration`
2. **Client ID:** `redcap-enclave` (or register custom clients via `CKKS_HAL_OIDC_CLIENTS_JSON`)
3. **PKCE:** `S256` (required)

## Custom Client Registration via Environment Variable

```bash
export CKKS_HAL_OIDC_CLIENTS_JSON='{
  "my-portal": {
    "client_name": "Department Clinical AI Portal",
    "rp_id": "ai-portal.healthcenter.example",
    "redirect_uris": ["https://ai-portal.healthcenter.example/oidc/callback"],
    "require_pkce": true
  }
}'
```

## Pairing with the Workstation Agent (Phase B Wire Split)

For full Zero-Trust key separation where `sk_CKKS` and `sk_HAL` stay physically on the clinician's workstation:

```bash
# 1. Start the two-container Zero-Trust split (zero-key cloud-eval + OIDC IdP broker)
docker compose -f docker-compose.split.yml up --build

# 2. Run the workstation agent locally (keys never leave the laptop)
python client_agent/agent.py demo \
  --cloud-url http://127.0.0.1:8081 \
  --idp-url http://127.0.0.1:8080
```
