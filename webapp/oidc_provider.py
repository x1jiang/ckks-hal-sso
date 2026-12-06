"""Drop-in OAuth 2.1 / OIDC Provider + Shadow Mode + Stateless Blind Cloud Evaluator for CKKS-HAL-SSO.

Provides:
- Phase A (Plug-and-Play Federation):
  - GET  /.well-known/openid-configuration   (RFC 8414 / OIDC Discovery)
  - GET  /oauth2/jwks.json                   (RFC 7517 ES256 public signing key)
  - GET  /oauth2/authorize                   (Interactive browser login / EAM risk gate)
  - POST /oauth2/authorize                   (Programmatic OAuth 2.1 + PKCE S256 auth code issuance)
  - POST /oauth2/token                       (Authorization Code + PKCE S256 + optional RFC 9449 DPoP)
  - GET  /oauth2/userinfo                    (Minimal-disclosure claims)
  - POST /oauth2/uppresso/blind-eval         (Oblivious P-256 blind pairwise evaluation: zero plaintext rp_id)
  - GET/POST /api/oidc/config                (Toggle enforce vs. shadow mode, inspect registered clients)
  - GET  /api/oidc/shadow-log                (30-day pilot telemetry: latency, would-block drift, tamper blocks)

- Phase B (Stateless Zero-Key Blind Cloud Evaluator):
  - GET  /api/cloud/status                   (Confirms cloud_holds_secret_keys=false & active OpenFHE params)
  - POST /api/cloud/enroll                   (Stores ONLY serialized ct_base + tag_base; zero secret keys)
  - POST /api/cloud/eval                     (Evaluates serialized ct_now + tag_now -> degree-2 ct_out + tag_out)
"""

from __future__ import annotations

import asyncio
import copy
import hashlib
import html
import json
import logging
import math
import os
import secrets
import threading
import time
from typing import Any, Literal
from urllib.parse import parse_qs, urlencode

from fastapi import APIRouter, Header, HTTPException, Query, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from pydantic import BaseModel, Field, ValidationError

from sso_protocol import (
    IDP_ISSUER,
    MAX_CKWB_FRAME_BYTES,
    SUPPORTED_SIG_ALGS,
    CkksHalSsoOrchestrator,
    _P256_A,
    _P256_B,
    _P256_P,
    b64url_decode,
    b64url_encode,
    ec_public_key_to_jwk,
    jwk_thumbprint,
    jwk_to_public_key,
    mldsa_public_key_to_jwk,
    p256_compress,
    pack_ckwb_frame,
    sign_jwt,
    unpack_ckwb_frame,
    verify_jwt,
)

logger = logging.getLogger("ckks_hal_sso.oidc")
MAX_WIRE_B64_LEN = 12 * 1024 * 1024


async def _read_bounded_body(request: Request, max_bytes: int = MAX_CKWB_FRAME_BYTES) -> bytes:
    """Read HTTP request body with a hard byte ceiling to prevent unbounded RAM allocation."""
    content_length = request.headers.get("content-length")
    if content_length is not None:
        try:
            if int(content_length) > max_bytes:
                raise HTTPException(
                    status_code=413,
                    detail=f"CKWB binary payload exceeds {max_bytes} byte limit",
                )
        except ValueError:
            pass
    chunks: list[bytes] = []
    total = 0
    async for chunk in request.stream():
        total += len(chunk)
        if total > max_bytes:
            raise HTTPException(
                status_code=413,
                detail=f"CKWB binary payload exceeds {max_bytes} byte limit",
            )
        chunks.append(chunk)
    return b"".join(chunks)


def _p256_decompress(compressed: bytes) -> tuple[int, int]:
    """Decompress a 33-byte SEC1 compressed NIST P-256 point."""
    if len(compressed) != 33 or compressed[0] not in (2, 3):
        raise ValueError("Expected 33-byte compressed NIST P-256 point (0x02/0x03 prefix)")
    x = int.from_bytes(compressed[1:], "big")
    if x >= _P256_P:
        raise ValueError("P-256 x-coordinate out of field range")
    rhs = (pow(x, 3, _P256_P) + _P256_A * x + _P256_B) % _P256_P
    y = pow(rhs, (_P256_P + 1) // 4, _P256_P)
    if (y * y) % _P256_P != rhs:
        raise ValueError("Point is not on NIST P-256 curve")
    want_odd = compressed[0] == 3
    if (y % 2 == 1) != want_odd:
        y = _P256_P - y
    return (x, y)


DEFAULT_OIDC_CLIENTS: dict[str, dict[str, Any]] = {
    "entra-eam-pilot": {
        "client_name": "Microsoft Entra ID External Authentication Method (EAM)",
        "rp_id": "entra-eam.healthcenter.example",
        "redirect_uris": [
            "https://login.microsoftonline.com/common/federation/externalauthprovider",
            "http://127.0.0.1:8787/callback",
            "http://localhost:8787/callback",
        ],
        "require_pkce": True,
        "default_enforcement_mode": None,  # inherits global mode
    },
    "keycloak-broker": {
        "client_name": "Keycloak Research Enclave Identity Broker",
        "rp_id": "keycloak.healthcenter.example",
        "redirect_uris": [
            "https://auth.research.example/realms/clinical/broker/ckks-hal-sso/endpoint",
            "http://127.0.0.1:8081/realms/clinical/broker/ckks-hal-sso/endpoint",
            "http://127.0.0.1:8787/callback",
        ],
        "require_pkce": True,
        "default_enforcement_mode": None,
    },
    "redcap-enclave": {
        "client_name": "REDCap & OMOP Clinical Research Enclave",
        "rp_id": "redcap.healthcenter.example",
        "redirect_uris": [
            "https://redcap.healthcenter.example/oidc/callback",
            "http://127.0.0.1:8787/callback",
            "http://localhost:8787/callback",
        ],
        "require_pkce": True,
        "default_enforcement_mode": None,
    },
    "ehr-portal": {
        "client_name": "Clinical EHR & Chart Portal",
        "rp_id": "ehr.healthcenter.example",
        "redirect_uris": [
            "https://ehr.healthcenter.example/oidc/callback",
            "http://127.0.0.1:8787/callback",
            "http://localhost:8787/callback",
        ],
        "require_pkce": True,
        "default_enforcement_mode": None,
    },
    "epcs-portal": {
        "client_name": "Controlled-Substance Ordering (EPCS)",
        "rp_id": "epcs.healthcenter.example",
        "redirect_uris": [
            "https://epcs.healthcenter.example/oidc/callback",
            "http://127.0.0.1:8787/callback",
            "http://localhost:8787/callback",
        ],
        "require_pkce": True,
        "default_enforcement_mode": None,
    },
    "demo-rp": {
        "client_name": "Local Plug-and-Play OIDC Demo Client",
        "rp_id": "demo-rp.healthcenter.example",
        "redirect_uris": [
            "http://127.0.0.1:8787/callback",
            "http://localhost:8787/callback",
            "https://ckkssso.cloud.run/callback",
        ],
        "require_pkce": True,
        "default_enforcement_mode": None,
    },
}


class OidcConfigUpdate(BaseModel):
    enforcement_mode: Literal["enforce", "shadow"]


class OidcAuthorizeRequest(BaseModel):
    client_id: str = "redcap-enclave"
    redirect_uri: str = "http://127.0.0.1:8787/callback"
    response_type: Literal["code"] = "code"
    scope: str = "openid profile clinical_risk"
    state: str = ""
    nonce: str = ""
    code_challenge: str = Field(..., min_length=43, max_length=128)
    code_challenge_method: Literal["S256"] = "S256"
    user_id: str = "dr.chen"
    probe_scenario: Literal[
        "normal_shift",
        "remote_consult",
        "stolen_account",
        "genuine_low_noise",
        "genuine_moderate_noise",
        "impostor",
    ] = "normal_shift"
    context_signals: list[float] | None = None
    circuit_mode: Literal["squared_diff", "dot_product"] = "squared_diff"
    tamper_mode: Literal[
        "none",
        "bitflip_ciphertext",
        "bitflip_c1",
        "bitflip_c2",
        "forge_score_zero",
        "replay_session",
        "tamper_tag",
        "forged_dpop",
    ] = "none"
    threshold: float | None = None
    signature_alg: Literal["ES256", "ML-DSA-65"] = "ES256"
    enforcement_mode: Literal["enforce", "shadow"] | None = None
    # Optional Phase B signed workstation attestation JWT (typ="ckks-hal-attest+jwt", ES256 or ML-DSA-65 DPoP-key bound)
    agent_attestation_jwt: str | None = None
    uppresso_pid_rp: str | None = None
    uppresso_sub_blind: str | None = None


class OidcTokenRequest(BaseModel):
    grant_type: Literal["authorization_code"] = "authorization_code"
    code: str
    redirect_uri: str
    client_id: str
    code_verifier: str = Field(..., min_length=43, max_length=128)


class UpressoBlindEvalRequest(BaseModel):
    user_id: str = "dr.chen"
    p_blind_b64u: str = Field(..., min_length=40, max_length=80)


class CloudEnrollRequest(BaseModel):
    user_id: str = Field(..., min_length=1, max_length=64)
    ct_base_b64: str = Field(..., min_length=100, max_length=MAX_WIRE_B64_LEN)
    tag_base_b64: str = Field(..., min_length=100, max_length=MAX_WIRE_B64_LEN)


class CloudEvalRequest(BaseModel):
    user_id: str = Field(..., min_length=1, max_length=64)
    circuit_mode: Literal["squared_diff", "dot_product"] = "squared_diff"
    tamper_mode: Literal[
        "none",
        "bitflip_ciphertext",
        "bitflip_c0",
        "bitflip_c1",
        "bitflip_c2",
        "forge_score_zero",
        "replay_session",
        "tamper_tag",
    ] = "none"
    ct_now_b64: str = Field(..., min_length=100, max_length=MAX_WIRE_B64_LEN)
    tag_now_b64: str = Field(..., min_length=100, max_length=MAX_WIRE_B64_LEN)


class OidcAndCloudState:
    def __init__(self, orchestrator: CkksHalSsoOrchestrator) -> None:
        self.orchestrator = orchestrator
        self._lock = threading.RLock()
        env_mode = os.getenv("CKKS_HAL_ENFORCEMENT_MODE", "enforce").strip().lower()
        self.enforcement_mode: Literal["enforce", "shadow"] = "shadow" if env_mode == "shadow" else "enforce"
        self.clients: dict[str, dict[str, Any]] = copy.deepcopy(DEFAULT_OIDC_CLIENTS)
        extra_json = os.getenv("CKKS_HAL_OIDC_CLIENTS_JSON", "").strip()
        if extra_json:
            try:
                extra = json.loads(extra_json)
                if isinstance(extra, dict):
                    self.clients.update(extra)
            except json.JSONDecodeError as exc:
                logger.warning("Ignoring invalid CKKS_HAL_OIDC_CLIENTS_JSON: %s", exc)
        self.auth_codes: dict[str, dict[str, Any]] = {}
        self.access_tokens: dict[str, dict[str, Any]] = {}
        self.shadow_log: list[dict[str, Any]] = []
        self.cloud_enrolled_users: dict[str, dict[str, Any]] = {}
        # Ensure every registered OIDC client rp_id is also known to the orchestrator
        with self.orchestrator._lock:
            for cid, cfg in self.clients.items():
                rp = cfg["rp_id"]
                if rp not in self.orchestrator.relying_parties:
                    self.orchestrator.relying_parties[rp] = {
                        "name": cfg.get("client_name", cid),
                        "scope": "openid proof:zero_trust_risk proof:hipaa_ephi",
                        "category": "OIDC Federated Relying Party",
                        "default_risk_threshold": 0.15,
                        "default_trust_threshold": 0.70,
                    }

    def prune_expired_locked(self, now: int) -> None:
        if len(self.auth_codes) > 256:
            self.auth_codes = {k: v for k, v in self.auth_codes.items() if now <= v["expires_at"] and not v["used"]}
        if len(self.access_tokens) > 512:
            self.access_tokens = {k: v for k, v in self.access_tokens.items() if now <= v["exp"]}

    def issuer_for(self, request: Request) -> str:
        override = os.getenv("CKKS_HAL_ISSUER_URL", "").strip().rstrip("/")
        if override:
            return override
        raw_proto = (request.headers.get("x-forwarded-proto") or request.url.scheme).split(",")[0].strip().lower()
        proto = raw_proto if raw_proto in ("http", "https") else "https"
        raw_host = (request.headers.get("x-forwarded-host") or request.headers.get("host") or request.url.netloc).split(",")[0].strip()
        # Reject header-injection characters (whitespace, CRLF, slashes)
        if not raw_host or any(ch in raw_host for ch in ("\r", "\n", " ", "\t", "/", "@")):
            raw_host = request.url.netloc
        return f"{proto}://{raw_host}"

    def record_shadow_event(self, event: dict[str, Any]) -> None:
        with self._lock:
            self.shadow_log.insert(0, event)
            if len(self.shadow_log) > 200:
                del self.shadow_log[200:]


def build_oidc_and_cloud_router(orchestrator: CkksHalSsoOrchestrator) -> tuple[APIRouter, OidcAndCloudState]:
    state = OidcAndCloudState(orchestrator)
    router = APIRouter()

    # =========================================================================
    # Phase A: Standard OAuth 2.1 / OpenID Connect Provider + Shadow Mode
    # =========================================================================

    @router.get("/.well-known/openid-configuration", tags=["OIDC Federation"])
    def openid_configuration(request: Request) -> dict[str, Any]:
        iss = state.issuer_for(request)
        return {
            "issuer": iss,
            "authorization_endpoint": f"{iss}/oauth2/authorize",
            "token_endpoint": f"{iss}/oauth2/token",
            "userinfo_endpoint": f"{iss}/oauth2/userinfo",
            "jwks_uri": f"{iss}/oauth2/jwks.json",
            "uppresso_blind_eval_endpoint": f"{iss}/oauth2/uppresso/blind-eval",
            "cloud_enroll_endpoint": f"{iss}/api/cloud/enroll",
            "cloud_eval_endpoint": f"{iss}/api/cloud/eval",
            "cloud_enroll_binary_endpoint": f"{iss}/api/cloud/enroll-bin",
            "cloud_eval_binary_endpoint": f"{iss}/api/cloud/eval-bin",
            "response_types_supported": ["code"],
            "grant_types_supported": ["authorization_code"],
            "subject_types_supported": ["pairwise"],
            "id_token_signing_alg_values_supported": list(SUPPORTED_SIG_ALGS),
            "dpop_signing_alg_values_supported": list(SUPPORTED_SIG_ALGS),
            "code_challenge_methods_supported": ["S256"],
            "scopes_supported": [
                "openid",
                "profile",
                "clinical_risk",
                "proof:zero_trust_risk",
                "proof:hipaa_ephi",
                "proof:dea_epcs",
                "proof:irb_research",
            ],
            "claims_supported": [
                "sub",
                "iss",
                "aud",
                "exp",
                "iat",
                "nonce",
                "acr",
                "amr",
                "clinical_risk_cleared",
                "hipaa_164_312_d",
                "enforcement_mode",
                "shadow_would_block",
                "hal_verified",
            ],
            "acr_values_supported": [
                "urn:ckks-hal-sso:pq-128",
                "urn:ckks-hal-sso:shadow",
            ],
            "ckks_hal_enforcement_mode": state.enforcement_mode,
            "ckks_hal_security": {
                "fhe_scheme": "OpenFHE v1.6.1 CKKSRNS (HEStd_128_quantum)",
                "mac_scheme": "Hardened HAL CF13 (t=3, 294,912 checks over c0,c1,c2; 147-bit algebraic soundness, 128-bit PQ PRF)",
                "portal_blinding": "Oblivious NIST P-256 UPPRESSO",
            },
        }

    @router.get("/oauth2/jwks.json", tags=["OIDC Federation"])
    def oauth2_jwks() -> dict[str, Any]:
        es_jwk = ec_public_key_to_jwk(orchestrator.idp_pub, kid=orchestrator.idp_kid)
        es_jwk["use"] = "sig"
        es_jwk["alg"] = "ES256"
        pq_jwk = mldsa_public_key_to_jwk(orchestrator.idp_mldsa_pub, kid=orchestrator.idp_pq_kid)
        pq_jwk["use"] = "sig"
        return {"keys": [es_jwk, pq_jwk]}

    @router.get("/api/oidc/config", tags=["OIDC Federation"])
    def get_oidc_config() -> dict[str, Any]:
        with state._lock:
            return {
                "ok": True,
                "enforcement_mode": state.enforcement_mode,
                "registered_clients": {
                    cid: {
                        "client_name": cfg["client_name"],
                        "rp_id": cfg["rp_id"],
                        "redirect_uris": cfg["redirect_uris"],
                        "require_pkce": cfg.get("require_pkce", True),
                    }
                    for cid, cfg in state.clients.items()
                },
            }

    @router.post("/api/oidc/config", tags=["OIDC Federation"])
    def update_oidc_config(
        req: OidcConfigUpdate,
        x_admin_token: str | None = Header(default=None, alias="X-Admin-Token"),
    ) -> dict[str, Any]:
        expected_admin = os.getenv("CKKS_HAL_ADMIN_TOKEN", "").strip()
        if expected_admin:
            if not x_admin_token or not secrets.compare_digest(x_admin_token, expected_admin):
                raise HTTPException(status_code=403, detail="Invalid or missing X-Admin-Token")
        with state._lock:
            state.enforcement_mode = req.enforcement_mode
            return {"ok": True, "enforcement_mode": state.enforcement_mode}

    @router.get("/api/oidc/shadow-log", tags=["OIDC Federation"])
    def get_shadow_log() -> dict[str, Any]:
        with state._lock:
            entries = list(state.shadow_log)
        total = len(entries)
        would_block = sum(1 for e in entries if e.get("shadow_would_block"))
        tamper_blocked = sum(1 for e in entries if not e.get("hal_verified", True))
        latencies = [float(e["crypto_total_ms"]) for e in entries if isinstance(e.get("crypto_total_ms"), (int, float))]
        avg_ms = round(sum(latencies) / len(latencies), 2) if latencies else 0.0
        return {
            "ok": True,
            "active_enforcement_mode": state.enforcement_mode,
            "summary": {
                "total_evaluations": total,
                "would_block_count": would_block,
                "tamper_blocked_count": tamper_blocked,
                "avg_crypto_ms": avg_ms,
            },
            "events": entries[:50],
        }

    @router.post("/oauth2/uppresso/blind-eval", tags=["OIDC Federation"])
    def uppresso_blind_eval(req: UpressoBlindEvalRequest) -> dict[str, Any]:
        """Oblivious NIST P-256 UPPRESSO IdP evaluation.

        The IdP receives ONLY the blinded P-256 point P_blind = r * HashToP256(rp_id).
        It NEVER receives plaintext rp_id, computes Q_blind = k_uid * P_blind, and returns
        Q_blind + PID_RP so the workstation can unblind sub_pair = r^-1 * Q_blind locally.
        """
        try:
            raw_pt = b64url_decode(req.p_blind_b64u)
            p_blind = _p256_decompress(raw_pt)
        except Exception as exc:
            raise HTTPException(status_code=400, detail=f"Invalid blinded P-256 point: {exc}") from exc

        q_blind, sub_blind = orchestrator._idp_blind_pairwise_eval(req.user_id, p_blind)
        q_blind_b64u = b64url_encode(p256_compress(q_blind))
        # Canonical compressed P-256 point format matching sso_protocol._client_blind_rp
        pid_rp = "pid_" + b64url_encode(raw_pt)
        return {
            "ok": True,
            "user_id": req.user_id,
            "idp_observed_plaintext_rp": False,
            "uppresso_pid_rp": pid_rp,
            "q_blind_b64u": q_blind_b64u,
            "sub_blind": sub_blind,
        }

    @router.get("/oauth2/authorize", response_class=HTMLResponse, tags=["OIDC Federation"])
    def oauth2_authorize_page(
        client_id: str = Query("redcap-enclave"),
        redirect_uri: str = Query("http://127.0.0.1:8787/callback"),
        state_param: str = Query("", alias="state"),
        nonce: str = Query(""),
        code_challenge: str = Query(""),
        code_challenge_method: str = Query("S256"),
        scope: str = Query("openid profile clinical_risk"),
    ) -> HTMLResponse:
        cfg = state.clients.get(client_id)
        if not cfg:
            raise HTTPException(status_code=400, detail=f"Unknown OIDC client_id: {client_id}")
        if redirect_uri not in cfg["redirect_uris"]:
            raise HTTPException(status_code=400, detail="redirect_uri is not registered for this client_id")

        esc = html.escape
        body = f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>CKKS-HAL-SSO · OIDC Authorization Gate</title>
<style>
  body{{font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif;background:#f8fafc;color:#0f172a;margin:0;padding:32px}}
  .card{{max-width:560px;margin:0 auto;background:#fff;border:1px solid #cbd5e1;border-radius:14px;padding:24px;box-shadow:0 8px 24px rgba(15,23,42,.06)}}
  .badge{{display:inline-block;padding:4px 10px;border-radius:999px;font-size:12px;font-weight:700;background:#ecfdf5;color:#0d7a5f;border:1px solid #a7f3d0}}
  h1{{font-size:20px;margin:12px 0 6px}} p{{color:#475569;font-size:14px;line-height:1.5}}
  label{{display:block;font-size:13px;font-weight:600;margin:12px 0 4px}} select,input{{width:100%;padding:9px;border:1px solid #cbd5e1;border-radius:8px;font-size:14px}}
  button{{margin-top:16px;width:100%;padding:11px;border:0;border-radius:8px;background:#0d7a5f;color:#fff;font-weight:700;font-size:15px;cursor:pointer}}
  code{{background:#f1f5f9;padding:2px 5px;border-radius:4px;font-size:12px}}
</style></head><body>
<div class="card">
  <span class="badge">OpenFHE 128-bit PQ · HAL CF13 (294,912 checks) · Mode: {esc(state.enforcement_mode.upper())}</span>
  <h1>Sign in to {esc(cfg['client_name'])}</h1>
  <p>Your workstation context is scored under 128-bit post-quantum CKKS encryption and verified via HAL CF13 before decryption. Only a minimal-disclosure SD-JWT boolean claim is released to the relying party.</p>
  <form method="post" action="/oauth2/authorize">
    <input type="hidden" name="client_id" value="{esc(client_id)}">
    <input type="hidden" name="redirect_uri" value="{esc(redirect_uri)}">
    <input type="hidden" name="state" value="{esc(state_param)}">
    <input type="hidden" name="nonce" value="{esc(nonce)}">
    <input type="hidden" name="code_challenge" value="{esc(code_challenge)}">
    <input type="hidden" name="code_challenge_method" value="{esc(code_challenge_method)}">
    <input type="hidden" name="scope" value="{esc(scope)}">
    <label for="user_id">Clinician Account</label>
    <select id="user_id" name="user_id">
      <option value="dr.chen">dr.chen (On-Duty Clinician)</option>
      <option value="dr.patel">dr.patel (Attending Physician)</option>
    </select>
    <label for="probe_scenario">Workstation Context Profile</label>
    <select id="probe_scenario" name="probe_scenario">
      <option value="normal_shift">Normal clinical shift (low risk)</option>
      <option value="remote_consult">Remote consult (borderline)</option>
      <option value="stolen_account">Stolen account at 3 AM (high risk)</option>
    </select>
    <button type="submit">Verify Encrypted Context &amp; Continue</button>
  </form>
</div></body></html>"""
        return HTMLResponse(content=body)

    def _issue_auth_code_core(req: OidcAuthorizeRequest) -> dict[str, Any]:
        cfg = state.clients.get(req.client_id)
        if not cfg:
            raise HTTPException(status_code=400, detail=f"Unknown OIDC client_id: {req.client_id}")
        if req.redirect_uri not in cfg["redirect_uris"]:
            raise HTTPException(status_code=400, detail="redirect_uri is not registered for this client_id")

        with state._lock:
            server_mode = cfg.get("default_enforcement_mode") or state.enforcement_mode
        # Security invariant: an untrusted authorization request may tighten shadow -> enforce,
        # but may NEVER downgrade a server-configured enforce policy to shadow.
        if req.enforcement_mode == "shadow" and server_mode == "enforce":
            raise HTTPException(
                status_code=403,
                detail="Cannot downgrade server enforcement_mode from 'enforce' to 'shadow' via authorize request; configure Shadow Mode server-side via /api/oidc/config",
            )
        effective_mode = req.enforcement_mode or server_mode

        # Enforce server-side portal risk/trust policy ceiling so a caller or workstation
        # cannot request an EPCS authorization code using a looser EHR threshold.
        rp_meta = orchestrator.relying_parties.get(cfg["rp_id"], {})
        policy_max_risk = float(rp_meta.get("default_risk_threshold", 0.15))
        policy_min_trust = float(rp_meta.get("default_trust_threshold", 0.70))
        default_portal_thresh = policy_max_risk if req.circuit_mode == "squared_diff" else policy_min_trust
        effective_threshold = float(req.threshold) if req.threshold is not None else default_portal_thresh
        if not math.isfinite(effective_threshold) or effective_threshold <= 0.0:
            raise HTTPException(
                status_code=400,
                detail=f"Requested threshold must be a finite positive number (got {effective_threshold})",
            )
        if req.circuit_mode == "squared_diff" and effective_threshold > policy_max_risk + 1e-9:
            raise HTTPException(
                status_code=403,
                detail=f"Requested risk threshold ({effective_threshold}) exceeds portal policy ceiling ({policy_max_risk}) for {cfg['rp_id']}",
            )
        if req.circuit_mode == "dot_product" and effective_threshold < policy_min_trust - 1e-9:
            raise HTTPException(
                status_code=403,
                detail=f"Requested trust threshold ({effective_threshold}) is below portal policy floor ({policy_min_trust}) for {cfg['rp_id']}",
            )

        alg_used, kid_used, idp_priv_used = orchestrator.idp_signing_material(req.signature_alg)

        # Support either Phase B signed workstation attestation JWT OR integrated single-host evaluation
        required_dpop_jkt: str | None = None
        if req.agent_attestation_jwt is not None:
            parts = req.agent_attestation_jwt.split(".")
            if len(parts) != 3:
                raise HTTPException(status_code=401, detail="Malformed agent_attestation_jwt")
            try:
                att_hdr = json.loads(b64url_decode(parts[0]))
                att_jwk = att_hdr.get("jwk")
                att_pub = jwk_to_public_key(att_jwk)
            except Exception as exc:
                raise HTTPException(status_code=401, detail=f"Invalid workstation attestation JWK: {exc}") from exc
            ok_att, _, att_pl, att_msg = verify_jwt(
                req.agent_attestation_jwt, att_pub, expected_typ="ckks-hal-attest+jwt"
            )
            if not ok_att:
                raise HTTPException(status_code=401, detail=f"Workstation attestation rejected: {att_msg}")
            if att_pl.get("user_id") != req.user_id or att_pl.get("code_challenge") != req.code_challenge:
                raise HTTPException(status_code=401, detail="Workstation attestation user_id/code_challenge mismatch")
            if req.uppresso_pid_rp and att_pl.get("uppresso_pid_rp") != req.uppresso_pid_rp:
                raise HTTPException(status_code=401, detail="Workstation attestation uppresso_pid_rp mismatch")
            if req.uppresso_sub_blind and att_pl.get("uppresso_sub_blind") != req.uppresso_sub_blind:
                raise HTTPException(status_code=401, detail="Workstation attestation uppresso_sub_blind mismatch")
            att_circ = att_pl.get("circuit_mode")
            if not isinstance(att_circ, str) or att_circ != req.circuit_mode:
                raise HTTPException(status_code=401, detail="Workstation attestation missing or mismatched circuit_mode")
            if not str(att_pl.get("dataset_id_session") or "").strip():
                raise HTTPException(status_code=401, detail="Workstation attestation missing dataset_id_session binding")
            if "threshold" not in att_pl or att_pl["threshold"] is None:
                raise HTTPException(status_code=401, detail="Workstation attestation missing threshold binding")
            try:
                att_thresh = float(att_pl["threshold"])
            except (TypeError, ValueError) as exc:
                raise HTTPException(status_code=401, detail="Workstation attestation has invalid threshold") from exc
            if not math.isfinite(att_thresh) or att_thresh <= 0.0:
                raise HTTPException(status_code=401, detail="Workstation attestation threshold must be finite and positive")
            if req.circuit_mode == "squared_diff" and att_thresh > policy_max_risk + 1e-9:
                raise HTTPException(
                    status_code=403,
                    detail=f"Attested workstation threshold ({att_thresh}) exceeds portal policy ceiling ({policy_max_risk})",
                )
            if req.circuit_mode == "dot_product" and att_thresh < policy_min_trust - 1e-9:
                raise HTTPException(
                    status_code=403,
                    detail=f"Attested workstation threshold ({att_thresh}) is below portal policy floor ({policy_min_trust})",
                )
            now_att = int(time.time())
            with orchestrator._lock:
                if not orchestrator._record_and_check_dpop_jti(f"att:{att_pl.get('jti', '')}", now_att):
                    raise HTTPException(status_code=401, detail="Replayed workstation attestation jti rejected")
            # Bind authorization code to the exact workstation ES256 key that signed the HAL attestation.
            # Note: verifying the self-contained JWK proves possession of that key (binding the auth code
            # to the DPoP key); production device/clinician binding requires MDM/TPM/FIDO2 CA-chained attestation.
            required_dpop_jkt = jwk_thumbprint(att_jwk)
            hal_verified = bool(att_pl.get("hal_verified"))
            decrypt_invoked = bool(att_pl.get("decrypt_invoked"))
            risk_cleared = bool(att_pl.get("auth_granted")) and hal_verified
            crypto_total_ms = float(att_pl.get("total_ms", 0.0))
            sub_value = str(
                req.uppresso_sub_blind
                or att_pl.get("uppresso_sub_blind")
                or f"pair_{b64url_encode(hashlib.sha256((req.user_id + '|' + cfg['rp_id']).encode()).digest()[:18])}"
            )
            # OIDC Core §3.1.3.7: ID token aud MUST match the registered client_id for conforming OIDC RPs;
            # the blinded UPPRESSO RP identifier is carried separately in the `uppresso_pid_rp` claim.
            aud_value = req.client_id
            if risk_cleared:
                sd_salt = b64url_encode(secrets.token_bytes(16))
                disclosure_arr = [sd_salt, "clinical_risk_cleared", True]
                disclosure_b64 = b64url_encode(json.dumps(disclosure_arr, separators=(",", ":")).encode("utf-8"))
                sd_digest = b64url_encode(hashlib.sha256(disclosure_b64.encode("ascii")).digest())
                sd_payload = {
                    "iss": IDP_ISSUER,
                    "sub": sub_value,
                    "aud": str(req.uppresso_pid_rp or att_pl.get("uppresso_pid_rp") or req.client_id),
                    "iat": now_att,
                    "exp": now_att + 900,
                    "jti": secrets.token_hex(12),
                    "amr": ["piv_passkey_dpop", "ckks_he_context_risk", "hal_cf13_verified"],
                    "hipaa_auth_rule": "45 CFR 164.312(d)",
                    "raw_context_telemetry_exposed_to_cloud": False,
                    "wire_split": True,
                    "_sd_alg": "sha-256",
                    "_sd": [sd_digest],
                }
                sd_jwt = sign_jwt(
                    {"alg": alg_used, "typ": "vc+sd-jwt", "kid": kid_used},
                    sd_payload,
                    idp_priv_used,
                ) + f"~{disclosure_b64}~"
            else:
                sd_jwt = ""
            raw_decision = "SSO_AUTHENTICATED" if risk_cleared else ("BLOCKED_AT_HAL_VERIFY" if not hal_verified else "REJECTED_HIGH_RISK")
            wire_split_used = True
        else:
            res = orchestrator.run_sso_authentication(
                user_id=req.user_id,
                rp_id=cfg["rp_id"],
                probe_scenario=req.probe_scenario,
                context_signals=req.context_signals,
                circuit_mode=req.circuit_mode,
                tamper_mode=req.tamper_mode,
                threshold=effective_threshold,
                signature_alg=req.signature_alg,
            )
            crypto = res.get("crypto") or {}
            sso = res.get("sso") or {}
            hal_verified = bool(crypto.get("hal_verified", False))
            decrypt_invoked = bool(crypto.get("decrypt_invoked", False))
            raw_decision = str(res.get("decision") or res.get("outcome") or "REJECTED_HIGH_RISK")
            risk_cleared = raw_decision == "SSO_AUTHENTICATED"
            crypto_total_ms = float((crypto.get("timings_ms") or {}).get("total", 0.0))
            # Use canonical unlinkable pairwise_sub from oblivious P-256 UPPRESSO (never raw user_id)
            sub_value = str(sso.get("pairwise_sub") or sso.get("uppresso_blinded_sub") or "")
            if not sub_value:
                raise HTTPException(status_code=500, detail="Failed to derive pairwise UPPRESSO subject")
            aud_value = req.client_id
            sd_jwt = str((res.get("sd_jwt") or {}).get("token") or "")
            wire_split_used = False

        # CRITICAL SECURITY INVARIANT:
        # Even in shadow mode, tampered ciphertexts (HAL.Verify == False) NEVER call Decrypt
        # and are ALWAYS blocked as active cryptographic attacks. Shadow mode only prevents
        # policy-threshold lockouts (e.g., borderline remote_consult / threshold calibration).
        shadow_would_block = not risk_cleared
        allow_code_issuance = risk_cleared or (effective_mode == "shadow" and hal_verified)

        event = {
            "timestamp": int(time.time()),
            "client_id": req.client_id,
            "user_id": req.user_id,
            "enforcement_mode": effective_mode,
            "wire_split": wire_split_used,
            "hal_verified": hal_verified,
            "decrypt_invoked": decrypt_invoked,
            "clinical_risk_cleared": risk_cleared,
            "shadow_would_block": shadow_would_block,
            "raw_decision": raw_decision,
            "code_issued": allow_code_issuance,
            "crypto_total_ms": round(crypto_total_ms, 2),
        }
        state.record_shadow_event(event)

        if not allow_code_issuance:
            return {
                "ok": False,
                "error": "access_denied",
                "error_description": (
                    "HAL CF13 Verify-Before-Decrypt aborted (tampered ciphertext or replay; decrypt_invoked=false)"
                    if not hal_verified
                    else f"Clinical risk threshold exceeded in enforce mode ({raw_decision})"
                ),
                "enforcement_mode": effective_mode,
                "hal_verified": hal_verified,
                "decrypt_invoked": decrypt_invoked,
                "clinical_risk_cleared": False,
                "raw_decision": raw_decision,
                "state": req.state,
            }

        code = f"ckks_code_{secrets.token_urlsafe(24)}"
        now_ts = int(time.time())
        with state._lock:
            state.prune_expired_locked(now_ts)
            state.auth_codes[code] = {
                "client_id": req.client_id,
                "redirect_uri": req.redirect_uri,
                "code_challenge": req.code_challenge,
                "scope": req.scope,
                "nonce": req.nonce,
                "sub": sub_value,
                "aud": aud_value,
                "user_id": req.user_id,
                "enforcement_mode": effective_mode,
                "hal_verified": hal_verified,
                "decrypt_invoked": decrypt_invoked,
                "clinical_risk_cleared": risk_cleared,
                "shadow_would_block": shadow_would_block,
                "wire_split": wire_split_used,
                "crypto_total_ms": round(crypto_total_ms, 2),
                "sd_jwt": sd_jwt,
                "signature_alg": alg_used,
                "uppresso_pid_rp": req.uppresso_pid_rp,
                "required_dpop_jkt": required_dpop_jkt,
                "expires_at": now_ts + 180,
                "used": False,
            }

        qs = urlencode({"code": code, "state": req.state}) if req.state else urlencode({"code": code})
        return {
            "ok": True,
            "code": code,
            "state": req.state,
            "redirect_to": f"{req.redirect_uri}?{qs}",
            "enforcement_mode": effective_mode,
            "wire_split": wire_split_used,
            "hal_verified": hal_verified,
            "decrypt_invoked": decrypt_invoked,
            "clinical_risk_cleared": risk_cleared,
            "shadow_would_block": shadow_would_block,
            "crypto_total_ms": round(crypto_total_ms, 2),
        }

    async def _read_urlencoded(request: Request) -> dict[str, str]:
        raw_body = (await request.body()).decode("utf-8", errors="strict")
        parsed = parse_qs(raw_body, keep_blank_values=True)
        return {k: v[0] if v else "" for k, v in parsed.items()}

    @router.post("/oauth2/authorize", tags=["OIDC Federation"])
    async def oauth2_authorize_submit(request: Request) -> Response:
        ctype = (request.headers.get("content-type") or "").lower()
        is_form = "application/json" not in ctype
        try:
            if not is_form:
                raw = await request.json()
                req = OidcAuthorizeRequest(**raw)
            else:
                form = await _read_urlencoded(request)
                raw_challenge = str(form.get("code_challenge") or "").strip()
                if not raw_challenge:
                    raw_challenge = "A" * 43  # Interactive browser preview fallback when opened directly
                req = OidcAuthorizeRequest(
                    client_id=str(form.get("client_id") or "redcap-enclave"),
                    redirect_uri=str(form.get("redirect_uri") or "http://127.0.0.1:8787/callback"),
                    state=str(form.get("state") or ""),
                    nonce=str(form.get("nonce") or ""),
                    code_challenge=raw_challenge,
                    code_challenge_method="S256",
                    scope=str(form.get("scope") or "openid profile clinical_risk"),
                    user_id=str(form.get("user_id") or "dr.chen"),
                    probe_scenario=str(form.get("probe_scenario") or "normal_shift"),
                )
        except (ValidationError, json.JSONDecodeError, UnicodeDecodeError) as exc:
            raise HTTPException(status_code=400, detail=f"Invalid authorization request: {exc}") from exc

        # Run CPU-bound OpenFHE/HAL evaluation off the asyncio event loop
        result = await asyncio.to_thread(_issue_auth_code_core, req)
        if is_form and result.get("ok") and result.get("redirect_to"):
            return RedirectResponse(url=result["redirect_to"], status_code=302)
        status_code = 200 if result.get("ok") else 403
        return JSONResponse(content=result, status_code=status_code)

    @router.post("/oauth2/token", tags=["OIDC Federation"])
    async def oauth2_token(
        request: Request,
        dpop_header: str | None = Header(default=None, alias="DPoP"),
    ) -> dict[str, Any]:
        ctype = (request.headers.get("content-type") or "").lower()
        try:
            if "application/json" in ctype:
                raw = await request.json()
                req = OidcTokenRequest(**raw)
            else:
                form = await _read_urlencoded(request)
                req = OidcTokenRequest(
                    grant_type=str(form.get("grant_type") or "authorization_code"),
                    code=str(form.get("code") or ""),
                    redirect_uri=str(form.get("redirect_uri") or ""),
                    client_id=str(form.get("client_id") or ""),
                    code_verifier=str(form.get("code_verifier") or ""),
                )
        except (ValidationError, json.JSONDecodeError, UnicodeDecodeError) as exc:
            raise HTTPException(status_code=400, detail=f"Invalid token request: {exc}") from exc

        now = int(time.time())
        with state._lock:
            rec = state.auth_codes.get(req.code)
            if not rec or rec["used"] or now > rec["expires_at"]:
                raise HTTPException(status_code=400, detail="Invalid, expired, or already-used authorization code")
            if rec["client_id"] != req.client_id or rec["redirect_uri"] != req.redirect_uri:
                raise HTTPException(status_code=400, detail="client_id or redirect_uri mismatch")

            # Strict PKCE S256 check (RFC 7636)
            computed_challenge = b64url_encode(hashlib.sha256(req.code_verifier.encode("ascii")).digest())
            if not secrets.compare_digest(computed_challenge, rec["code_challenge"]):
                raise HTTPException(status_code=400, detail="PKCE S256 code_verifier mismatch")

            # Optional RFC 9449 DPoP proof verification (mandatory when auth code is bound to a workstation attestation key)
            dpop_jkt: str | None = None
            required_jkt = rec.get("required_dpop_jkt")
            if required_jkt and not dpop_header:
                raise HTTPException(status_code=401, detail="DPoP proof matching workstation attestation key is required")
            if dpop_header:
                parts = dpop_header.split(".")
                if len(parts) != 3:
                    raise HTTPException(status_code=401, detail="Malformed DPoP JWT")
                try:
                    hdr = json.loads(b64url_decode(parts[0]))
                    pub_jwk = hdr.get("jwk")
                    pub_key = jwk_to_public_key(pub_jwk)
                except Exception as exc:
                    raise HTTPException(status_code=401, detail=f"Invalid DPoP JWK: {exc}") from exc
                ok_dpop, _, dpop_pl, dpop_msg = verify_jwt(dpop_header, pub_key, expected_typ="dpop+jwt")
                if not ok_dpop:
                    raise HTTPException(status_code=401, detail=f"DPoP proof rejected: {dpop_msg}")
                if dpop_pl.get("htm") != "POST" or not str(dpop_pl.get("htu", "")).endswith("/oauth2/token"):
                    raise HTTPException(status_code=401, detail="DPoP htm/htu binding mismatch")
                dpop_jti = str(dpop_pl.get("jti", ""))
                with orchestrator._lock:
                    if not orchestrator._record_and_check_dpop_jti(dpop_jti, now):
                        raise HTTPException(status_code=401, detail="Replayed DPoP jti rejected")
                dpop_jkt = jwk_thumbprint(pub_jwk)
                if required_jkt and not secrets.compare_digest(dpop_jkt, str(required_jkt)):
                    raise HTTPException(status_code=401, detail="DPoP key does not match workstation attestation key")

            rec["used"] = True

        iss = state.issuer_for(request)
        acr = "urn:ckks-hal-sso:pq-128" if rec["enforcement_mode"] == "enforce" else "urn:ckks-hal-sso:shadow"
        amr = ["ckks_pq_128", "hal_cf13_verify"]
        if rec["enforcement_mode"] == "shadow":
            amr.append("shadow_observe")

        id_token_payload: dict[str, Any] = {
            "iss": iss,
            "sub": rec["sub"],
            "aud": rec["aud"],
            "iat": now,
            "exp": now + 300,
            "acr": acr,
            "amr": amr,
            "clinical_risk_cleared": rec["clinical_risk_cleared"],
            "hal_verified": rec["hal_verified"],
            "hipaa_164_312_d": "verified" if rec["clinical_risk_cleared"] else "shadow_observed",
            "enforcement_mode": rec["enforcement_mode"],
            "shadow_would_block": rec["shadow_would_block"],
        }
        if rec["nonce"]:
            id_token_payload["nonce"] = rec["nonce"]
        if rec.get("uppresso_pid_rp"):
            id_token_payload["uppresso_pid_rp"] = rec["uppresso_pid_rp"]

        tok_alg, tok_kid, tok_priv = orchestrator.idp_signing_material(rec.get("signature_alg", "ES256"))
        id_token = sign_jwt(
            {"alg": tok_alg, "typ": "JWT", "kid": tok_kid},
            id_token_payload,
            tok_priv,
        )

        access_payload: dict[str, Any] = {
            "iss": iss,
            "sub": rec["sub"],
            "aud": rec["aud"],
            "scope": rec["scope"],
            "iat": now,
            "exp": now + 300,
            "jti": secrets.token_hex(12),
            "clinical_risk_cleared": rec["clinical_risk_cleared"],
            "enforcement_mode": rec["enforcement_mode"],
        }
        if dpop_jkt:
            access_payload["cnf"] = {"jkt": dpop_jkt}

        access_token = sign_jwt(
            {"alg": tok_alg, "typ": "at+jwt", "kid": tok_kid},
            access_payload,
            tok_priv,
        )

        with state._lock:
            state.prune_expired_locked(now)
            state.access_tokens[access_token] = {
                "sub": rec["sub"],
                "aud": rec["aud"],
                "clinical_risk_cleared": rec["clinical_risk_cleared"],
                "hal_verified": rec["hal_verified"],
                "enforcement_mode": rec["enforcement_mode"],
                "shadow_would_block": rec["shadow_would_block"],
                "dpop_jkt": dpop_jkt,
                "exp": now + 300,
            }

        return {
            "access_token": access_token,
            "token_type": "DPoP" if dpop_jkt else "Bearer",
            "expires_in": 300,
            "scope": rec["scope"],
            "id_token": id_token,
            "sd_jwt": rec["sd_jwt"],
            "ckks_hal_telemetry": {
                "enforcement_mode": rec["enforcement_mode"],
                "wire_split": rec["wire_split"],
                "hal_verified": rec["hal_verified"],
                "decrypt_invoked": rec["decrypt_invoked"],
                "clinical_risk_cleared": rec["clinical_risk_cleared"],
                "shadow_would_block": rec["shadow_would_block"],
                "dpop_bound": bool(dpop_jkt),
                "dpop_jkt": dpop_jkt,
                "signature_alg": tok_alg,
                "crypto_total_ms": rec["crypto_total_ms"],
            },
        }

    @router.get("/oauth2/userinfo", tags=["OIDC Federation"])
    def oauth2_userinfo(
        authorization: str | None = Header(default=None, alias="Authorization"),
        dpop_header: str | None = Header(default=None, alias="DPoP"),
    ) -> dict[str, Any]:
        if not authorization:
            raise HTTPException(status_code=401, detail="Missing Authorization header")
        parts = authorization.split(" ", 1)
        if len(parts) != 2 or parts[0] not in ("Bearer", "DPoP"):
            raise HTTPException(status_code=401, detail="Expected Bearer or DPoP token")
        scheme, token = parts[0], parts[1].strip()
        ok, _, payload, msg = verify_jwt(token, orchestrator.idp_public_key_map(), expected_typ="at+jwt")
        if not ok:
            raise HTTPException(status_code=401, detail=f"Invalid access token: {msg}")

        # RFC 9449 §7: Sender-constrained (cnf.jkt) tokens MUST present DPoP scheme + matching proof + ath
        expected_jkt = (payload.get("cnf") or {}).get("jkt")
        if expected_jkt:
            if scheme != "DPoP" or not dpop_header:
                raise HTTPException(status_code=401, detail="DPoP-bound access token requires DPoP scheme and DPoP proof header")
            dpop_parts = dpop_header.split(".")
            if len(dpop_parts) != 3:
                raise HTTPException(status_code=401, detail="Malformed DPoP proof header")
            try:
                hdr = json.loads(b64url_decode(dpop_parts[0]))
                pub_jwk = hdr.get("jwk")
                pub_key = jwk_to_public_key(pub_jwk)
            except Exception as exc:
                raise HTTPException(status_code=401, detail=f"Invalid DPoP JWK: {exc}") from exc
            ok_dpop, _, dpop_pl, dpop_msg = verify_jwt(dpop_header, pub_key, expected_typ="dpop+jwt")
            if not ok_dpop:
                raise HTTPException(status_code=401, detail=f"DPoP proof rejected: {dpop_msg}")
            if dpop_pl.get("htm") != "GET" or not str(dpop_pl.get("htu", "")).endswith("/oauth2/userinfo"):
                raise HTTPException(status_code=401, detail="DPoP htm/htu binding mismatch for userinfo")
            expected_ath = b64url_encode(hashlib.sha256(token.encode("ascii")).digest())
            if not secrets.compare_digest(str(dpop_pl.get("ath", "")), expected_ath):
                raise HTTPException(status_code=401, detail="DPoP ath access token hash mismatch")
            if not secrets.compare_digest(jwk_thumbprint(pub_jwk), str(expected_jkt)):
                raise HTTPException(status_code=401, detail="DPoP key thumbprint does not match cnf.jkt")
            now = int(time.time())
            with orchestrator._lock:
                if not orchestrator._record_and_check_dpop_jti(str(dpop_pl.get("jti", "")), now):
                    raise HTTPException(status_code=401, detail="Replayed DPoP jti rejected")

        with state._lock:
            meta = state.access_tokens.get(token) or {}
        return {
            "sub": payload["sub"],
            "clinical_risk_cleared": payload.get("clinical_risk_cleared", False),
            "hal_verified": meta.get("hal_verified", True),
            "enforcement_mode": payload.get("enforcement_mode", state.enforcement_mode),
            "hipaa_164_312_d": "verified" if payload.get("clinical_risk_cleared") else "shadow_observed",
        }

    # =========================================================================
    # Phase B: Stateless Zero-Key Blind Cloud Evaluator Endpoints
    # =========================================================================

    @router.get("/api/cloud/status", tags=["Blind Cloud Evaluator (Zero-Key)"])
    def cloud_status() -> dict[str, Any]:
        with state._lock:
            enrolled_count = len(state.cloud_enrolled_users)
            enrolled_ids = sorted(state.cloud_enrolled_users.keys())
        return {
            "ok": True,
            "role": os.getenv("CKKS_HAL_ROLE", "all"),
            "cloud_holds_secret_keys": False,
            "engine": orchestrator.engine_status,
            "enrolled_encrypted_baselines": enrolled_count,
            "enrolled_user_ids": enrolled_ids,
        }

    @router.post("/api/cloud/enroll", tags=["Blind Cloud Evaluator (Zero-Key)"])
    def cloud_enroll(req: CloudEnrollRequest) -> dict[str, Any]:
        """Stores ONLY encrypted ct_base + HalFreshTag on the blind cloud. Zero secret keys."""
        with orchestrator._lock:
            res = orchestrator.engine.cloud_store_enrolled(req.user_id, req.ct_base_b64, req.tag_base_b64)
        if not res.get("ok"):
            raise HTTPException(status_code=400, detail=res.get("error", "Cloud enroll failed"))
        with state._lock:
            state.cloud_enrolled_users[req.user_id] = {
                "ct_base_bytes": res["ct_base_bytes"],
                "tag_base_bytes": res["tag_base_bytes"],
                "updated_at": int(time.time()),
            }
        return res

    @router.post("/api/cloud/eval", tags=["Blind Cloud Evaluator (Zero-Key)"])
    def cloud_eval(req: CloudEvalRequest) -> dict[str, Any]:
        """Blindly evaluates degree-2 encrypted risk + HAL CF13 tag over wire payloads. Zero secret keys."""
        with orchestrator._lock:
            res = orchestrator.engine.cloud_eval_wire(
                user_id=req.user_id,
                circuit_mode=req.circuit_mode,
                tamper_mode=req.tamper_mode,
                ct_now_b64=req.ct_now_b64,
                tag_now_b64=req.tag_now_b64,
            )
        if not res.get("ok"):
            raise HTTPException(status_code=400, detail=res.get("error", "Cloud blind evaluation failed"))
        return res

    @router.post("/api/cloud/enroll-bin", tags=["Blind Cloud Evaluator (Zero-Key)"])
    async def cloud_enroll_bin(
        request: Request,
        x_user_id: str = Header(..., alias="X-Ckks-User-Id", min_length=1, max_length=64),
    ) -> dict[str, Any]:
        """Compact binary CKWB v1 enrollment endpoint (-25% wire bytes vs Base64 JSON)."""
        raw_frame = await _read_bounded_body(request)
        try:
            ct_b64, tag_b64, stats = unpack_ckwb_frame(raw_frame)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=f"Malformed CKWB binary frame: {exc}") from exc

        def _store_enrolled() -> dict[str, Any]:
            with orchestrator._lock:
                return orchestrator.engine.cloud_store_enrolled(x_user_id, ct_b64, tag_b64)

        res = await asyncio.to_thread(_store_enrolled)
        if not res.get("ok"):
            raise HTTPException(status_code=400, detail=res.get("error", "Cloud binary enroll failed"))
        with state._lock:
            state.cloud_enrolled_users[x_user_id] = {
                "ct_base_bytes": res["ct_base_bytes"],
                "tag_base_bytes": res["tag_base_bytes"],
                "wire_frame_bytes": stats["wire_frame_bytes"],
                "updated_at": int(time.time()),
            }
        res["wire_frame_bytes"] = stats["wire_frame_bytes"]
        return res

    @router.post("/api/cloud/eval-bin", tags=["Blind Cloud Evaluator (Zero-Key)"])
    async def cloud_eval_bin(
        request: Request,
        x_user_id: str = Header(..., alias="X-Ckks-User-Id", min_length=1, max_length=64),
        x_circuit_mode: Literal["squared_diff", "dot_product"] = Header(default="squared_diff", alias="X-Ckks-Circuit"),
        x_tamper_mode: Literal[
            "none",
            "bitflip_ciphertext",
            "bitflip_c0",
            "bitflip_c1",
            "bitflip_c2",
            "forge_score_zero",
            "replay_session",
            "tamper_tag",
        ] = Header(default="none", alias="X-Ckks-Tamper"),
        x_compress: bool = Header(default=False, alias="X-Ckks-Compress"),
    ) -> Response:
        """Compact binary CKWB v1 blind evaluation endpoint (-25% wire bytes vs Base64 JSON)."""
        raw_frame = await _read_bounded_body(request)
        try:
            ct_now_b64, tag_now_b64, _ = unpack_ckwb_frame(raw_frame)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=f"Malformed CKWB binary probe frame: {exc}") from exc

        def _eval_wire() -> dict[str, Any]:
            with orchestrator._lock:
                return orchestrator.engine.cloud_eval_wire(
                    user_id=x_user_id,
                    circuit_mode=x_circuit_mode,
                    tamper_mode=x_tamper_mode,
                    ct_now_b64=ct_now_b64,
                    tag_now_b64=tag_now_b64,
                )

        res = await asyncio.to_thread(_eval_wire)
        if not res.get("ok"):
            raise HTTPException(status_code=400, detail=res.get("error", "Cloud binary evaluation failed"))
        out_frame = pack_ckwb_frame(res["ct_out_b64"], res["tag_out_b64"], compress=x_compress)
        return Response(
            content=out_frame,
            media_type="application/octet-stream",
            headers={
                "X-Ckks-Deserialize-Ms": f"{float(res.get('deserialize_ms', 0.0)):.3f}",
                "X-Ckks-Eval-Ms": f"{float(res.get('server_blind_eval_ms', 0.0)):.3f}",
                "X-Ckks-Serialize-Ms": f"{float(res.get('serialize_ms', 0.0)):.3f}",
                "X-Ckks-Tamper-Applied": str(res.get("tamper_mode", "none")),
                "X-Ckks-Ct-Out-Bytes": str(res.get("ct_out_bytes", 0)),
                "X-Ckks-Tag-Out-Bytes": str(res.get("tag_out_bytes", 0)),
            },
        )

    return router, state
