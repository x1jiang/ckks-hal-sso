"""Standalone Clinical Workstation Agent (Phase B: True Client-Cloud Wire Split).

All sensitive material stays strictly inside this workstation process:
- sk_CKKS (OpenFHE 128-bit PQ secret decryption key)
- sk_HAL  (Hardened CF13 t=3 parallel RNS MAC keys & PRF keys)
- ES256 and NIST FIPS 204 ML-DSA-65 DPoP hardware/keystore-bound private keys (RFC 9449)
- Ephemeral NIST P-256 UPPRESSO blinding scalar r

Only serialized RNS ciphertexts, HAL tags, and blinded P-256 points leave the device.
Supports both compact binary CKWB v1 framing (-25% wire bytes) and JSON Base64 transport.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import secrets
import sys
import time
from pathlib import Path
from typing import Any, Literal

import httpx
from cryptography.hazmat.primitives.asymmetric import ec, mldsa

REPO_ROOT = Path(__file__).resolve().parent.parent
WEBAPP_DIR = REPO_ROOT / "webapp"
if str(WEBAPP_DIR) not in sys.path:
    sys.path.insert(0, str(WEBAPP_DIR))

from sso_protocol import (  # noqa: E402
    NativeCkksHalEngine,
    _P256_N,
    _p256_scalar_mul,
    b64url_decode,
    b64url_encode,
    ec_public_key_to_jwk,
    jwk_to_public_key,
    mldsa_public_key_to_jwk,
    p256_compress,
    p256_hash_to_point,
    pack_ckwb_frame,
    scale_for_ckks,
    sign_jwt,
    unpack_ckwb_frame,
    validate_context_vec,
    verify_jwt,
)
from oidc_provider import _p256_decompress  # noqa: E402

try:
    from client_agent.collectors import collect_live_workstation_signals
    from client_agent.keystore import WorkstationKeyStore
except ImportError:
    from collectors import collect_live_workstation_signals  # type: ignore[no-redef]
    from keystore import WorkstationKeyStore  # type: ignore[no-redef]


DEFAULT_NORMAL_BASELINE = [0.96, 0.98, 0.92, 0.90, 0.97]
DEFAULT_NORMAL_PROBE = [0.95, 0.98, 0.93, 0.91, 0.97]
DEFAULT_STOLEN_PROBE = [0.08, 0.22, 0.05, 0.16, 0.28]


class WorkstationAgent:
    """Trusted clinician workstation crypto agent talking to untrusted cloud + OIDC IdP over HTTP."""

    def __init__(
        self,
        quantum_security: bool = True,
        engine: NativeCkksHalEngine | None = None,
        init_engine: bool = True,
        keystore: WorkstationKeyStore | None = None,
    ) -> None:
        self.engine = engine or NativeCkksHalEngine()
        self.engine_status = self.engine.init(quantum_security=quantum_security) if init_engine else {}
        self.keystore = keystore
        if keystore is not None:
            self.dpop_priv, self.dpop_mldsa_priv, self.keystore_meta = keystore.load_or_create_signing_keys()
        else:
            self.dpop_priv = ec.generate_private_key(ec.SECP256R1())
            self.dpop_mldsa_priv = mldsa.MLDSA65PrivateKey.generate()
            self.keystore_meta = {"loaded_from_sealed_vault": False, "backend": "ephemeral_memory"}
        self.dpop_pub = self.dpop_priv.public_key()
        self.dpop_jwk = ec_public_key_to_jwk(self.dpop_pub)
        self.dpop_mldsa_pub = self.dpop_mldsa_priv.public_key()
        self.dpop_mldsa_jwk = mldsa_public_key_to_jwk(self.dpop_mldsa_pub)
        self.enrolled_datasets: dict[str, str] = {}

    def _dpop_material(
        self, signature_alg: str
    ) -> tuple[str, ec.EllipticCurvePrivateKey | mldsa.MLDSA65PrivateKey, dict[str, str]]:
        if signature_alg == "ML-DSA-65":
            return "ML-DSA-65", self.dpop_mldsa_priv, self.dpop_mldsa_jwk
        return "ES256", self.dpop_priv, self.dpop_jwk

    def enroll(
        self,
        *,
        user_id: str,
        baseline_signals: list[float],
        cloud_client: httpx.Client,
        dataset_id_enroll: str | None = None,
        wire_format: Literal["binary", "json_b64"] = "binary",
        compress: bool = False,
    ) -> dict[str, Any]:
        """Generate sk_CKKS + sk_HAL locally and upload ONLY encrypted (ct_base, tag_base) to cloud."""
        raw = validate_context_vec(baseline_signals)
        scaled = scale_for_ckks(raw)
        d_enroll = dataset_id_enroll or f"D_ENROLL_{user_id}_{secrets.token_hex(4)}"

        local_enr = self.engine.client_enroll_wire(user_id, d_enroll, scaled)
        if not local_enr.get("ok"):
            raise RuntimeError(local_enr.get("error", "Local workstation enroll failed"))
        self.enrolled_datasets[user_id] = d_enroll

        json_payload_bytes = len(
            json.dumps(
                {
                    "user_id": user_id,
                    "ct_base_b64": local_enr["ct_base_b64"],
                    "tag_base_b64": local_enr["tag_base_b64"],
                },
                separators=(",", ":"),
            ).encode("ascii")
        )

        if wire_format == "binary":
            frame = pack_ckwb_frame(local_enr["ct_base_b64"], local_enr["tag_base_b64"], compress=compress)
            resp = cloud_client.post(
                "/api/cloud/enroll-bin",
                content=frame,
                headers={
                    "Content-Type": "application/octet-stream",
                    "X-Ckks-User-Id": user_id,
                },
            )
            resp.raise_for_status()
            cloud_res = resp.json()
            transport_upload_bytes = len(frame)
        else:
            resp = cloud_client.post(
                "/api/cloud/enroll",
                json={
                    "user_id": user_id,
                    "ct_base_b64": local_enr["ct_base_b64"],
                    "tag_base_b64": local_enr["tag_base_b64"],
                },
            )
            resp.raise_for_status()
            cloud_res = resp.json()
            transport_upload_bytes = json_payload_bytes

        return {
            "ok": True,
            "user_id": user_id,
            "enrolled_dataset_id": d_enroll,
            "wire_format": wire_format,
            "workstation_holds_secret_keys": True,
            "cloud_holds_secret_keys": cloud_res.get("cloud_holds_secret_keys", False),
            "wire_bytes": {
                "ct_base_bytes": local_enr["ct_base_bytes"],
                "tag_base_bytes": local_enr["tag_base_bytes"],
                "total_upload_bytes": local_enr["ct_base_bytes"] + local_enr["tag_base_bytes"],
                "transport_upload_bytes": transport_upload_bytes,
                "json_b64_equivalent_bytes": json_payload_bytes,
            },
            "timings_ms": {
                "keygen_ms": local_enr["keygen_ms"],
                "encrypt_ms": local_enr["encrypt_ms"],
                "hal_auth_ms": local_enr["hal_auth_ms"],
                "serialize_ms": local_enr["serialize_ms"],
                "cloud_deserialize_ms": cloud_res["deserialize_ms"],
            },
        }

    def run_wire_split_oidc_login(
        self,
        *,
        user_id: str,
        rp_id: str,
        client_id: str,
        redirect_uri: str,
        probe_signals: list[float],
        cloud_client: httpx.Client,
        idp_client: httpx.Client,
        circuit_mode: str = "squared_diff",
        tamper_mode: str = "none",
        threshold: float | None = None,
        enforcement_mode: str | None = None,
        signature_alg: Literal["ES256", "ML-DSA-65"] = "ES256",
        wire_format: Literal["binary", "json_b64"] = "binary",
        compress: bool = False,
    ) -> dict[str, Any]:
        """Execute full physically separated Zero-Trust OIDC login:
        1. Oblivious P-256 UPPRESSO blinding with IdP (zero plaintext rp_id sent to IdP)
        2. Local CKKS encrypt + HAL Auth -> upload ONLY (ct_now, tag_now) to blind cloud (/api/cloud/eval-bin or /eval)
        3. Local constant-time HAL Verify-Before-Decrypt (294,912 checks over c0,c1,c2) -> Decrypt if valid
        4. OAuth 2.1 Authorization Code + PKCE S256 + RFC 9449 DPoP (ES256 or NIST FIPS 204 ML-DSA-65) + JWKS verification
        """
        t_all0 = time.perf_counter()
        sig_alg, dpop_priv_key, dpop_jwk_obj = self._dpop_material(signature_alg)
        if threshold is None:
            if circuit_mode == "dot_product":
                eff_threshold = 0.78 if (rp_id.startswith("epcs") or client_id == "epcs-portal") else 0.70
            else:
                eff_threshold = 0.10 if (rp_id.startswith("epcs") or client_id == "epcs-portal") else 0.15
        else:
            eff_threshold = float(threshold)

        # Step 1: Oblivious NIST P-256 UPPRESSO blinding (IdP never receives rp_id)
        g_rp = p256_hash_to_point(rp_id)
        r_blind = secrets.randbelow(_P256_N - 1) + 1
        p_blind = _p256_scalar_mul(r_blind, g_rp)
        p_blind_b64u = b64url_encode(p256_compress(p_blind))

        up_resp = idp_client.post(
            "/oauth2/uppresso/blind-eval",
            json={"user_id": user_id, "p_blind_b64u": p_blind_b64u},
        )
        up_resp.raise_for_status()
        up_data = up_resp.json()
        q_blind = _p256_decompress(b64url_decode(up_data["q_blind_b64u"]))
        r_inv = pow(r_blind, _P256_N - 2, _P256_N)
        q_unblind = _p256_scalar_mul(r_inv, q_blind)
        sub_pair = "pair_" + b64url_encode(hashlib.sha256(p256_compress(q_unblind)).digest()[:18])
        rp_opening_ok = (_p256_scalar_mul(r_blind, g_rp) == p_blind) and (_p256_scalar_mul(r_blind, q_unblind) == q_blind)

        # Step 2: Workstation encrypts live 5-signal weighted context & authenticates HAL tag bound to session (Equation 4)
        jti_session = "jti_" + secrets.token_hex(12)
        circuit_hash = hashlib.sha256(
            f"OPENFHE-CKKS-MODE-A|{circuit_mode}|dim={len(probe_signals)}".encode("utf-8")
        ).hexdigest()[:24]
        d_session = hashlib.sha256(
            f"CKKS-HAL-SSO-v1|SESSION|org.healthcenter.clinical-sso|{up_data['sub_blind']}|{jti_session}|{circuit_hash}".encode(
                "utf-8"
            )
        ).hexdigest()
        scaled_probe = scale_for_ckks(validate_context_vec(probe_signals))
        prep = self.engine.client_prepare_probe_wire(user_id, d_session, scaled_probe)
        if not prep.get("ok"):
            raise RuntimeError(prep.get("error", "Workstation probe preparation failed"))

        json_req_bytes = len(
            json.dumps(
                {
                    "user_id": user_id,
                    "circuit_mode": circuit_mode,
                    "tamper_mode": tamper_mode,
                    "ct_now_b64": prep["ct_now_b64"],
                    "tag_now_b64": prep["tag_now_b64"],
                },
                separators=(",", ":"),
            ).encode("ascii")
        )

        # Step 3: Send ONLY (ct_now, tag_now) over HTTP to zero-key blind cloud evaluator
        if wire_format == "binary":
            up_frame = pack_ckwb_frame(prep["ct_now_b64"], prep["tag_now_b64"], compress=compress)
            eval_resp = cloud_client.post(
                "/api/cloud/eval-bin",
                content=up_frame,
                headers={
                    "Content-Type": "application/octet-stream",
                    "X-Ckks-User-Id": user_id,
                    "X-Ckks-Circuit": circuit_mode,
                    "X-Ckks-Tamper": tamper_mode,
                    "X-Ckks-Compress": "true" if compress else "false",
                },
            )
            eval_resp.raise_for_status()
            down_frame = eval_resp.content
            ct_out_b64, tag_out_b64, down_stats = unpack_ckwb_frame(down_frame)
            cloud_eval = {
                "cloud_holds_secret_keys": False,
                "ct_out_b64": ct_out_b64,
                "tag_out_b64": tag_out_b64,
                "ct_out_bytes": int(eval_resp.headers.get("X-Ckks-Ct-Out-Bytes") or down_stats["ct_bytes"]),
                "tag_out_bytes": int(eval_resp.headers.get("X-Ckks-Tag-Out-Bytes") or down_stats["tag_bytes"]),
                "deserialize_ms": float(eval_resp.headers.get("X-Ckks-Deserialize-Ms", "0.0")),
                "server_blind_eval_ms": float(eval_resp.headers.get("X-Ckks-Eval-Ms", "0.0")),
                "serialize_ms": float(eval_resp.headers.get("X-Ckks-Serialize-Ms", "0.0")),
            }
            transport_up_bytes = len(up_frame)
            transport_down_bytes = len(down_frame)
            json_resp_equiv_bytes = len(
                json.dumps(
                    {"ct_out_b64": ct_out_b64, "tag_out_b64": tag_out_b64},
                    separators=(",", ":"),
                ).encode("ascii")
            )
        else:
            eval_resp = cloud_client.post(
                "/api/cloud/eval",
                json={
                    "user_id": user_id,
                    "circuit_mode": circuit_mode,
                    "tamper_mode": tamper_mode,
                    "ct_now_b64": prep["ct_now_b64"],
                    "tag_now_b64": prep["tag_now_b64"],
                },
            )
            eval_resp.raise_for_status()
            cloud_eval = eval_resp.json()
            transport_up_bytes = len(eval_resp.request.content)
            transport_down_bytes = len(eval_resp.content)
            json_resp_equiv_bytes = transport_down_bytes

        # Step 4: Workstation runs constant-time HAL Verify-Before-Decrypt (294,912 checks over c0,c1,c2)
        ver = self.engine.client_verify_decrypt_wire(
            user_id=user_id,
            dataset_id_session=d_session,
            circuit_mode=circuit_mode,
            threshold=eff_threshold,
            ct_out_b64=cloud_eval["ct_out_b64"],
            tag_out_b64=cloud_eval["tag_out_b64"],
        )
        if not ver.get("ok"):
            raise RuntimeError(ver.get("error", "Workstation verify/decrypt failed"))

        crypto_total_ms = (
            prep["encrypt_ms"]
            + prep["hal_auth_ms"]
            + cloud_eval["server_blind_eval_ms"]
            + ver["client_hal_verify_ms"]
            + ver["client_ckks_decrypt_ms"]
        )

        # Step 5: OAuth 2.1 + PKCE S256 Authorization Request to OIDC IdP
        code_verifier = b64url_encode(secrets.token_bytes(32))
        code_challenge = b64url_encode(hashlib.sha256(code_verifier.encode("ascii")).digest())
        nonce = secrets.token_urlsafe(16)
        state_val = secrets.token_urlsafe(12)

        # Sign workstation attestation JWT with ES256 or NIST FIPS 204 ML-DSA-65
        now_att = int(time.time())
        agent_attestation_jwt = sign_jwt(
            {"alg": sig_alg, "typ": "ckks-hal-attest+jwt", "jwk": dpop_jwk_obj},
            {
                "jti": secrets.token_hex(12),
                "iat": now_att,
                "exp": now_att + 120,
                "user_id": user_id,
                "code_challenge": code_challenge,
                "uppresso_pid_rp": up_data["uppresso_pid_rp"],
                "uppresso_sub_blind": up_data["sub_blind"],
                "dataset_id_enrolled": self.enrolled_datasets.get(user_id, ""),
                "dataset_id_session": d_session,
                "circuit_mode": circuit_mode,
                "threshold": eff_threshold,
                "hal_verified": ver["hal_verified"],
                "decrypt_invoked": ver["decrypt_invoked"],
                "auth_granted": ver["auth_granted"],
                "hal_total_checks": ver["hal_total_checks"],
                "total_ms": round(crypto_total_ms, 3),
            },
            dpop_priv_key,
        )

        auth_payload = {
            "client_id": client_id,
            "redirect_uri": redirect_uri,
            "response_type": "code",
            "scope": "openid profile clinical_risk",
            "state": state_val,
            "nonce": nonce,
            "code_challenge": code_challenge,
            "code_challenge_method": "S256",
            "user_id": user_id,
            "circuit_mode": circuit_mode,
            "threshold": eff_threshold,
            "enforcement_mode": enforcement_mode,
            "signature_alg": sig_alg,
            "uppresso_pid_rp": up_data["uppresso_pid_rp"],
            "uppresso_sub_blind": up_data["sub_blind"],
            "agent_attestation_jwt": agent_attestation_jwt,
        }
        auth_resp = idp_client.post("/oauth2/authorize", json=auth_payload)
        auth_data = auth_resp.json()

        token_data: dict[str, Any] | None = None
        id_token_verified = False
        id_token_claims: dict[str, Any] = {}
        userinfo_data: dict[str, Any] | None = None

        if auth_resp.status_code == 200 and auth_data.get("ok"):
            base_url = str(idp_client.base_url).rstrip("/")
            token_htu = f"{base_url}/oauth2/token"
            dpop_jwt = sign_jwt(
                {"alg": sig_alg, "typ": "dpop+jwt", "jwk": dpop_jwk_obj},
                {"jti": secrets.token_hex(12), "htm": "POST", "htu": token_htu, "iat": int(time.time())},
                dpop_priv_key,
            )
            tok_resp = idp_client.post(
                "/oauth2/token",
                headers={"DPoP": dpop_jwt},
                json={
                    "grant_type": "authorization_code",
                    "code": auth_data["code"],
                    "redirect_uri": redirect_uri,
                    "client_id": client_id,
                    "code_verifier": code_verifier,
                },
            )
            tok_resp.raise_for_status()
            token_data = tok_resp.json()

            # Verify id_token signature directly against published /oauth2/jwks.json (ES256 or ML-DSA-65)
            jwks = idp_client.get("/oauth2/jwks.json").json()
            key_map: dict[str, Any] = {}
            for k_entry in jwks.get("keys", []):
                k_alg = k_entry.get("alg", "ES256")
                key_map[k_alg] = jwk_to_public_key(k_entry)
            id_token_verified, _, id_token_claims, _ = verify_jwt(token_data["id_token"], key_map)

            # Build RFC 9449 section 7 DPoP proof for /oauth2/userinfo (includes ath = SHA-256(access_token))
            userinfo_htu = f"{base_url}/oauth2/userinfo"
            ath = b64url_encode(hashlib.sha256(token_data["access_token"].encode("ascii")).digest())
            ui_dpop_jwt = sign_jwt(
                {"alg": sig_alg, "typ": "dpop+jwt", "jwk": dpop_jwk_obj},
                {
                    "jti": secrets.token_hex(12),
                    "htm": "GET",
                    "htu": userinfo_htu,
                    "ath": ath,
                    "iat": int(time.time()),
                },
                dpop_priv_key,
            )
            ui_resp = idp_client.get(
                "/oauth2/userinfo",
                headers={
                    "Authorization": f"DPoP {token_data['access_token']}",
                    "DPoP": ui_dpop_jwt,
                },
            )
            ui_resp.raise_for_status()
            userinfo_data = ui_resp.json()

        e2e_ms = (time.perf_counter() - t_all0) * 1000.0
        json_total_equiv = json_req_bytes + json_resp_equiv_bytes
        transport_total = transport_up_bytes + transport_down_bytes
        return {
            "ok": True,
            "wire_split": True,
            "wire_format": wire_format,
            "signature_alg": sig_alg,
            "signature_pq_safe": sig_alg == "ML-DSA-65",
            "keystore": self.keystore_meta,
            "cloud_holds_secret_keys": cloud_eval.get("cloud_holds_secret_keys", False),
            "idp_observed_plaintext_rp": up_data.get("idp_observed_plaintext_rp", False),
            "idp_uppresso_blind_eval_saw_rp": False,
            "oidc_authorize_saw_client_id": True,
            "uppresso": {
                "pid_rp": up_data["uppresso_pid_rp"],
                "sub_blind": up_data["sub_blind"],
                "sub_pair_unblinded": sub_pair,
                "rp_opening_verified": rp_opening_ok,
            },
            "workstation_verify": ver,
            "oidc_authorize": auth_data,
            "oidc_token_issued": token_data is not None,
            "id_token_jwks_verified": id_token_verified,
            "id_token_aud_matches_client_id": id_token_claims.get("aud") == client_id if token_data else False,
            "id_token_claims": id_token_claims,
            "sd_jwt": str((token_data or {}).get("sd_jwt") or ""),
            "userinfo": userinfo_data,
            "wire_bytes": {
                "ct_now_bytes": prep["ct_now_bytes"],
                "tag_now_bytes": prep["tag_now_bytes"],
                "ct_out_bytes": cloud_eval["ct_out_bytes"],
                "tag_out_bytes": cloud_eval["tag_out_bytes"],
                "upload_total_bytes": prep["ct_now_bytes"] + prep["tag_now_bytes"],
                "download_total_bytes": cloud_eval["ct_out_bytes"] + cloud_eval["tag_out_bytes"],
                "transport_upload_bytes": transport_up_bytes,
                "transport_download_bytes": transport_down_bytes,
                "transport_total_bytes": transport_total,
                "json_b64_equivalent_total_bytes": json_total_equiv,
                "wire_savings_pct": round((1.0 - transport_total / max(json_total_equiv, 1)) * 100.0, 2),
            },
            "timings_ms": {
                "workstation_encrypt_ms": prep["encrypt_ms"],
                "workstation_hal_auth_ms": prep["hal_auth_ms"],
                "workstation_serialize_ms": prep["serialize_ms"],
                "cloud_deserialize_ms": cloud_eval["deserialize_ms"],
                "cloud_blind_eval_ms": cloud_eval["server_blind_eval_ms"],
                "cloud_serialize_ms": cloud_eval["serialize_ms"],
                "workstation_deserialize_ms": ver["deserialize_ms"],
                "workstation_hal_verify_ms": ver["client_hal_verify_ms"],
                "workstation_decrypt_ms": ver["client_ckks_decrypt_ms"],
                "crypto_compute_total_ms": round(crypto_total_ms, 3),
                "e2e_http_total_ms": round(e2e_ms, 2),
            },
        }


def build_local_daemon_app(cloud_url: str, idp_url: str, use_keystore: bool = False):
    """Lightweight localhost workstation helper for browser extensions / MDM deployments."""
    from fastapi import FastAPI
    from pydantic import BaseModel, Field

    daemon = FastAPI(title="CKKS-HAL-SSO Workstation Agent (Localhost)", version="1.2.2")
    ks = WorkstationKeyStore() if use_keystore else None
    agent = WorkstationAgent(quantum_security=True, keystore=ks)
    enrolled_users: set[str] = set()

    class DaemonLoginReq(BaseModel):
        user_id: str = "dr.chen"
        rp_id: str = "redcap.healthcenter.example"
        client_id: str = "redcap-enclave"
        redirect_uri: str = "http://127.0.0.1:8787/callback"
        probe_signals: list[float] = Field(default_factory=lambda: list(DEFAULT_NORMAL_PROBE))
        baseline_signals: list[float] = Field(default_factory=lambda: list(DEFAULT_NORMAL_BASELINE))
        force_reenroll: bool = False
        circuit_mode: str = "squared_diff"
        tamper_mode: str = "none"
        threshold: float | None = None
        enforcement_mode: str | None = None
        signature_alg: Literal["ES256", "ML-DSA-65"] = "ES256"
        wire_format: Literal["binary", "json_b64"] = "binary"

    @daemon.get("/healthz")
    def healthz() -> dict[str, Any]:
        return {
            "ok": True,
            "role": "workstation_agent",
            "holds_secret_keys_locally": True,
            "keystore": agent.keystore_meta,
        }

    @daemon.get("/agent/signals")
    def agent_signals() -> dict[str, Any]:
        """Collect all 5 real local OS workstation signals at t = 0 (never sent plaintext to cloud)."""
        return collect_live_workstation_signals(dpop_key_present=True)

    @daemon.post("/agent/login")
    def agent_login(req: DaemonLoginReq) -> dict[str, Any]:
        with httpx.Client(base_url=cloud_url, timeout=30.0) as cloud_c, httpx.Client(
            base_url=idp_url, timeout=30.0
        ) as idp_c:
            if req.force_reenroll or req.user_id not in enrolled_users:
                agent.enroll(
                    user_id=req.user_id,
                    baseline_signals=req.baseline_signals,
                    cloud_client=cloud_c,
                    wire_format=req.wire_format,
                )
                enrolled_users.add(req.user_id)
            return agent.run_wire_split_oidc_login(
                user_id=req.user_id,
                rp_id=req.rp_id,
                client_id=req.client_id,
                redirect_uri=req.redirect_uri,
                probe_signals=req.probe_signals,
                cloud_client=cloud_c,
                idp_client=idp_c,
                circuit_mode=req.circuit_mode,
                tamper_mode=req.tamper_mode,
                threshold=req.threshold,
                enforcement_mode=req.enforcement_mode,
                signature_alg=req.signature_alg,
                wire_format=req.wire_format,
            )

    return daemon


def main() -> None:
    parser = argparse.ArgumentParser(description="CKKS-HAL-SSO Standalone Workstation Agent")
    sub = parser.add_subparsers(dest="cmd", required=True)

    collect_p = sub.add_parser("collect", help="Probe and print the 5 live local OS workstation signals (t = 0)")
    collect_p.add_argument("--no-dpop", action="store_true", help="Simulate missing local DPoP hardware key")

    ks_p = sub.add_parser("keystore", help="Inspect or initialize sealed AES-256-GCM OS Keychain workstation keys")
    ks_p.add_argument("--vault-dir", default=None, help="Optional custom vault directory")
    ks_p.add_argument("--account", default="default-clinician-workstation")

    demo_p = sub.add_parser("demo", help="Run a live wire-split enroll + OIDC login against cloud + IdP servers")
    demo_p.add_argument("--cloud-url", default="http://127.0.0.1:8081")
    demo_p.add_argument("--idp-url", default="http://127.0.0.1:8080")
    demo_p.add_argument("--user", default="dr.chen")
    demo_p.add_argument("--rp", default="redcap.healthcenter.example")
    demo_p.add_argument("--client-id", default="redcap-enclave")
    demo_p.add_argument("--tamper", default="none")
    demo_p.add_argument("--mode", default=None, choices=[None, "enforce", "shadow"])
    demo_p.add_argument("--sig-alg", default="ES256", choices=["ES256", "ML-DSA-65"])
    demo_p.add_argument("--wire-format", default="binary", choices=["binary", "json_b64"])
    demo_p.add_argument("--use-keystore", action="store_true", help="Seal/load DPoP keys via WorkstationKeyStore")
    demo_p.add_argument(
        "--live-signals",
        action="store_true",
        help="Collect all 5 signals live from this workstation OS instead of using synthetic preset vectors",
    )

    serve_p = sub.add_parser("serve", help="Run localhost workstation daemon for browser extensions / MDM")
    serve_p.add_argument("--host", default="127.0.0.1")
    serve_p.add_argument("--port", type=int, default=8787)
    serve_p.add_argument("--cloud-url", default="http://127.0.0.1:8081")
    serve_p.add_argument("--idp-url", default="http://127.0.0.1:8080")
    serve_p.add_argument("--use-keystore", action="store_true")

    args = parser.parse_args()
    if args.cmd == "collect":
        print(json.dumps(collect_live_workstation_signals(dpop_key_present=not args.no_dpop), indent=2))
    elif args.cmd == "keystore":
        ks = WorkstationKeyStore(vault_dir=Path(args.vault_dir) if args.vault_dir else None, account=args.account)
        es_priv, pq_priv, meta = ks.load_or_create_signing_keys()
        print(
            json.dumps(
                {
                    "ok": True,
                    "keystore": meta,
                    "es256_jwk": ec_public_key_to_jwk(es_priv.public_key()),
                    "mldsa65_pub_prefix": mldsa_public_key_to_jwk(pq_priv.public_key())["pub"][:32] + "...",
                },
                indent=2,
            )
        )
    elif args.cmd == "demo":
        ks = WorkstationKeyStore() if args.use_keystore else None
        agent = WorkstationAgent(quantum_security=True, keystore=ks)
        live_snap = collect_live_workstation_signals(dpop_key_present=True) if args.live_signals else None
        base_vec = live_snap["vector"] if live_snap else DEFAULT_NORMAL_BASELINE
        probe_vec = collect_live_workstation_signals(dpop_key_present=True)["vector"] if args.live_signals else DEFAULT_NORMAL_PROBE
        with httpx.Client(base_url=args.cloud_url, timeout=30.0) as cloud_c, httpx.Client(
            base_url=args.idp_url, timeout=30.0
        ) as idp_c:
            enr = agent.enroll(
                user_id=args.user,
                baseline_signals=base_vec,
                cloud_client=cloud_c,
                wire_format=args.wire_format,
            )
            res = agent.run_wire_split_oidc_login(
                user_id=args.user,
                rp_id=args.rp,
                client_id=args.client_id,
                redirect_uri="http://127.0.0.1:8787/callback",
                probe_signals=probe_vec,
                cloud_client=cloud_c,
                idp_client=idp_c,
                tamper_mode=args.tamper,
                enforcement_mode=args.mode,
                signature_alg=args.sig_alg,
                wire_format=args.wire_format,
            )
        out: dict[str, Any] = {"enroll": enr, "login": res}
        if live_snap:
            out["live_os_telemetry"] = live_snap
        print(json.dumps(out, indent=2))
    elif args.cmd == "serve":
        import uvicorn

        uvicorn.run(
            build_local_daemon_app(args.cloud_url, args.idp_url, use_keystore=args.use_keystore),
            host=args.host,
            port=args.port,
        )


if __name__ == "__main__":
    main()
