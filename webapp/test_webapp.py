"""End-to-end integration and security regression tests for Healthcare Zero-Trust CKKS-HAL-SSO."""

import concurrent.futures

import pytest
from cryptography.hazmat.primitives.asymmetric import ec
from fastapi.testclient import TestClient

from app import app, orchestrator
from sso_protocol import (
    ec_public_key_to_jwk,
    jwk_to_ec_public_key,
    sign_es256_jwt,
    validate_context_vec,
    verify_es256_jwt,
)

client = TestClient(app)


def test_status_meets_he_standard_128_quantum():
    r = client.get("/api/status")
    assert r.status_code == 200
    body = r.json()
    eng = body["engine"]
    assert eng["openfhe_version"] == "1.6.1"
    assert eng["scheme"] == "CKKSRNS"
    assert eng["security_level"] == "HEStd_128_quantum"
    assert eng["meets_he_std_128_quantum"] is True
    assert eng["meets_he_std_128_classic"] is True
    assert eng["total_log2_q"] <= eng["he_std_max_log2_q_quantum"]
    assert eng["hal_soundness_bits"] >= 128.0
    assert len(body["context_signals"]) == 5
    assert "ops.healthcenter.example" in body["relying_parties"]
    assert "epcs.healthcenter.example" in body["relying_parties"]


def test_honest_sso_login_and_uppresso_pairwise_unlinkability():
    r_ehr = client.post(
        "/api/sso/login",
        json={
            "user_id": "dr.chen",
            "rp_id": "ehr.healthcenter.example",
            "probe_scenario": "normal_shift",
            "circuit_mode": "squared_diff",
            "tamper_mode": "none",
            "threshold": 0.15,
        },
    )
    assert r_ehr.status_code == 200
    d_ehr = r_ehr.json()
    assert d_ehr["outcome"] == "SSO_AUTHENTICATED"
    assert d_ehr["sso"]["dpop_verified"] is True
    assert d_ehr["crypto"]["hal_verified"] is True
    assert d_ehr["crypto"]["decrypt_invoked"] is True
    assert d_ehr["crypto"]["ckks_abs_error"] < 1e-4
    assert d_ehr["sd_jwt"] is not None
    assert d_ehr["sd_jwt"]["disclosed_claim"]["clinical_risk_cleared"] is True
    assert d_ehr["sd_jwt"]["disclosed_claim"]["raw_location_or_shift_shared"] is False
    assert d_ehr["sd_jwt"]["claims"]["hipaa_auth_rule"] == "45 CFR 164.312(d)"
    assert d_ehr["sd_jwt"]["claims"]["raw_context_telemetry_exposed_to_cloud"] is False
    assert len(d_ehr["vectors"]["enrolled"]) == 5
    assert len(d_ehr["vectors"]["probe"]) == 5

    r_ops = client.post(
        "/api/sso/login",
        json={
            "user_id": "dr.chen",
            "rp_id": "ops.healthcenter.example",
            "probe_scenario": "normal_shift",
            "circuit_mode": "dot_product",
            "tamper_mode": "none",
            "threshold": 0.70,
        },
    )
    assert r_ops.status_code == 200
    d_ops = r_ops.json()
    assert d_ops["outcome"] == "SSO_AUTHENTICATED"
    assert d_ehr["sso"]["pairwise_sub"] != d_ops["sso"]["pairwise_sub"]
    assert d_ehr["sso"]["uppresso_blinded_pid_rp"] != d_ops["sso"]["uppresso_blinded_pid_rp"]


def test_custom_context_sliders_trigger_high_risk_block():
    # External IP (5%), unmanaged host (25%), no badge (5%), 3 AM (15%), untrusted proxy (30%) -> high risk deviation
    r = client.post(
        "/api/sso/login",
        json={
            "user_id": "dr.chen",
            "rp_id": "epcs.healthcenter.example",
            "context_signals": [0.05, 0.25, 0.05, 0.15, 0.30],
            "circuit_mode": "squared_diff",
            "tamper_mode": "none",
            "threshold": 0.15,
        },
    )
    assert r.status_code == 200
    d = r.json()
    assert d["outcome"] == "REJECTED_HIGH_RISK"
    assert d["crypto"]["hal_verified"] is True
    assert d["crypto"]["decrypt_invoked"] is True
    assert d["crypto"]["auth_granted"] is False
    assert d["sd_jwt"] is None


def test_stolen_account_rejected_honestly():
    r = client.post(
        "/api/sso/login",
        json={
            "user_id": "dr.chen",
            "rp_id": "ehr.healthcenter.example",
            "probe_scenario": "stolen_account",
            "circuit_mode": "squared_diff",
            "tamper_mode": "none",
            "threshold": 0.15,
        },
    )
    assert r.status_code == 200
    d = r.json()
    assert d["outcome"] == "REJECTED_HIGH_RISK"
    assert d["crypto"]["hal_verified"] is True
    assert d["crypto"]["decrypt_invoked"] is True
    assert d["crypto"]["auth_granted"] is False
    assert d["sd_jwt"] is None


def test_all_hal_tamper_attacks_abort_before_decrypt():
    for attack in ["bitflip_ciphertext", "bitflip_c1", "bitflip_c2", "forge_score_zero", "replay_session", "tamper_tag"]:
        r = client.post(
            "/api/sso/login",
            json={
                "user_id": "dr.chen",
                "rp_id": "epcs.healthcenter.example",
                "probe_scenario": "stolen_account" if attack in ("forge_score_zero", "replay_session") else "normal_shift",
                "circuit_mode": "squared_diff",
                "tamper_mode": attack,
                "threshold": 0.15,
            },
        )
        assert r.status_code == 200
        d = r.json()
        assert d["outcome"] == "BLOCKED_AT_HAL_VERIFY", f"Attack {attack} was not blocked!"
        assert d["crypto"]["hal_verified"] is False
        assert d["crypto"]["hal_poly_components_checked"] == 3
        assert d["crypto"]["hal_total_checks"] == 294912
        assert d["crypto"]["decrypt_invoked"] is False, f"OpenFHE::Decrypt ran during {attack}!"
        assert d["sd_jwt"] is None


def test_oblivious_p256_uppresso_blindness_and_determinism():
    """Verify IdP never receives plaintext rp_id, yet unblinded sub_pair is deterministic per RP and distinct across RPs."""
    r1 = client.post(
        "/api/sso/login",
        json={"user_id": "dr.chen", "rp_id": "ehr.healthcenter.example", "probe_scenario": "normal_shift"},
    ).json()
    r2 = client.post(
        "/api/sso/login",
        json={"user_id": "dr.chen", "rp_id": "ehr.healthcenter.example", "probe_scenario": "normal_shift"},
    ).json()
    r_epcs = client.post(
        "/api/sso/login",
        json={"user_id": "dr.chen", "rp_id": "epcs.healthcenter.example", "probe_scenario": "normal_shift"},
    ).json()
    assert r1["sso"]["idp_observed_plaintext_rp"] is False
    assert r1["sso"]["uppresso_rp_opening_verified"] is True
    # Plaintext rp_id must NOT appear in IdP-signed access token or SD-JWT claims
    assert r1["sd_jwt"]["claims"]["aud"] == r1["sso"]["uppresso_blinded_pid_rp"]
    assert "ehr.healthcenter.example" not in str(r1["sd_jwt"]["claims"])
    assert "ehr.healthcenter.example" not in str(r1["sso"]["access_token_claims"])
    # Fresh blinding each login -> different PID_RP at IdP, SAME deterministic unblinded sub_pair at EHR!
    assert r1["sso"]["uppresso_blinded_pid_rp"] != r2["sso"]["uppresso_blinded_pid_rp"]
    assert r1["sso"]["pairwise_sub"] == r2["sso"]["pairwise_sub"]
    # Different portal -> different unblinded sub_pair!
    assert r1["sso"]["pairwise_sub"] != r_epcs["sso"]["pairwise_sub"]


def test_html_routes_and_simplified_explanation():
    for route in ["/", "/overview", "/eli5"]:
        r_get = client.get(route)
        assert r_get.status_code == 200
        r_head = client.head(route)
        assert r_head.status_code == 200
    assert "Simplified Explanation" in client.get("/overview").text
    assert "Simplified explanation" in client.get("/").text
    assert "cm9w9xrkqk5no" in client.get("/overview").text
    assert "ELI5" not in client.get("/").text
    assert "ELI5" not in client.get("/overview").text


def test_forged_dpop_token_fails_closed_before_openfhe():
    r = client.post(
        "/api/sso/login",
        json={
            "user_id": "dr.chen",
            "rp_id": "redcap.healthcenter.example",
            "probe_scenario": "normal_shift",
            "circuit_mode": "squared_diff",
            "tamper_mode": "forged_dpop",
            "threshold": 0.15,
        },
    )
    assert r.status_code == 200
    d = r.json()
    assert d["outcome"] == "BLOCKED_AT_DPOP_GATE"
    assert d["sso"]["dpop_verified"] is False
    assert d["crypto"] is None
    assert d["sd_jwt"] is None


def test_jwt_and_jwk_strict_validation():
    import json
    from sso_protocol import b64url_encode

    priv = ec.generate_private_key(ec.SECP256R1())
    pub = priv.public_key()
    with pytest.raises(ValueError, match="alg"):
        sign_es256_jwt({"alg": "none", "typ": "at+jwt"}, {"sub": "a"}, priv)
    # Also verify that a manually crafted alg=none token is rejected by verify_es256_jwt
    h_none = b64url_encode(json.dumps({"alg": "none", "typ": "at+jwt"}).encode())
    p_none = b64url_encode(json.dumps({"sub": "a"}).encode())
    bad_alg_tok = f"{h_none}.{p_none}."
    ok, _, _, msg = verify_es256_jwt(bad_alg_tok, pub, expected_typ="at+jwt")
    assert not ok and "alg" in msg.lower()

    bad_typ_tok = sign_es256_jwt({"alg": "ES256", "typ": "wrong"}, {"sub": "a"}, priv)
    ok, _, _, msg = verify_es256_jwt(bad_typ_tok, pub, expected_typ="at+jwt")
    assert not ok and "typ" in msg.lower()

    jwk = ec_public_key_to_jwk(pub)
    jwk["crv"] = "P-384"
    with pytest.raises(ValueError):
        jwk_to_ec_public_key(jwk)


def test_non_finite_vector_rejected():
    with pytest.raises(ValueError):
        validate_context_vec([0.9, float("nan"), 0.5, 0.8])
    with pytest.raises(ValueError):
        validate_context_vec([0.9, float("inf"), 0.5, 0.8])


def test_new_clinician_enrollment_and_stolen_account_handling():
    vec5 = [0.92, 0.95, 0.88, 0.87, 0.96]
    r_enr = client.post("/api/enroll", json={"user_id": "dr.kim", "display_name": "Dr. Grace Kim, MD", "embedding": vec5})
    assert r_enr.status_code == 200
    assert r_enr.json()["enrolled"]["embedding_dim"] == 5

    r_ok = client.post("/api/sso/login", json={"user_id": "dr.kim", "rp_id": "ehr.healthcenter.example", "probe_scenario": "normal_shift"})
    assert r_ok.status_code == 200
    assert r_ok.json()["outcome"] == "SSO_AUTHENTICATED"
    assert r_ok.json()["crypto"]["embedding_dim"] == 5

    r_high = client.post("/api/sso/login", json={"user_id": "dr.kim", "rp_id": "ehr.healthcenter.example", "probe_scenario": "stolen_account"})
    assert r_high.status_code == 200
    assert r_high.json()["outcome"] == "REJECTED_HIGH_RISK"


def test_concurrent_reinit_login_and_status_thread_safety():
    def task(i: int) -> bool:
        if i == 3:
            orchestrator.reinitialize(quantum_security=True)
            return True
        if i % 2 == 0:
            st = orchestrator.get_status()
            return "engine" in st and len(st["users"]) >= 2
        res = orchestrator.run_sso_authentication("dr.chen", "ehr.healthcenter.example")
        return res["outcome"] == "SSO_AUTHENTICATED"

    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as ex:
        results = list(ex.map(task, range(10)))
    assert all(results)


def test_overview_guide_and_head_and_hsts():
    r_ov = client.get("/overview", headers={"x-forwarded-proto": "https"})
    assert r_ov.status_code == 200
    assert "How Verifiable Encrypted Clinical SSO Works" in r_ov.text
    assert "max-age=31536000" in r_ov.headers.get("strict-transport-security", "")
    assert 'src="http' not in r_ov.text
    assert "https://www.bbc.com/news/articles/cm9w9xrkqk5no" in r_ov.text

    assert client.head("/").status_code == 200
    assert client.head("/overview").status_code == 200
    assert client.get("/eli5").status_code == 200
    assert client.head("/eli5").status_code == 200


def test_oidc_discovery_jwks_pkce_dpop_and_userinfo():
    import hashlib
    import secrets
    import time

    from cryptography.hazmat.primitives.asymmetric import ec
    from sso_protocol import b64url_encode, ec_public_key_to_jwk, jwk_to_ec_public_key, sign_es256_jwt, verify_es256_jwt

    # 1. Discovery + JWKS
    disc = client.get("/.well-known/openid-configuration")
    assert disc.status_code == 200
    dj = disc.json()
    assert dj["authorization_endpoint"].endswith("/oauth2/authorize")
    assert dj["token_endpoint"].endswith("/oauth2/token")
    assert dj["jwks_uri"].endswith("/oauth2/jwks.json")
    assert "S256" in dj["code_challenge_methods_supported"]
    assert "ES256" in dj["dpop_signing_alg_values_supported"]

    jwks = client.get("/oauth2/jwks.json").json()
    assert len(jwks["keys"]) == 2
    assert {k.get("alg", "ES256") for k in jwks["keys"]} == {"ES256", "ML-DSA-65"}
    idp_pub = jwk_to_ec_public_key(next(k for k in jwks["keys"] if k.get("kty") == "EC"))

    # 2. Interactive GET /oauth2/authorize HTML page renders cleanly
    r_html = client.get(
        "/oauth2/authorize",
        params={"client_id": "entra-eam-pilot", "redirect_uri": "http://127.0.0.1:8787/callback"},
    )
    assert r_html.status_code == 200
    assert "Microsoft Entra ID External Authentication Method" in r_html.text

    # 3. Programmatic POST /oauth2/authorize with PKCE S256
    code_verifier = b64url_encode(secrets.token_bytes(32))
    code_challenge = b64url_encode(hashlib.sha256(code_verifier.encode("ascii")).digest())
    auth = client.post(
        "/oauth2/authorize",
        json={
            "client_id": "redcap-enclave",
            "redirect_uri": "http://127.0.0.1:8787/callback",
            "code_challenge": code_challenge,
            "code_challenge_method": "S256",
            "state": "st_xyz",
            "nonce": "nonce_123",
            "user_id": "dr.chen",
            "probe_scenario": "normal_shift",
            "enforcement_mode": "enforce",
        },
    )
    assert auth.status_code == 200
    aj = auth.json()
    assert aj["ok"] is True
    assert aj["hal_verified"] is True
    assert aj["clinical_risk_cleared"] is True
    code = aj["code"]

    # 4. Wrong PKCE code_verifier is rejected fail-closed
    bad_pkce = client.post(
        "/oauth2/token",
        json={
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": "http://127.0.0.1:8787/callback",
            "client_id": "redcap-enclave",
            "code_verifier": "Z" * 48,
        },
    )
    assert bad_pkce.status_code == 400

    # 5. Valid PKCE + RFC 9449 DPoP proof exchanges code for signed id_token + DPoP access_token
    dpop_priv = ec.generate_private_key(ec.SECP256R1())
    dpop_jwk = ec_public_key_to_jwk(dpop_priv.public_key())
    dpop_jwt = sign_es256_jwt(
        {"alg": "ES256", "typ": "dpop+jwt", "jwk": dpop_jwk},
        {"jti": secrets.token_hex(12), "htm": "POST", "htu": "http://testserver/oauth2/token", "iat": int(time.time())},
        dpop_priv,
    )
    tok = client.post(
        "/oauth2/token",
        headers={"DPoP": dpop_jwt},
        json={
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": "http://127.0.0.1:8787/callback",
            "client_id": "redcap-enclave",
            "code_verifier": code_verifier,
        },
    )
    assert tok.status_code == 200
    tj = tok.json()
    assert tj["token_type"] == "DPoP"
    assert tj["ckks_hal_telemetry"]["dpop_bound"] is True

    ok_sig, _, claims, msg = verify_es256_jwt(tj["id_token"], idp_pub)
    assert ok_sig, msg
    assert claims["nonce"] == "nonce_123"
    assert claims["clinical_risk_cleared"] is True
    assert claims["hal_verified"] is True
    assert claims["hipaa_164_312_d"] == "verified"
    # Verify canonical unlinkable pairwise subject (never raw user_id) and real non-empty RFC 9901 SD-JWT
    assert claims["sub"].startswith("pair_") and "dr.chen" not in claims["sub"]
    assert tj["sd_jwt"].startswith("eyJ") and "~" in tj["sd_jwt"]

    # Verify a forged/malformed workstation attestation JWT is rejected fail-closed (401)
    bad_att = client.post(
        "/oauth2/authorize",
        json={
            "client_id": "redcap-enclave",
            "redirect_uri": "http://127.0.0.1:8787/callback",
            "code_challenge": code_challenge,
            "code_challenge_method": "S256",
            "user_id": "dr.chen",
            "agent_attestation_jwt": "not.a.validjwt",
        },
    )
    assert bad_att.status_code == 401

    # 6. Authorization code replay must fail
    replay = client.post(
        "/oauth2/token",
        json={
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": "http://127.0.0.1:8787/callback",
            "client_id": "redcap-enclave",
            "code_verifier": code_verifier,
        },
    )
    assert replay.status_code == 400

    # 7. RFC 9449 §7: DPoP-bound access token MUST fail without matching DPoP proof + ath
    ui_no_dpop = client.get("/oauth2/userinfo", headers={"Authorization": f"DPoP {tj['access_token']}"})
    assert ui_no_dpop.status_code == 401
    ui_bearer_downgrade = client.get("/oauth2/userinfo", headers={"Authorization": f"Bearer {tj['access_token']}"})
    assert ui_bearer_downgrade.status_code == 401

    # Valid RFC 9449 §7 DPoP proof bound to /oauth2/userinfo + ath succeeds
    ath = b64url_encode(hashlib.sha256(tj["access_token"].encode("ascii")).digest())
    ui_dpop = sign_es256_jwt(
        {"alg": "ES256", "typ": "dpop+jwt", "jwk": dpop_jwk},
        {
            "jti": secrets.token_hex(12),
            "htm": "GET",
            "htu": "http://testserver/oauth2/userinfo",
            "ath": ath,
            "iat": int(time.time()),
        },
        dpop_priv,
    )
    ui = client.get(
        "/oauth2/userinfo",
        headers={"Authorization": f"DPoP {tj['access_token']}", "DPoP": ui_dpop},
    )
    assert ui.status_code == 200
    assert ui.json()["clinical_risk_cleared"] is True

    # 8. Browser HTML form POST /oauth2/authorize with empty code_challenge returns 302 redirect (no 500)
    form_resp = client.post(
        "/oauth2/authorize",
        data={
            "client_id": "entra-eam-pilot",
            "redirect_uri": "http://127.0.0.1:8787/callback",
            "code_challenge": "",
            "user_id": "dr.chen",
            "probe_scenario": "normal_shift",
        },
        follow_redirects=False,
    )
    assert form_resp.status_code == 302
    assert "code=ckks_code_" in form_resp.headers["location"]


def test_oidc_shadow_mode_vs_enforce_and_hal_tamper_invariant():
    import hashlib
    import secrets

    from sso_protocol import b64url_encode

    code_verifier = b64url_encode(secrets.token_bytes(32))
    code_challenge = b64url_encode(hashlib.sha256(code_verifier.encode("ascii")).digest())

    # Enforce mode blocks stolen_account (403)
    r_enf = client.post(
        "/oauth2/authorize",
        json={
            "client_id": "entra-eam-pilot",
            "redirect_uri": "http://127.0.0.1:8787/callback",
            "code_challenge": code_challenge,
            "code_challenge_method": "S256",
            "user_id": "dr.chen",
            "probe_scenario": "stolen_account",
            "enforcement_mode": "enforce",
        },
    )
    assert r_enf.status_code == 403
    assert r_enf.json()["ok"] is False

    # Security invariant: untrusted caller CANNOT downgrade server enforce -> shadow via authorize body
    r_downgrade = client.post(
        "/oauth2/authorize",
        json={
            "client_id": "entra-eam-pilot",
            "redirect_uri": "http://127.0.0.1:8787/callback",
            "code_challenge": code_challenge,
            "code_challenge_method": "S256",
            "user_id": "dr.chen",
            "probe_scenario": "stolen_account",
            "enforcement_mode": "shadow",
        },
    )
    assert r_downgrade.status_code == 403

    # When CKKS_HAL_ADMIN_TOKEN is set, unauthenticated /api/oidc/config toggle is rejected (403)
    import os

    os.environ["CKKS_HAL_ADMIN_TOKEN"] = "test-secret-admin-tok"
    try:
        assert client.post("/api/oidc/config", json={"enforcement_mode": "shadow"}).status_code == 403
        cfg = client.post(
            "/api/oidc/config",
            headers={"X-Admin-Token": "test-secret-admin-tok"},
            json={"enforcement_mode": "shadow"},
        )
        assert cfg.status_code == 200 and cfg.json()["enforcement_mode"] == "shadow"
    finally:
        os.environ.pop("CKKS_HAL_ADMIN_TOKEN", None)

    try:
        # Shadow mode allows honest-but-high-risk login while logging shadow_would_block=True
        r_sh = client.post(
            "/oauth2/authorize",
            json={
                "client_id": "entra-eam-pilot",
                "redirect_uri": "http://127.0.0.1:8787/callback",
                "code_challenge": code_challenge,
                "code_challenge_method": "S256",
                "user_id": "dr.chen",
                "probe_scenario": "stolen_account",
            },
        )
        assert r_sh.status_code == 200
        shj = r_sh.json()
        assert shj["ok"] is True
        assert shj["enforcement_mode"] == "shadow"
        assert shj["hal_verified"] is True
        assert shj["clinical_risk_cleared"] is False
        assert shj["shadow_would_block"] is True

        # CRITICAL SECURITY INVARIANT: Even in shadow mode, tampered ciphertext (c1 flip) MUST abort before decrypt!
        r_tamper = client.post(
            "/oauth2/authorize",
            json={
                "client_id": "entra-eam-pilot",
                "redirect_uri": "http://127.0.0.1:8787/callback",
                "code_challenge": code_challenge,
                "code_challenge_method": "S256",
                "user_id": "dr.chen",
                "probe_scenario": "normal_shift",
                "tamper_mode": "bitflip_c1",
            },
        )
        assert r_tamper.status_code == 403
        tj = r_tamper.json()
        assert tj["hal_verified"] is False
        assert tj["decrypt_invoked"] is False

        slog = client.get("/api/oidc/shadow-log").json()
        assert slog["summary"]["total_evaluations"] >= 3
        assert slog["summary"]["would_block_count"] >= 2
        assert slog["summary"]["tamper_blocked_count"] >= 1
    finally:
        # Restore enforce mode for subsequent tests
        client.post("/api/oidc/config", json={"enforcement_mode": "enforce"})


def test_phase_b_wire_split_workstation_agent_and_zero_key_cloud():
    import sys
    from pathlib import Path

    repo_root = Path(__file__).resolve().parent.parent
    if str(repo_root) not in sys.path:
        sys.path.insert(0, str(repo_root))

    from client_agent.agent import DEFAULT_NORMAL_BASELINE, DEFAULT_NORMAL_PROBE, DEFAULT_STOLEN_PROBE, WorkstationAgent
    from app import orchestrator

    # Workstation agent reuses the loaded library without wiping state; cloud endpoints touch ONLY cloud_only_store (zero keys)
    agent = WorkstationAgent(engine=orchestrator.engine, init_engine=False)

    enr = agent.enroll(
        user_id="wire.clinician",
        baseline_signals=DEFAULT_NORMAL_BASELINE,
        cloud_client=client,
    )
    assert enr["ok"] is True
    assert enr["workstation_holds_secret_keys"] is True
    assert enr["cloud_holds_secret_keys"] is False
    assert enr["wire_bytes"]["ct_base_bytes"] > 500_000
    assert enr["wire_bytes"]["tag_base_bytes"] > 1_500_000

    # Cloud status confirms zero secret keys
    cst = client.get("/api/cloud/status").json()
    assert cst["cloud_holds_secret_keys"] is False
    assert "wire.clinician" in cst["enrolled_user_ids"]

    # Honest wire-split OIDC login across /oauth2/uppresso/blind-eval + /api/cloud/eval + /oauth2/authorize + /oauth2/token
    res = agent.run_wire_split_oidc_login(
        user_id="wire.clinician",
        rp_id="redcap.healthcenter.example",
        client_id="redcap-enclave",
        redirect_uri="http://127.0.0.1:8787/callback",
        probe_signals=DEFAULT_NORMAL_PROBE,
        cloud_client=client,
        idp_client=client,
        enforcement_mode="enforce",
    )
    assert res["wire_split"] is True
    assert res["cloud_holds_secret_keys"] is False
    assert res["idp_observed_plaintext_rp"] is False
    assert res["uppresso"]["rp_opening_verified"] is True
    assert res["workstation_verify"]["hal_verified"] is True
    assert res["workstation_verify"]["hal_total_checks"] == 294912
    assert res["workstation_verify"]["decrypt_invoked"] is True
    assert res["workstation_verify"]["auth_granted"] is True
    assert res["oidc_token_issued"] is True
    assert res["id_token_jwks_verified"] is True
    # OIDC Core §3.1.3.7 conformance: ID token aud matches registered client_id, while UPPRESSO pid_rp is preserved separately
    assert res["id_token_aud_matches_client_id"] is True
    assert res["id_token_claims"]["aud"] == "redcap-enclave"
    assert res["id_token_claims"]["uppresso_pid_rp"].startswith("pid_")
    # Wire-split branch must also issue a real signed RFC 9901 SD-JWT when risk clears
    assert res["sd_jwt"].startswith("eyJ") and "~" in res["sd_jwt"]
    assert res["wire_bytes"]["upload_total_bytes"] > 2_000_000
    assert res["wire_bytes"]["download_total_bytes"] > 5_000_000

    # Active wire-split tamper attacks over HTTP (c0, c1, c2, forge_score_zero) MUST abort before decrypt
    for mode in ("bitflip_c0", "bitflip_c1", "bitflip_c2", "forge_score_zero"):
        t_res = agent.run_wire_split_oidc_login(
            user_id="wire.clinician",
            rp_id="redcap.healthcenter.example",
            client_id="redcap-enclave",
            redirect_uri="http://127.0.0.1:8787/callback",
            probe_signals=DEFAULT_NORMAL_PROBE,
            cloud_client=client,
            idp_client=client,
            tamper_mode=mode,
            enforcement_mode="enforce",
        )
        assert t_res["workstation_verify"]["hal_verified"] is False
        assert t_res["workstation_verify"]["decrypt_invoked"] is False
        assert t_res["oidc_token_issued"] is False

    # High-risk stolen probe in server-configured shadow mode logs shadow_would_block=True while issuing shadow token
    client.post("/api/oidc/config", json={"enforcement_mode": "shadow"})
    try:
        sh_res = agent.run_wire_split_oidc_login(
            user_id="wire.clinician",
            rp_id="redcap.healthcenter.example",
            client_id="redcap-enclave",
            redirect_uri="http://127.0.0.1:8787/callback",
            probe_signals=DEFAULT_STOLEN_PROBE,
            cloud_client=client,
            idp_client=client,
        )
        assert sh_res["workstation_verify"]["hal_verified"] is True
        assert sh_res["workstation_verify"]["auth_granted"] is False
        assert sh_res["oidc_token_issued"] is True
        assert sh_res["id_token_claims"]["shadow_would_block"] is True
        assert sh_res["id_token_claims"]["clinical_risk_cleared"] is False
    finally:
        client.post("/api/oidc/config", json={"enforcement_mode": "enforce"})


def test_live_os_signal_collector_5_signals():
    """Verify the standalone workstation OS collector probes all 5 real local t=0 signals in [0, 1]."""
    import sys
    from pathlib import Path

    repo_root = Path(__file__).resolve().parent.parent
    if str(repo_root) not in sys.path:
        sys.path.insert(0, str(repo_root))
    from client_agent.collectors import collect_live_workstation_signals

    snap = collect_live_workstation_signals(dpop_key_present=True)
    assert snap["ok"] is True
    assert len(snap["vector"]) == 5
    assert [s["key"] for s in snap["signals"]] == [
        "ward_wifi",
        "device_posture",
        "mfa_freshness",
        "time_window",
        "session_hygiene",
    ]
    assert all(0.0 <= v <= 1.0 for v in snap["vector"])
    assert all(s["live_probe"] is True for s in snap["signals"])


def test_weighted_signal_single_change_policy_and_epcs_tier():
    """Verify policy weights w=[0.18, 0.26, 0.20, 0.12, 0.24]:
    - Unscheduled night shift alone does NOT lock out on-call clinician (passes EHR and EPCS)
    - SMS OTP fallback alone passes EHR cleanly
    - Remote consult (VPN + stale MFA + evening) passes EHR (<=0.15) but requires step-up MFA for EPCS (<=0.10)
    - Unmanaged MDM alone OR missing hardware key alone requires step-up MFA (>0.15)
    """
    # Baseline for dr.chen: [0.96, 0.98, 0.92, 0.90, 0.97]
    # 1. Night shift alone (time_window=0.10): risk = 0.12 * 0.80^2 = 0.0768 <= 0.10
    r_night = client.post(
        "/api/sso/login",
        json={
            "user_id": "dr.chen",
            "rp_id": "epcs.healthcenter.example",
            "context_signals": [0.96, 0.98, 0.92, 0.10, 0.97],
            "circuit_mode": "squared_diff",
            "threshold": 0.10,
        },
    ).json()
    assert r_night["outcome"] == "SSO_AUTHENTICATED"
    assert abs(r_night["crypto"]["ckks_decrypted_score"] - 0.0768) < 1e-4

    # 2. SMS OTP fallback alone (mfa_freshness=0.55): risk = 0.20 * 0.37^2 = 0.02738 <= 0.15
    r_sms = client.post(
        "/api/sso/login",
        json={
            "user_id": "dr.chen",
            "rp_id": "ehr.healthcenter.example",
            "context_signals": [0.96, 0.98, 0.55, 0.90, 0.97],
            "circuit_mode": "squared_diff",
            "threshold": 0.15,
        },
    ).json()
    assert r_sms["outcome"] == "SSO_AUTHENTICATED"

    # 3. Remote consult passes EHR (<=0.15) but triggers step-up MFA on EPCS (<=0.10)
    r_rem_ehr = client.post(
        "/api/sso/login",
        json={
            "user_id": "dr.chen",
            "rp_id": "ehr.healthcenter.example",
            "probe_scenario": "remote_consult",
            "circuit_mode": "squared_diff",
            "threshold": 0.15,
        },
    ).json()
    r_rem_epcs = client.post(
        "/api/sso/login",
        json={
            "user_id": "dr.chen",
            "rp_id": "epcs.healthcenter.example",
            "probe_scenario": "remote_consult",
            "circuit_mode": "squared_diff",
            "threshold": 0.10,
        },
    ).json()
    assert r_rem_ehr["outcome"] == "SSO_AUTHENTICATED"
    assert r_rem_epcs["outcome"] == "REJECTED_HIGH_RISK"

    # 4. Unmanaged MDM alone (device_posture=0.0): risk = 0.26 * 0.98^2 = 0.2497 > 0.15 -> step-up MFA
    r_mdm = client.post(
        "/api/sso/login",
        json={
            "user_id": "dr.chen",
            "rp_id": "ehr.healthcenter.example",
            "context_signals": [0.96, 0.0, 0.92, 0.90, 0.97],
            "circuit_mode": "squared_diff",
            "threshold": 0.15,
        },
    ).json()
    assert r_mdm["outcome"] == "REJECTED_HIGH_RISK"

    # 5. Missing hardware key / MITM proxy alone (session_hygiene=0.0): risk = 0.24 * 0.97^2 = 0.2258 > 0.15 -> step-up MFA
    r_key = client.post(
        "/api/sso/login",
        json={
            "user_id": "dr.chen",
            "rp_id": "ehr.healthcenter.example",
            "context_signals": [0.96, 0.98, 0.92, 0.90, 0.0],
            "circuit_mode": "squared_diff",
            "threshold": 0.15,
        },
    ).json()
    assert r_key["outcome"] == "REJECTED_HIGH_RISK"


def test_mldsa65_fips204_end_to_end_sso_oidc_and_wire_split():
    """Verify NIST FIPS 204 ML-DSA-65 post-quantum outer signatures across /api/sso/login, OIDC PKCE+DPoP+SD-JWT, and wire-split."""
    import hashlib
    import secrets
    import sys
    import time
    from pathlib import Path

    from cryptography.hazmat.primitives.asymmetric import mldsa
    from sso_protocol import b64url_encode, jwk_to_mldsa_public_key, mldsa_public_key_to_jwk, sign_jwt, verify_jwt

    # 1. Integrated /api/sso/login with ML-DSA-65
    r_pq = client.post(
        "/api/sso/login",
        json={
            "user_id": "dr.chen",
            "rp_id": "ehr.healthcenter.example",
            "probe_scenario": "normal_shift",
            "circuit_mode": "squared_diff",
            "threshold": 0.15,
            "signature_alg": "ML-DSA-65",
        },
    )
    assert r_pq.status_code == 200
    pqj = r_pq.json()
    assert pqj["outcome"] == "SSO_AUTHENTICATED"
    assert pqj["sso"]["signature_alg"] == "ML-DSA-65"
    assert pqj["sso"]["signature_pq_safe"] is True
    assert pqj["sso"]["token_sizes_bytes"]["dpop_proof"] > 6000
    assert pqj["sd_jwt"]["signature_alg"] == "ML-DSA-65"

    # Forged ML-DSA-65 DPoP key must be rejected at Step 2 before OpenFHE runs
    r_forged = client.post(
        "/api/sso/login",
        json={
            "user_id": "dr.chen",
            "rp_id": "ehr.healthcenter.example",
            "probe_scenario": "normal_shift",
            "tamper_mode": "forged_dpop",
            "signature_alg": "ML-DSA-65",
        },
    ).json()
    assert r_forged["outcome"] == "BLOCKED_AT_DPOP_GATE"
    assert r_forged["crypto"] is None

    # 2. Direct OIDC PKCE + ML-DSA-65 DPoP + ML-DSA-65 id_token + /oauth2/userinfo
    jwks = client.get("/oauth2/jwks.json").json()
    pq_jwk_idp = next(k for k in jwks["keys"] if k.get("alg") == "ML-DSA-65")
    idp_pq_pub = jwk_to_mldsa_public_key(pq_jwk_idp)

    code_verifier = b64url_encode(secrets.token_bytes(32))
    code_challenge = b64url_encode(hashlib.sha256(code_verifier.encode("ascii")).digest())
    auth = client.post(
        "/oauth2/authorize",
        json={
            "client_id": "redcap-enclave",
            "redirect_uri": "http://127.0.0.1:8787/callback",
            "code_challenge": code_challenge,
            "code_challenge_method": "S256",
            "nonce": "nonce_pq_204",
            "user_id": "dr.chen",
            "probe_scenario": "normal_shift",
            "signature_alg": "ML-DSA-65",
        },
    ).json()
    assert auth["ok"] is True

    dpop_pq_priv = mldsa.MLDSA65PrivateKey.generate()
    dpop_pq_jwk = mldsa_public_key_to_jwk(dpop_pq_priv.public_key())
    dpop_tok_jwt = sign_jwt(
        {"alg": "ML-DSA-65", "typ": "dpop+jwt", "jwk": dpop_pq_jwk},
        {"jti": secrets.token_hex(12), "htm": "POST", "htu": "http://testserver/oauth2/token", "iat": int(time.time())},
        dpop_pq_priv,
    )
    tok = client.post(
        "/oauth2/token",
        headers={"DPoP": dpop_tok_jwt},
        json={
            "grant_type": "authorization_code",
            "code": auth["code"],
            "redirect_uri": "http://127.0.0.1:8787/callback",
            "client_id": "redcap-enclave",
            "code_verifier": code_verifier,
        },
    )
    assert tok.status_code == 200
    tj = tok.json()
    assert tj["ckks_hal_telemetry"]["signature_alg"] == "ML-DSA-65"
    ok_id, id_hdr, id_claims, msg = verify_jwt(tj["id_token"], idp_pq_pub)
    assert ok_id, msg
    assert id_hdr["alg"] == "ML-DSA-65"
    assert id_claims["nonce"] == "nonce_pq_204"

    # /oauth2/userinfo with ML-DSA-65 DPoP proof
    ath = b64url_encode(hashlib.sha256(tj["access_token"].encode("ascii")).digest())
    ui_dpop = sign_jwt(
        {"alg": "ML-DSA-65", "typ": "dpop+jwt", "jwk": dpop_pq_jwk},
        {
            "jti": secrets.token_hex(12),
            "htm": "GET",
            "htu": "http://testserver/oauth2/userinfo",
            "ath": ath,
            "iat": int(time.time()),
        },
        dpop_pq_priv,
    )
    ui = client.get("/oauth2/userinfo", headers={"Authorization": f"DPoP {tj['access_token']}", "DPoP": ui_dpop})
    assert ui.status_code == 200
    assert ui.json()["clinical_risk_cleared"] is True

    # 3. Full Wire-Split WorkstationAgent login using ML-DSA-65 + binary CKWB
    repo_root = Path(__file__).resolve().parent.parent
    if str(repo_root) not in sys.path:
        sys.path.insert(0, str(repo_root))
    from app import orchestrator
    from client_agent.agent import DEFAULT_NORMAL_BASELINE, DEFAULT_NORMAL_PROBE, WorkstationAgent

    agent = WorkstationAgent(engine=orchestrator.engine, init_engine=False)
    agent.enroll(user_id="pq.clinician", baseline_signals=DEFAULT_NORMAL_BASELINE, cloud_client=client, wire_format="binary")
    ws_pq = agent.run_wire_split_oidc_login(
        user_id="pq.clinician",
        rp_id="ehr.healthcenter.example",
        client_id="entra-eam-pilot",
        redirect_uri="http://127.0.0.1:8787/callback",
        probe_signals=DEFAULT_NORMAL_PROBE,
        cloud_client=client,
        idp_client=client,
        signature_alg="ML-DSA-65",
        wire_format="binary",
    )
    assert ws_pq["signature_alg"] == "ML-DSA-65"
    assert ws_pq["signature_pq_safe"] is True
    assert ws_pq["id_token_jwks_verified"] is True
    assert ws_pq["workstation_verify"]["hal_verified"] is True
    assert ws_pq["wire_bytes"]["wire_savings_pct"] >= 24.0


def test_binary_ckwb_wire_split_savings_and_malformed_rejection():
    """Verify binary CKWB v1 framing cuts wire bytes by ~25% vs JSON Base64 and rejects malformed frames fail-closed."""
    import sys
    from pathlib import Path

    repo_root = Path(__file__).resolve().parent.parent
    if str(repo_root) not in sys.path:
        sys.path.insert(0, str(repo_root))
    from app import orchestrator
    from client_agent.agent import DEFAULT_NORMAL_BASELINE, DEFAULT_NORMAL_PROBE, WorkstationAgent

    # Malformed binary frames must return 400
    bad_enr = client.post(
        "/api/cloud/enroll-bin",
        content=b"NOT_CKWB_MAGIC_0000000",
        headers={"Content-Type": "application/octet-stream", "X-Ckks-User-Id": "bad.user"},
    )
    assert bad_enr.status_code == 400
    bad_eval = client.post(
        "/api/cloud/eval-bin",
        content=b"CKWB\x01\x00\x00\x00\x00\x10\x00\x00\x00\x10short",
        headers={"Content-Type": "application/octet-stream", "X-Ckks-User-Id": "bad.user"},
    )
    assert bad_eval.status_code == 400

    agent = WorkstationAgent(engine=orchestrator.engine, init_engine=False)
    agent.enroll(user_id="bin.clinician", baseline_signals=DEFAULT_NORMAL_BASELINE, cloud_client=client, wire_format="binary")

    res_bin = agent.run_wire_split_oidc_login(
        user_id="bin.clinician",
        rp_id="redcap.healthcenter.example",
        client_id="redcap-enclave",
        redirect_uri="http://127.0.0.1:8787/callback",
        probe_signals=DEFAULT_NORMAL_PROBE,
        cloud_client=client,
        idp_client=client,
        wire_format="binary",
    )
    res_b64 = agent.run_wire_split_oidc_login(
        user_id="bin.clinician",
        rp_id="redcap.healthcenter.example",
        client_id="redcap-enclave",
        redirect_uri="http://127.0.0.1:8787/callback",
        probe_signals=DEFAULT_NORMAL_PROBE,
        cloud_client=client,
        idp_client=client,
        wire_format="json_b64",
    )
    bin_total = res_bin["wire_bytes"]["transport_total_bytes"]
    b64_total = res_b64["wire_bytes"]["transport_total_bytes"]
    assert bin_total < 8_000_000
    assert b64_total > 10_000_000
    assert (1.0 - bin_total / b64_total) >= 0.245


def test_workstation_keystore_aes256gcm_seal_reload_and_tamper_defense(tmp_path):
    """Verify WorkstationKeyStore seals ES256 + ML-DSA-65 keys under AES-256-GCM (0600) with zero raw secret leakage."""
    import json
    import os
    import sys
    from pathlib import Path

    import pytest
    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives import serialization

    repo_root = Path(__file__).resolve().parent.parent
    if str(repo_root) not in sys.path:
        sys.path.insert(0, str(repo_root))
    from client_agent.keystore import WorkstationKeyStore
    from sso_protocol import ec_public_key_to_jwk, mldsa_public_key_to_jwk

    vault = tmp_path / "vault"
    ks1 = WorkstationKeyStore(vault_dir=vault, account="test-ws", prefer_os_keychain=False)
    es1, pq1, meta1 = ks1.load_or_create_signing_keys()
    assert meta1["loaded_from_sealed_vault"] is False
    assert meta1["envelope_cipher"] == "AES-256-GCM"

    env_path = Path(meta1["envelope_path"])
    assert env_path.is_file()
    assert (os.stat(env_path).st_mode & 0o777) == 0o600

    # Raw private scalar and ML-DSA-65 seed MUST NEVER appear in the sealed envelope JSON
    raw_env_text = env_path.read_text(encoding="utf-8")
    es_hex = es1.private_numbers().private_value.to_bytes(32, "big").hex()
    pq_hex = pq1.private_bytes(
        serialization.Encoding.Raw,
        serialization.PrivateFormat.Raw,
        serialization.NoEncryption(),
    ).hex()
    assert es_hex not in raw_env_text
    assert pq_hex not in raw_env_text

    # Reload in a fresh WorkstationKeyStore instance -> must recover identical ES256 and ML-DSA-65 public keys
    ks2 = WorkstationKeyStore(vault_dir=vault, account="test-ws", prefer_os_keychain=False)
    es2, pq2, meta2 = ks2.load_or_create_signing_keys()
    assert meta2["loaded_from_sealed_vault"] is True
    assert ec_public_key_to_jwk(es1.public_key()) == ec_public_key_to_jwk(es2.public_key())
    assert mldsa_public_key_to_jwk(pq1.public_key()) == mldsa_public_key_to_jwk(pq2.public_key())

    # Tampering with account AAD or ciphertext must fail AES-256-GCM authentication closed
    ks_wrong_aad = WorkstationKeyStore(vault_dir=vault, account="different-account", prefer_os_keychain=False)
    ks_wrong_aad.envelope_path = env_path
    ks_wrong_aad._fallback_kek_path = ks1._fallback_kek_path
    with pytest.raises(InvalidTag):
        ks_wrong_aad.load_or_create_signing_keys()

    env_doc = json.loads(raw_env_text)
    ct_bytes = bytearray(bytes.fromhex(
        __import__("base64").b64decode(env_doc["ciphertext_b64"]).hex()
    ))
    ct_bytes[0] ^= 0x01
    env_doc["ciphertext_b64"] = __import__("base64").b64encode(bytes(ct_bytes)).decode("ascii")
    env_path.write_text(json.dumps(env_doc), encoding="utf-8")
    with pytest.raises(InvalidTag):
        ks2.load_or_create_signing_keys()


def test_portal_policy_threshold_binding_and_attestation_claims():
    """Verify /oauth2/authorize enforces server-side portal policy ceilings (e.g. EPCS <= 0.10) and binds session dataset IDs."""
    import hashlib
    import secrets
    import sys
    from pathlib import Path

    from sso_protocol import b64url_encode

    code_verifier = b64url_encode(secrets.token_bytes(32))
    code_challenge = b64url_encode(hashlib.sha256(code_verifier.encode("ascii")).digest())

    # 1. Attempting to authorize EPCS (ceiling <= 0.10) with a looser EHR threshold (0.15) is rejected server-side (403)
    loose_epcs = client.post(
        "/oauth2/authorize",
        json={
            "client_id": "epcs-portal",
            "redirect_uri": "http://127.0.0.1:8787/callback",
            "code_challenge": code_challenge,
            "code_challenge_method": "S256",
            "user_id": "dr.chen",
            "probe_scenario": "remote_consult",
            "threshold": 0.15,
        },
    )
    assert loose_epcs.status_code == 403
    assert "exceeds portal policy ceiling" in loose_epcs.json()["detail"]

    # 2. Omitting threshold on EPCS automatically applies 0.10 -> remote_consult (0.1055) triggers step-up MFA (403)
    auto_epcs = client.post(
        "/oauth2/authorize",
        json={
            "client_id": "epcs-portal",
            "redirect_uri": "http://127.0.0.1:8787/callback",
            "code_challenge": code_challenge,
            "code_challenge_method": "S256",
            "user_id": "dr.chen",
            "probe_scenario": "remote_consult",
        },
    )
    assert auto_epcs.status_code == 403

    # 3. Same remote_consult (0.1055) on EHR (ceiling <= 0.15) passes cleanly (200)
    auto_ehr = client.post(
        "/oauth2/authorize",
        json={
            "client_id": "ehr-portal",
            "redirect_uri": "http://127.0.0.1:8787/callback",
            "code_challenge": code_challenge,
            "code_challenge_method": "S256",
            "user_id": "dr.chen",
            "probe_scenario": "remote_consult",
        },
    )
    assert auto_ehr.status_code == 200
    assert auto_ehr.json()["clinical_risk_cleared"] is True

    # 4. Wire-split WorkstationAgent cannot bypass EPCS <= 0.10 ceiling by passing threshold=0.25
    repo_root = Path(__file__).resolve().parent.parent
    if str(repo_root) not in sys.path:
        sys.path.insert(0, str(repo_root))
    from app import orchestrator
    from client_agent.agent import DEFAULT_NORMAL_BASELINE, WorkstationAgent

    agent = WorkstationAgent(engine=orchestrator.engine, init_engine=False)
    agent.enroll(user_id="epcs.bind.doc", baseline_signals=DEFAULT_NORMAL_BASELINE, cloud_client=client)
    ws_loose = agent.run_wire_split_oidc_login(
        user_id="epcs.bind.doc",
        rp_id="epcs.healthcenter.example",
        client_id="epcs-portal",
        redirect_uri="http://127.0.0.1:8787/callback",
        probe_signals=[0.52, 0.95, 0.35, 0.70, 0.92],
        cloud_client=client,
        idp_client=client,
        threshold=0.25,
    )
    assert ws_loose["oidc_token_issued"] is False
    assert "exceeds portal policy ceiling" in ws_loose["oidc_authorize"]["detail"]


def test_v122_security_hardening_regressions(tmp_path):
    """Regression tests for v1.2.2 code-review security and reliability fixes."""
    import hashlib
    import secrets
    import sys
    import time
    from pathlib import Path

    import pytest
    from cryptography.hazmat.primitives.asymmetric import ec, mldsa
    from sso_protocol import MAX_CKWB_FRAME_BYTES, b64url_encode, ec_public_key_to_jwk, sign_jwt

    repo_root = Path(__file__).resolve().parent.parent
    if str(repo_root) not in sys.path:
        sys.path.insert(0, str(repo_root))
    from client_agent.keystore import WorkstationKeyStore

    # 1. Keystore rejects path traversal and invalid characters in account name
    for bad_acct in ("../../tmp/evil", "../escape", "a/b", "a\\b", "..", "", "bad space"):
        with pytest.raises(ValueError, match="Invalid keystore account name"):
            WorkstationKeyStore(vault_dir=tmp_path, account=bad_acct, prefer_os_keychain=False)

    # 2. sign_jwt rejects alg='none' for ML-DSA-65 and mismatched alg for ES256
    pq_priv = mldsa.MLDSA65PrivateKey.generate()
    with pytest.raises(ValueError, match="Key/header alg mismatch"):
        sign_jwt({"alg": "none", "typ": "JWT"}, {"sub": "dr.chen"}, pq_priv)
    ec_priv = ec.generate_private_key(ec.SECP256R1())
    with pytest.raises(ValueError, match="Key/header alg mismatch"):
        sign_jwt({"alg": "none", "typ": "JWT"}, {"sub": "dr.chen"}, ec_priv)

    # 3. /oauth2/authorize rejects workstation attestation missing threshold or circuit_mode or using NaN
    code_verifier = b64url_encode(secrets.token_bytes(32))
    code_challenge = b64url_encode(hashlib.sha256(code_verifier.encode("ascii")).digest())
    att_jwk = ec_public_key_to_jwk(ec_priv.public_key())

    for bad_payload_overrides in (
        {"threshold": None},
        {"circuit_mode": None},
        {"threshold": "not-a-number"},
        {"threshold": -0.05},
    ):
        pl = {
            "jti": secrets.token_hex(12),
            "iat": int(time.time()),
            "user_id": "dr.chen",
            "code_challenge": code_challenge,
            "dataset_id_session": "sess-test-1",
            "circuit_mode": "squared_diff",
            "threshold": 0.10,
            "hal_verified": True,
            "decrypt_invoked": True,
            "auth_granted": True,
        }
        pl.update(bad_payload_overrides)
        bad_att = sign_jwt({"alg": "ES256", "typ": "ckks-hal-attest+jwt", "jwk": att_jwk}, pl, ec_priv)
        resp = client.post(
            "/oauth2/authorize",
            json={
                "client_id": "epcs-portal",
                "redirect_uri": "http://127.0.0.1:8787/callback",
                "code_challenge": code_challenge,
                "code_challenge_method": "S256",
                "user_id": "dr.chen",
                "agent_attestation_jwt": bad_att,
            },
        )
        assert resp.status_code == 401, f"Expected 401 for {bad_payload_overrides}, got {resp.status_code}"

    # 4. Bounded CKWB binary endpoint rejects oversized Content-Length upfront with 413
    oversized = client.post(
        "/api/cloud/enroll-bin",
        headers={
            "X-Ckks-User-Id": "dr.chen",
            "Content-Length": str(MAX_CKWB_FRAME_BYTES + 1024),
        },
        content=b"CKWB",
    )
    assert oversized.status_code == 413
