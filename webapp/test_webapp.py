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
    assert len(body["context_signals"]) == 8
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
    assert len(d_ehr["vectors"]["enrolled"]) == 8
    assert len(d_ehr["vectors"]["probe"]) == 8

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
    # Low ward Wi-Fi (5%), off-shift (10%), bulk chart scraping (8%) -> high risk deviation
    r = client.post(
        "/api/sso/login",
        json={
            "user_id": "dr.chen",
            "rp_id": "epcs.healthcenter.example",
            "context_signals": [0.05, 0.10, 0.25, 0.05, 0.08, 0.10, 0.15, 0.30],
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
    priv = ec.generate_private_key(ec.SECP256R1())
    pub = priv.public_key()
    bad_alg_tok = sign_es256_jwt({"alg": "none", "typ": "at+jwt"}, {"sub": "a"}, priv)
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
    vec8 = [0.92, 0.89, 0.95, 0.88, 0.91, 0.90, 0.87, 0.96]
    r_enr = client.post("/api/enroll", json={"user_id": "dr.kim", "display_name": "Dr. Grace Kim, MD", "embedding": vec8})
    assert r_enr.status_code == 200
    assert r_enr.json()["enrolled"]["embedding_dim"] == 8

    r_ok = client.post("/api/sso/login", json={"user_id": "dr.kim", "rp_id": "ehr.healthcenter.example", "probe_scenario": "normal_shift"})
    assert r_ok.status_code == 200
    assert r_ok.json()["outcome"] == "SSO_AUTHENTICATED"
    assert r_ok.json()["crypto"]["embedding_dim"] == 8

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
