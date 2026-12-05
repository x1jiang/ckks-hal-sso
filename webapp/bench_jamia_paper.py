"""Reproducible empirical benchmark generator for the CKKS-HAL-SSO manuscript.

Supports:
- Local in-process native C++ OpenFHE + Hardened HAL CF13 compute benchmarks (HEStd_128_quantum & classic)
- Deterministic fixed-input Table 3 scenario evaluation with full unrounded scores & absolute errors
- 100-trial adversarial matrix (5 attack classes x 20 trials) + cross-portal UPPRESSO unlinkability check
- Live Cloud Run HTTP sampling via --cloud-url (e.g., https://ckkssso.cloud.run)
- Wire-split binary payload byte counts (pre-Base64) via the native wire codec
"""

from __future__ import annotations

import argparse
import json
import statistics
import time
from pathlib import Path
from typing import Any

from sso_protocol import CkksHalSsoOrchestrator, pack_ckwb_frame, scale_for_ckks

# Deterministic 5-signal policy-weighted locally collectible context vectors (identical across squared_diff and dot_product)
DETERMINISTIC_SCENARIO_VECTORS: dict[str, list[float]] = {
    "normal_shift": [0.95, 0.98, 0.93, 0.91, 0.97],
    "remote_consult": [0.52, 0.95, 0.35, 0.70, 0.92],
    "stolen_account": [0.08, 0.22, 0.05, 0.16, 0.28],
}


def pct(vals: list[float], p: float) -> float:
    s = sorted(vals)
    idx = min(len(s) - 1, max(0, int(round((p / 100.0) * (len(s) - 1)))))
    return s[idx]


def sample_cloud_run(cloud_url: str, n_runs: int = 5) -> dict[str, Any]:
    """Sample live Cloud Run /api/sso/login endpoint to verify native C++ compute timings remotely."""
    import httpx

    base = cloud_url.rstrip("/")
    stage_keys = [
        "client_ckks_encrypt",
        "client_hal_auth",
        "server_blind_eval",
        "client_hal_verify",
        "client_ckks_decrypt",
        "total",
    ]
    timings: dict[str, list[float]] = {k: [] for k in stage_keys}
    http_rtt_ms: list[float] = []
    abs_errors: list[float] = []

    with httpx.Client(base_url=base, timeout=30.0) as client:
        # Warm-up request (eliminates Cloud Run cold start)
        warm = client.post(
            "/api/sso/login",
            json={
                "user_id": "dr.chen",
                "rp_id": "ehr.healthcenter.example",
                "context_signals": DETERMINISTIC_SCENARIO_VECTORS["normal_shift"],
                "circuit_mode": "squared_diff",
                "tamper_mode": "none",
                "threshold": 0.15,
            },
        )
        warm.raise_for_status()

        for _ in range(n_runs):
            t0 = time.perf_counter()
            resp = client.post(
                "/api/sso/login",
                json={
                    "user_id": "dr.chen",
                    "rp_id": "ehr.healthcenter.example",
                    "context_signals": DETERMINISTIC_SCENARIO_VECTORS["normal_shift"],
                    "circuit_mode": "squared_diff",
                    "tamper_mode": "none",
                    "threshold": 0.15,
                },
            )
            rtt = (time.perf_counter() - t0) * 1000.0
            resp.raise_for_status()
            c = resp.json()["crypto"]
            for k in stage_keys:
                timings[k].append(float(c["timings_ms"][k]))
            http_rtt_ms.append(rtt)
            abs_errors.append(float(c["ckks_abs_error"]))

    return {
        "cloud_url": base,
        "n_runs": n_runs,
        "native_compute_ms": {
            k: {
                "mean": round(statistics.mean(v), 2),
                "sd": round(statistics.stdev(v), 2) if len(v) > 1 else 0.0,
                "median": round(statistics.median(v), 2),
            }
            for k, v in timings.items()
        },
        "http_round_trip_ms": {
            "mean": round(statistics.mean(http_rtt_ms), 2),
            "sd": round(statistics.stdev(http_rtt_ms), 2) if len(http_rtt_ms) > 1 else 0.0,
        },
        "ckks_abs_error_max": max(abs_errors),
    }


def run_benchmark(
    n_runs: int = 50,
    cloud_url: str | None = None,
    cloud_runs: int = 5,
) -> dict[str, Any]:
    orch = CkksHalSsoOrchestrator()
    report: dict[str, Any] = {
        "n_runs": n_runs,
        "scope_note": "Local timings measure in-process native C++ OpenFHE+HAL compute and single-process Python orchestration; wire_split_payload records pre-Base64 binary RNS wire sizes.",
        "modes": {},
        "scenarios": {},
        "attacks": {},
        "unlinkability": {},
        "wire_split_payload": {},
        "outer_signatures_comparison": {},
        "cloud_check": {},
    }

    for label, q_flag in [("HEStd_128_quantum", True), ("HEStd_128_classic", False)]:
        eng = orch.reinitialize(quantum_security=q_flag)
        # Warm-up
        orch.run_sso_authentication(
            "dr.chen",
            "ehr.healthcenter.example",
            context_signals=DETERMINISTIC_SCENARIO_VECTORS["normal_shift"],
            circuit_mode="squared_diff",
        )

        timings: dict[str, list[float]] = {
            k: []
            for k in [
                "client_ckks_encrypt",
                "client_hal_auth",
                "server_blind_eval",
                "client_hal_verify",
                "client_ckks_decrypt",
                "total",
                "in_process_python_ms",
            ]
        }
        abs_errors: list[float] = []

        for _ in range(n_runs):
            t0 = time.perf_counter()
            res = orch.run_sso_authentication(
                user_id="dr.chen",
                rp_id="ehr.healthcenter.example",
                context_signals=DETERMINISTIC_SCENARIO_VECTORS["normal_shift"],
                circuit_mode="squared_diff",
                tamper_mode="none",
                threshold=0.15,
            )
            in_proc_ms = (time.perf_counter() - t0) * 1000.0
            c = res["crypto"]
            for k in [
                "client_ckks_encrypt",
                "client_hal_auth",
                "server_blind_eval",
                "client_hal_verify",
                "client_ckks_decrypt",
                "total",
            ]:
                timings[k].append(c["timings_ms"][k])
            timings["in_process_python_ms"].append(in_proc_ms)
            abs_errors.append(c["ckks_abs_error"])

        # Enrollment timing (10 fresh users)
        enroll_keygen, enroll_enc, enroll_hal = [], [], []
        for i in range(10):
            enr = orch.enroll_user(
                f"bench.user{i}",
                f"Bench User {i}",
                [0.95, 0.97, 0.90, 0.89, 0.96],
            )
            t = enr["telemetry"]
            enroll_keygen.append(t["keygen_ms"])
            enroll_enc.append(t["encrypt_ms"])
            enroll_hal.append(t["hal_auth_ms"])

        report["modes"][label] = {
            "engine": eng,
            "latency_ms": {
                k: {
                    "mean": round(statistics.mean(v), 2),
                    "sd": round(statistics.stdev(v), 2) if len(v) > 1 else 0.0,
                    "median": round(statistics.median(v), 2),
                    "p95": round(pct(v, 95), 2),
                }
                for k, v in timings.items()
            },
            "ckks_error": {
                "mean": statistics.mean(abs_errors),
                "max": max(abs_errors),
            },
            "enroll_ms": {
                "keygen_mean": round(statistics.mean(enroll_keygen), 2),
                "encrypt_mean": round(statistics.mean(enroll_enc), 2),
                "hal_auth_mean": round(statistics.mean(enroll_hal), 2),
            },
        }

    # Switch back to quantum 128-bit for deterministic scenario, wire-split, & adversarial evaluation
    orch.reinitialize(quantum_security=True)
    baseline_vec = list(orch.users["dr.chen"].baseline_raw)

    # Deterministic scenario evaluation (exact same fixed input vector for both squared_diff and dot_product)
    for scen, vec in DETERMINISTIC_SCENARIO_VECTORS.items():
        report["scenarios"][scen] = {
            "baseline_vector": baseline_vec,
            "probe_vector": list(vec),
            "circuits": {},
        }
        for circ, thresh in [("squared_diff", 0.15), ("dot_product", 0.70)]:
            res = orch.run_sso_authentication(
                user_id="dr.chen",
                rp_id="ehr.healthcenter.example",
                context_signals=vec,
                circuit_mode=circ,
                tamper_mode="none",
                threshold=thresh,
            )
            c = res["crypto"]
            report["scenarios"][scen]["circuits"][circ] = {
                "threshold": thresh,
                "plaintext_score_exact": c["expected_plaintext_score"],
                "ckks_decrypted_score_exact": c["ckks_decrypted_score"],
                "abs_error_exact": c["ckks_abs_error"],
                "plaintext_score_4dp": round(c["expected_plaintext_score"], 4),
                "ckks_decrypted_score_4dp": round(c["ckks_decrypted_score"], 4),
                "outcome": res["outcome"],
                "auth_granted": c["auth_granted"],
                "sd_jwt_issued": res["sd_jwt"] is not None,
            }

    # Wire-split binary CKWB v1 vs JSON Base64 payload size check
    enr_wire = orch.engine.client_enroll_wire("bench.wire", "D_ENROLL_WIRE", scale_for_ckks(baseline_vec))
    orch.engine.cloud_store_enrolled("bench.wire", enr_wire["ct_base_b64"], enr_wire["tag_base_b64"])
    prep_wire = orch.engine.client_prepare_probe_wire(
        "bench.wire", "D_SESSION_WIRE", scale_for_ckks(DETERMINISTIC_SCENARIO_VECTORS["normal_shift"])
    )
    eval_wire = orch.engine.cloud_eval_wire(
        "bench.wire", "squared_diff", "none", prep_wire["ct_now_b64"], prep_wire["tag_now_b64"]
    )
    ckwb_up = pack_ckwb_frame(prep_wire["ct_now_b64"], prep_wire["tag_now_b64"], compress=False)
    ckwb_down = pack_ckwb_frame(eval_wire["ct_out_b64"], eval_wire["tag_out_b64"], compress=False)
    ckwb_zlib_total = len(pack_ckwb_frame(prep_wire["ct_now_b64"], prep_wire["tag_now_b64"], compress=True)) + len(
        pack_ckwb_frame(eval_wire["ct_out_b64"], eval_wire["tag_out_b64"], compress=True)
    )
    json_b64_total = len(
        json.dumps(
            {
                "user_id": "bench.wire",
                "circuit_mode": "squared_diff",
                "tamper_mode": "none",
                "ct_now_b64": prep_wire["ct_now_b64"],
                "tag_now_b64": prep_wire["tag_now_b64"],
            },
            separators=(",", ":"),
        ).encode("ascii")
    ) + len(
        json.dumps(
            {"ct_out_b64": eval_wire["ct_out_b64"], "tag_out_b64": eval_wire["tag_out_b64"]},
            separators=(",", ":"),
        ).encode("ascii")
    )
    ckwb_total = len(ckwb_up) + len(ckwb_down)
    report["wire_split_payload"] = {
        "upload_binary_bytes": prep_wire["ct_now_bytes"] + prep_wire["tag_now_bytes"],
        "download_binary_bytes": eval_wire["ct_out_bytes"] + eval_wire["tag_out_bytes"],
        "upload_ckwb_frame_bytes": len(ckwb_up),
        "download_ckwb_frame_bytes": len(ckwb_down),
        "ckwb_total_bytes": ckwb_total,
        "ckwb_zlib_total_bytes": ckwb_zlib_total,
        "json_b64_total_bytes": json_b64_total,
        "ckwb_savings_pct": round((1.0 - ckwb_total / json_b64_total) * 100.0, 2),
        "upload_b64_bytes": len(prep_wire["ct_now_b64"]) + len(prep_wire["tag_now_b64"]),
        "download_b64_bytes": len(eval_wire["ct_out_b64"]) + len(eval_wire["tag_out_b64"]),
        "ct_now_bytes": prep_wire["ct_now_bytes"],
        "tag_now_bytes": prep_wire["tag_now_bytes"],
        "ct_out_bytes": eval_wire["ct_out_bytes"],
        "tag_out_bytes": eval_wire["tag_out_bytes"],
    }

    # Dual-stack Outer Signature comparison: ES256 vs NIST FIPS 204 ML-DSA-65 (30 runs each)
    for sig_alg in ("ES256", "ML-DSA-65"):
        e2e_vals = []
        tok_sizes = {}
        for _ in range(30):
            t_s0 = time.perf_counter()
            r_sig = orch.run_sso_authentication(
                user_id="dr.chen",
                rp_id="ehr.healthcenter.example",
                context_signals=DETERMINISTIC_SCENARIO_VECTORS["normal_shift"],
                circuit_mode="squared_diff",
                tamper_mode="none",
                threshold=0.15,
                signature_alg=sig_alg,
            )
            e2e_vals.append((time.perf_counter() - t_s0) * 1000.0)
            tok_sizes = r_sig["sso"]["token_sizes_bytes"]
        report["outer_signatures_comparison"][sig_alg] = {
            "pq_safe": sig_alg == "ML-DSA-65",
            "in_process_e2e_ms_mean": round(statistics.mean(e2e_vals), 2),
            "in_process_e2e_ms_sd": round(statistics.stdev(e2e_vals), 2),
            "in_process_e2e_ms_median": round(statistics.median(e2e_vals), 2),
            "token_sizes_bytes": tok_sizes,
            "total_outer_jws_bytes": sum(tok_sizes.values()),
        }

    # Adversarial evaluation (20 trials per attack x 5 attacks = 100 trials)
    attack_trials = 20
    for atk in ["forged_dpop", "bitflip_ciphertext", "forge_score_zero", "replay_session", "tamper_tag"]:
        blocked = 0
        decrypt_calls = 0
        sd_jwt_issued = 0
        verify_ms = []
        stage = ""
        for _ in range(attack_trials):
            vec = (
                DETERMINISTIC_SCENARIO_VECTORS["stolen_account"]
                if atk in ("forge_score_zero", "replay_session")
                else DETERMINISTIC_SCENARIO_VECTORS["normal_shift"]
            )
            res = orch.run_sso_authentication(
                user_id="dr.chen",
                rp_id="epcs.healthcenter.example",
                context_signals=vec,
                circuit_mode="squared_diff",
                tamper_mode=atk,
                threshold=0.15,
            )
            stage = res["stage_stopped"]
            if res["outcome"] in ("BLOCKED_AT_DPOP_GATE", "BLOCKED_AT_HAL_VERIFY"):
                blocked += 1
            if res["crypto"] is not None:
                if res["crypto"]["decrypt_invoked"]:
                    decrypt_calls += 1
                verify_ms.append(res["crypto"]["timings_ms"]["client_hal_verify"])
            if res["sd_jwt"] is not None:
                sd_jwt_issued += 1
        report["attacks"][atk] = {
            "trials": attack_trials,
            "blocked": blocked,
            "decrypt_invoked_count": decrypt_calls,
            "sd_jwt_issued_count": sd_jwt_issued,
            "stage_stopped": stage,
            "hal_verify_mean_ms": round(statistics.mean(verify_ms), 2) if verify_ms else 0.0,
        }

    # Unlinkability check across all 4 portals
    portal_subs = {}
    portal_pids = {}
    for rp_id in orch.relying_parties:
        r = orch.run_sso_authentication(
            "dr.chen",
            rp_id,
            context_signals=DETERMINISTIC_SCENARIO_VECTORS["normal_shift"],
        )
        portal_subs[rp_id] = r["sso"]["pairwise_sub"]
        portal_pids[rp_id] = r["sso"]["uppresso_blinded_pid_rp"]
    report["unlinkability"] = {
        "portals_tested": len(portal_subs),
        "unique_pairwise_subs": len(set(portal_subs.values())),
        "unique_blinded_pids": len(set(portal_pids.values())),
    }

    if cloud_url:
        report["cloud_check"] = sample_cloud_run(cloud_url, n_runs=cloud_runs)

    return report


def main() -> None:
    parser = argparse.ArgumentParser(description="Reproducible benchmark generator for CKKS-HAL-SSO")
    parser.add_argument("--n-runs", type=int, default=50, help="Local benchmark iterations per security mode")
    parser.add_argument("--cloud-url", type=str, default=None, help="Optional live Cloud Run base URL to sample")
    parser.add_argument("--cloud-runs", type=int, default=5, help="Live Cloud Run iterations when --cloud-url is set")
    parser.add_argument("--output", type=str, default=None, help="Optional path to save JSON output")
    args = parser.parse_args()

    res = run_benchmark(n_runs=args.n_runs, cloud_url=args.cloud_url, cloud_runs=args.cloud_runs)
    text = json.dumps(res, indent=2)
    if args.output:
        Path(args.output).write_text(text + "\n", encoding="utf-8")
    print(text)


if __name__ == "__main__":
    main()
