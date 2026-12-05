"""Reproducible empirical benchmark generator for the JAMIA CKKS-HAL-SSO manuscript."""

from __future__ import annotations

import json
import statistics
import time

from sso_protocol import CkksHalSsoOrchestrator


def pct(vals: list[float], p: float) -> float:
    s = sorted(vals)
    idx = min(len(s) - 1, max(0, int(round((p / 100.0) * (len(s) - 1)))))
    return s[idx]


def run_benchmark(n_runs: int = 50) -> dict:
    orch = CkksHalSsoOrchestrator()
    report: dict = {"n_runs": n_runs, "modes": {}, "scenarios": {}, "attacks": {}, "cloud_check": {}}

    for label, q_flag in [("HEStd_128_quantum", True), ("HEStd_128_classic", False)]:
        eng = orch.reinitialize(quantum_security=q_flag)
        # Warm-up
        orch.run_sso_authentication("dr.chen", "ehr.healthcenter.example", "normal_shift", circuit_mode="squared_diff")

        timings = {k: [] for k in ["client_ckks_encrypt", "client_hal_auth", "server_blind_eval", "client_hal_verify", "client_ckks_decrypt", "total", "e2e_python_ms"]}
        abs_errors: list[float] = []

        for _ in range(n_runs):
            t0 = time.perf_counter()
            res = orch.run_sso_authentication(
                user_id="dr.chen",
                rp_id="ehr.healthcenter.example",
                probe_scenario="normal_shift",
                circuit_mode="squared_diff",
                tamper_mode="none",
                threshold=0.15,
            )
            e2e_ms = (time.perf_counter() - t0) * 1000.0
            c = res["crypto"]
            for k in ["client_ckks_encrypt", "client_hal_auth", "server_blind_eval", "client_hal_verify", "client_ckks_decrypt", "total"]:
                timings[k].append(c["timings_ms"][k])
            timings["e2e_python_ms"].append(e2e_ms)
            abs_errors.append(c["ckks_abs_error"])

        # Enrollment timing (10 fresh users)
        enroll_keygen, enroll_enc, enroll_hal = [], [], []
        for i in range(10):
            enr = orch.enroll_user(f"bench.user{i}", f"Bench User {i}", [0.95, 0.92, 0.97, 0.90, 0.93, 0.94, 0.89, 0.96])
            t = enr["telemetry"]
            enroll_keygen.append(t["keygen_ms"])
            enroll_enc.append(t["encrypt_ms"])
            enroll_hal.append(t["hal_auth_ms"])

        report["modes"][label] = {
            "engine": eng,
            "latency_ms": {
                k: {
                    "mean": round(statistics.mean(v), 2),
                    "sd": round(statistics.stdev(v), 2),
                    "median": round(statistics.median(v), 2),
                    "p95": round(pct(v, 95), 2),
                }
                for k, v in timings.items()
            },
            "ckks_error": {
                "mean": float(f"{statistics.mean(abs_errors):.2e}"),
                "max": float(f"{max(abs_errors):.2e}"),
            },
            "enroll_ms": {
                "keygen_mean": round(statistics.mean(enroll_keygen), 2),
                "encrypt_mean": round(statistics.mean(enroll_enc), 2),
                "hal_auth_mean": round(statistics.mean(enroll_hal), 2),
            },
        }

    # Switch back to quantum 128-bit for scenario & adversarial evaluation
    orch.reinitialize(quantum_security=True)

    # Scenario evaluation (squared_diff vs dot_product)
    for scen in ["normal_shift", "remote_consult", "stolen_account"]:
        report["scenarios"][scen] = {}
        for circ, thresh in [("squared_diff", 0.15), ("dot_product", 0.70)]:
            res = orch.run_sso_authentication(
                user_id="dr.chen",
                rp_id="ehr.healthcenter.example",
                probe_scenario=scen,
                circuit_mode=circ,
                tamper_mode="none",
                threshold=thresh,
            )
            c = res["crypto"]
            report["scenarios"][scen][circ] = {
                "threshold": thresh,
                "plaintext_score": round(c["expected_plaintext_score"], 4),
                "ckks_decrypted_score": round(c["ckks_decrypted_score"], 4),
                "abs_error": float(f"{c['ckks_abs_error']:.2e}"),
                "outcome": res["outcome"],
                "auth_granted": c["auth_granted"],
                "sd_jwt_issued": res["sd_jwt"] is not None,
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
            scen = "stolen_account" if atk in ("forge_score_zero", "replay_session") else "normal_shift"
            res = orch.run_sso_authentication(
                user_id="dr.chen",
                rp_id="epcs.healthcenter.example",
                probe_scenario=scen,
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
        r = orch.run_sso_authentication("dr.chen", rp_id, "normal_shift")
        portal_subs[rp_id] = r["sso"]["pairwise_sub"]
        portal_pids[rp_id] = r["sso"]["uppresso_blinded_pid_rp"]
    report["unlinkability"] = {
        "portals_tested": len(portal_subs),
        "unique_pairwise_subs": len(set(portal_subs.values())),
        "unique_blinded_pids": len(set(portal_pids.values())),
    }
    return report


if __name__ == "__main__":
    print(json.dumps(run_benchmark(50), indent=2))
