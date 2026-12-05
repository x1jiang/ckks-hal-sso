"""Benchmark harness for fast-anything profiling of Healthcare CKKS-HAL-SSO."""

from sso_protocol import CkksHalSsoOrchestrator


def main() -> None:
    orch = CkksHalSsoOrchestrator()
    for i in range(25):
        mode = "squared_diff" if i % 2 == 0 else "dot_product"
        thresh = 0.15 if mode == "squared_diff" else 0.85
        res = orch.run_sso_authentication(
            user_id="dr.chen",
            rp_id="ehr.healthcenter.example",
            probe_scenario="genuine_low_noise",
            circuit_mode=mode,
            tamper_mode="none",
            threshold=thresh,
        )
        assert res["outcome"] == "SSO_AUTHENTICATED"


if __name__ == "__main__":
    main()
