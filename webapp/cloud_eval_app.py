"""Standalone Zero-Key Blind Cloud Evaluator (Phase B physically separated cloud server).

This FastAPI process NEVER generates or stores sk_CKKS, sk_HAL, IdP signing keys,
or plaintext clinical signals. It holds only OpenFHE public ring parameters and
serialized (ct_base, tag_base) pairs uploaded by workstation agents.

Run:
    uvicorn cloud_eval_app:app --host 0.0.0.0 --port 8081
"""

from __future__ import annotations

import threading
import time
from typing import Any, Literal

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field

from sso_protocol import NativeCkksHalEngine

app = FastAPI(
    title="CKKS-HAL-SSO · Blind Cloud Evaluator (Zero-Key)",
    description="Stateless OpenFHE v1.6.1 CKKSRNS + HAL CF13 evaluator holding ZERO secret keys.",
    version="1.3.0",
)

_lock = threading.RLock()
_engine = NativeCkksHalEngine()
_engine_status = _engine.init(quantum_security=True)
_enrolled_meta: dict[str, dict[str, Any]] = {}


MAX_WIRE_B64_LEN = 12 * 1024 * 1024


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


@app.get("/healthz")
def healthz() -> dict[str, Any]:
    return {"ok": True, "role": "cloud_only", "cloud_holds_secret_keys": False}


@app.get("/api/cloud/status")
def cloud_status() -> dict[str, Any]:
    with _lock:
        return {
            "ok": True,
            "role": "cloud_only",
            "cloud_holds_secret_keys": False,
            "engine": _engine_status,
            "enrolled_encrypted_baselines": len(_enrolled_meta),
            "enrolled_user_ids": sorted(_enrolled_meta.keys()),
        }


@app.post("/api/cloud/enroll")
def cloud_enroll(req: CloudEnrollRequest) -> dict[str, Any]:
    with _lock:
        res = _engine.cloud_store_enrolled(req.user_id, req.ct_base_b64, req.tag_base_b64)
    if not res.get("ok"):
        raise HTTPException(status_code=400, detail=res.get("error", "Cloud enroll failed"))
    with _lock:
        _enrolled_meta[req.user_id] = {
            "ct_base_bytes": res["ct_base_bytes"],
            "tag_base_bytes": res["tag_base_bytes"],
            "updated_at": int(time.time()),
        }
    return res


@app.post("/api/cloud/eval")
def cloud_eval(req: CloudEvalRequest) -> dict[str, Any]:
    with _lock:
        res = _engine.cloud_eval_wire(
            user_id=req.user_id,
            circuit_mode=req.circuit_mode,
            tamper_mode=req.tamper_mode,
            ct_now_b64=req.ct_now_b64,
            tag_now_b64=req.tag_now_b64,
        )
    if not res.get("ok"):
        raise HTTPException(status_code=400, detail=res.get("error", "Cloud blind evaluation failed"))
    return res
