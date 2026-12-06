"""Standalone Zero-Key Blind Cloud Evaluator (Phase B physically separated cloud server).

This FastAPI process NEVER generates or stores sk_CKKS, sk_HAL, IdP signing keys,
or plaintext clinical signals. It holds only OpenFHE public ring parameters and
serialized (ct_base, tag_base) pairs uploaded by workstation agents.

Run:
    uvicorn cloud_eval_app:app --host 0.0.0.0 --port 8081
"""

from __future__ import annotations

import asyncio
import threading
import time
from typing import Any, Literal

from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.responses import Response
from pydantic import BaseModel, Field

from sso_protocol import MAX_CKWB_FRAME_BYTES, NativeCkksHalEngine, pack_ckwb_frame, unpack_ckwb_frame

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


@app.post("/api/cloud/enroll-bin")
async def cloud_enroll_bin(
    request: Request,
    x_user_id: str = Header(..., alias="X-Ckks-User-Id", min_length=1, max_length=64),
) -> dict[str, Any]:
    raw_frame = await _read_bounded_body(request)
    try:
        ct_b64, tag_b64, stats = unpack_ckwb_frame(raw_frame)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=f"Malformed CKWB binary frame: {exc}") from exc

    def _store() -> dict[str, Any]:
        with _lock:
            return _engine.cloud_store_enrolled(x_user_id, ct_b64, tag_b64)

    res = await asyncio.to_thread(_store)
    if not res.get("ok"):
        raise HTTPException(status_code=400, detail=res.get("error", "Cloud binary enroll failed"))
    with _lock:
        _enrolled_meta[x_user_id] = {
            "ct_base_bytes": res["ct_base_bytes"],
            "tag_base_bytes": res["tag_base_bytes"],
            "wire_frame_bytes": stats["wire_frame_bytes"],
            "updated_at": int(time.time()),
        }
    res["wire_frame_bytes"] = stats["wire_frame_bytes"]
    return res


@app.post("/api/cloud/eval-bin")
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
    raw_frame = await _read_bounded_body(request)
    try:
        ct_now_b64, tag_now_b64, _ = unpack_ckwb_frame(raw_frame)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=f"Malformed CKWB binary probe frame: {exc}") from exc

    def _eval() -> dict[str, Any]:
        with _lock:
            return _engine.cloud_eval_wire(
                user_id=x_user_id,
                circuit_mode=x_circuit_mode,
                tamper_mode=x_tamper_mode,
                ct_now_b64=ct_now_b64,
                tag_now_b64=tag_now_b64,
            )

    res = await asyncio.to_thread(_eval)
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
