"""FastAPI Demo Webapp for CKKS-HAL-SSO (Zero-Trust Clinical Context Risk SSO with OpenFHE v1.6.1 + Hardened HAL CF13)."""

from __future__ import annotations

import logging
import math
from pathlib import Path
from typing import Literal

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field, field_validator

from oidc_provider import build_oidc_and_cloud_router
from sso_protocol import CkksHalSsoOrchestrator

logger = logging.getLogger("ckks_hal_sso")
BASE_DIR = Path(__file__).resolve().parent
STATIC_DIR = BASE_DIR / "static"

app = FastAPI(
    title="CKKS-HAL-SSO · Healthcare Zero-Trust Encrypted SSO",
    description="OpenFHE v1.6.1 CKKSRNS (128-bit PQ) + Hardened HAL CF13 + OIDC/Shadow Mode + Blind Cloud Wire Split",
    version="1.3.0",
)

orchestrator = CkksHalSsoOrchestrator()
oidc_router, oidc_state = build_oidc_and_cloud_router(orchestrator)
app.include_router(oidc_router)


class ReinitRequest(BaseModel):
    quantum_security: bool = True


class EnrollRequest(BaseModel):
    user_id: str = Field(..., min_length=1, max_length=40)
    display_name: str = Field("", max_length=80)
    embedding: list[float] = Field(..., min_length=4, max_length=64)

    @field_validator("embedding")
    @classmethod
    def check_finite_embedding(cls, vals: list[float]) -> list[float]:
        if not all(math.isfinite(v) for v in vals):
            raise ValueError("embedding must contain only finite numbers")
        return vals


class SsoLoginRequest(BaseModel):
    user_id: str = "dr.chen"
    rp_id: str = "ehr.healthcenter.example"
    probe_scenario: Literal[
        "normal_shift",
        "remote_consult",
        "stolen_account",
        "genuine_low_noise",
        "genuine_moderate_noise",
        "impostor",
    ] = "normal_shift"
    custom_noise: float | None = Field(default=None, ge=0.0, le=1.0, allow_inf_nan=False)
    context_signals: list[float] | None = Field(default=None, min_length=4, max_length=64)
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
    threshold: float = Field(default=0.15, ge=-10.0, le=100.0, allow_inf_nan=False)
    signature_alg: Literal["ES256", "ML-DSA-65"] = "ES256"

    @field_validator("context_signals")
    @classmethod
    def check_finite_context(cls, vals: list[float] | None) -> list[float] | None:
        if vals is not None and not all(math.isfinite(v) and 0.0 <= v <= 1.0 for v in vals):
            raise ValueError("context_signals must contain finite numbers between 0.0 and 1.0")
        return vals


@app.middleware("http")
async def add_security_headers(request: Request, call_next):
    response = await call_next(request)
    if request.headers.get("x-forwarded-proto") == "https":
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    return response


@app.api_route("/", methods=["GET", "HEAD"])
def index(request: Request) -> Response:
    if request.method == "HEAD":
        return Response(status_code=200, media_type="text/html")
    return FileResponse(STATIC_DIR / "index.html")


@app.api_route("/overview", methods=["GET", "HEAD"])
def simplified_overview(request: Request) -> Response:
    if request.method == "HEAD":
        return Response(status_code=200, media_type="text/html")
    return FileResponse(STATIC_DIR / "overview.html")


@app.api_route("/eli5", methods=["GET", "HEAD"])
def eli5_alias(request: Request) -> Response:
    """Backward-compatible alias to the simplified scientific overview."""
    if request.method == "HEAD":
        return Response(status_code=200, media_type="text/html")
    return FileResponse(STATIC_DIR / "overview.html")


@app.get("/healthz")
def healthz() -> dict:
    return {"ok": True, "engine": orchestrator.get_status()["engine"].get("security_level")}


@app.get("/api/status")
def api_status() -> dict:
    return orchestrator.get_status()


@app.post("/api/reinit")
def api_reinit(req: ReinitRequest) -> dict:
    status = orchestrator.reinitialize(quantum_security=req.quantum_security)
    return {"ok": True, "engine": status, "full_status": orchestrator.get_status()}


@app.post("/api/enroll")
def api_enroll(req: EnrollRequest) -> dict:
    try:
        res = orchestrator.enroll_user(req.user_id, req.display_name, req.embedding)
        return {"ok": True, "enrolled": res, "users": orchestrator.get_status()["users"]}
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except Exception as exc:
        logger.exception("Enrollment failed")
        raise HTTPException(status_code=500, detail="Enrollment failed due to an internal error") from exc


@app.post("/api/sso/login")
def api_sso_login(req: SsoLoginRequest) -> dict:
    try:
        return orchestrator.run_sso_authentication(
            user_id=req.user_id,
            rp_id=req.rp_id,
            probe_scenario=req.probe_scenario,
            custom_noise=req.custom_noise,
            context_signals=req.context_signals,
            circuit_mode=req.circuit_mode,
            tamper_mode=req.tamper_mode,
            threshold=req.threshold,
            signature_alg=req.signature_alg,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except Exception as exc:
        logger.exception("SSO authentication failed")
        raise HTTPException(status_code=500, detail="Authentication failed due to an internal error") from exc


app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")
