"""
CKKS-HAL-SSO Protocol Layer (Zero-Trust Clinical Context Risk SSO):
  - Bridges Python FastAPI to the native C++ OpenFHE v1.6.1 CKKSRNS + Hardened HAL CF13 engine
  - Encrypts 5 policy-weighted locally collectible workstation context signals at login time
    (Ward Wi-Fi/VPN, Managed MDM/disk encryption, MFA assurance/freshness, Clinical hours,
    Hardware key/TLS) so an external cloud risk engine computes risk scores blindly without
    surveilling clinician behavior
  - Implements OAuth 2.1 + OIDC + FAPI 2.0 (PKCE S256, ES256 DPoP sender-constrained JWTs per RFC 9449)
  - Implements UPPRESSO / POIDC privacy-preserving pairwise sub_pair & blinded RP identifiers (PID_RP)
  - Issues minimal-disclosure SD-JWT assertions (RFC 9901 style) only after HAL Verify + CKKS Decrypt
  - Thread-safe across concurrent FastAPI worker threads via threading.RLock
"""

from __future__ import annotations

import base64
import ctypes
import hashlib
import hmac
import json
import math
import platform
import secrets
import struct
import threading
import time
import zlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, mldsa
from cryptography.hazmat.primitives.asymmetric.utils import (
    decode_dss_signature,
    encode_dss_signature,
)

SUPPORTED_SIG_ALGS: tuple[str, ...] = ("ES256", "ML-DSA-65")
MAX_CKWB_FRAME_BYTES: int = 16 * 1024 * 1024

IDP_ISSUER = "https://sso-idp.healthcenter.example"
EVALUATOR_AUD = "https://risk-evaluator.healthcenter.example"
EVALUATOR_HTU = "https://risk-evaluator.healthcenter.example/ckks-eval"
DPOP_MAX_CLOCK_SKEW_SEC = 120

CLINICAL_CONTEXT_SIGNALS: list[dict[str, Any]] = [
    {
        "key": "ward_wifi",
        "label": "Ward Wi-Fi / VPN",
        "weight": 0.18,
        "low_hint": "Unknown external IP",
        "high_hint": "Verified clinical VLAN",
    },
    {
        "key": "device_posture",
        "label": "Managed MDM",
        "weight": 0.26,
        "low_hint": "Unmanaged laptop",
        "high_hint": "MDM + disk encrypted",
    },
    {
        "key": "mfa_freshness",
        "label": "MFA assurance",
        "weight": 0.20,
        "low_hint": "No recent MFA / expired",
        "high_hint": "Passkey / Push / Badge (SMS fallback)",
    },
    {
        "key": "time_window",
        "label": "Clinical hours",
        "weight": 0.12,
        "low_hint": "Off-hours (3 AM)",
        "high_hint": "Normal care hours",
    },
    {
        "key": "session_hygiene",
        "label": "Hardware key / TLS",
        "weight": 0.24,
        "low_hint": "Suspicious proxy",
        "high_hint": "Hardware-bound DPoP",
    },
]

CONTEXT_DIM = len(CLINICAL_CONTEXT_SIGNALS)
SIGNAL_WEIGHTS: tuple[float, ...] = tuple(float(s["weight"]) for s in CLINICAL_CONTEXT_SIGNALS)
SCENARIO_ALIASES: dict[str, str] = {
    "normal_shift": "normal_shift",
    "remote_consult": "remote_consult",
    "stolen_account": "stolen_account",
    # Backward-compatible aliases
    "genuine_low_noise": "normal_shift",
    "genuine_moderate_noise": "remote_consult",
    "impostor": "stolen_account",
}


# ---- NIST P-256 (secp256r1) Oblivious Blind UPPRESSO Group Operations ----
_P256_P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
_P256_A = _P256_P - 3
_P256_B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
_P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551


def _p256_jac_double(pt: tuple[int, int, int]) -> tuple[int, int, int]:
    x1, y1, z1 = pt
    if y1 == 0 or z1 == 0:
        return (0, 1, 0)
    p = _P256_P
    zz = (z1 * z1) % p
    yy = (y1 * y1) % p
    s = (4 * x1 * yy) % p
    m = (3 * ((x1 - zz) % p) * ((x1 + zz) % p)) % p  # since a = -3 mod p
    x3 = (m * m - 2 * s) % p
    y3 = (m * (s - x3) - 8 * yy * yy) % p
    z3 = (2 * y1 * z1) % p
    return (x3, y3, z3)


def _p256_jac_add(p1: tuple[int, int, int], p2: tuple[int, int, int]) -> tuple[int, int, int]:
    x1, y1, z1 = p1
    x2, y2, z2 = p2
    if z1 == 0:
        return p2
    if z2 == 0:
        return p1
    p = _P256_P
    z1z1 = (z1 * z1) % p
    z2z2 = (z2 * z2) % p
    u1 = (x1 * z2z2) % p
    u2 = (x2 * z1z1) % p
    s1 = (y1 * z2 * z2z2) % p
    s2 = (y2 * z1 * z1z1) % p
    if u1 == u2:
        return _p256_jac_double(p1) if s1 == s2 else (0, 1, 0)
    h = (u2 - u1) % p
    r = (s2 - s1) % p
    hh = (h * h) % p
    hhh = (h * hh) % p
    v = (u1 * hh) % p
    x3 = (r * r - hhh - 2 * v) % p
    y3 = (r * (v - x3) - s1 * hhh) % p
    z3 = (h * z1 * z2) % p
    return (x3, y3, z3)


def _p256_scalar_mul(k: int, pt: tuple[int, int]) -> tuple[int, int]:
    k %= _P256_N
    if k == 0:
        raise ValueError("Scalar must be nonzero modulo P-256 order")
    res = (0, 1, 0)
    addend = (pt[0], pt[1], 1)
    while k:
        if k & 1:
            res = _p256_jac_add(res, addend)
        addend = _p256_jac_double(addend)
        k >>= 1
    p = _P256_P
    z_inv = pow(res[2], p - 2, p)
    z_inv2 = (z_inv * z_inv) % p
    z_inv3 = (z_inv2 * z_inv) % p
    return ((res[0] * z_inv2) % p, (res[1] * z_inv3) % p)


def p256_compress(pt: tuple[int, int]) -> bytes:
    prefix = b"\x02" if (pt[1] % 2 == 0) else b"\x03"
    return prefix + pt[0].to_bytes(32, "big")


def p256_hash_to_point(rp_id: str) -> tuple[int, int]:
    """Deterministic hash-to-curve on NIST P-256 (p ≡ 3 mod 4) via try-and-increment."""
    p = _P256_P
    for ctr in range(256):
        digest = hashlib.sha256(f"UPPRESSO-P256-H|{rp_id}|{ctr}".encode("utf-8")).digest()
        x = int.from_bytes(digest, "big") % p
        rhs = (pow(x, 3, p) + _P256_A * x + _P256_B) % p
        y = pow(rhs, (p + 1) // 4, p)
        if (y * y) % p == rhs:
            if y % 2 != 0:
                y = p - y
            return (x, y)
    raise RuntimeError("Failed to hash rp_id onto P-256 curve")


def b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode(s: str) -> bytes:
    pad = "=" * ((4 - len(s) % 4) % 4)
    return base64.urlsafe_b64decode(s + pad)


def sign_jwt(
    header: dict[str, Any],
    payload: dict[str, Any],
    private_key: ec.EllipticCurvePrivateKey | mldsa.MLDSA65PrivateKey,
) -> str:
    """Sign a JWS compact token with either ES256 (ECDSA P-256) or ML-DSA-65 (NIST FIPS 204)."""
    alg = header.get("alg")
    h_b64 = b64url_encode(json.dumps(header, separators=(",", ":"), sort_keys=True).encode())
    p_b64 = b64url_encode(json.dumps(payload, separators=(",", ":"), sort_keys=True).encode())
    signing_input = f"{h_b64}.{p_b64}".encode("ascii")

    if isinstance(private_key, mldsa.MLDSA65PrivateKey):
        if alg != "ML-DSA-65":
            raise ValueError(f"Key/header alg mismatch for ML-DSA-65 key: {alg}")
        raw_sig = private_key.sign(signing_input)
    elif isinstance(private_key, ec.EllipticCurvePrivateKey):
        if alg != "ES256":
            raise ValueError(f"Key/header alg mismatch for ES256 key: {alg}")
        der_sig = private_key.sign(signing_input, ec.ECDSA(hashes.SHA256()))
        r, s = decode_dss_signature(der_sig)
        raw_sig = r.to_bytes(32, "big") + s.to_bytes(32, "big")
    else:
        raise TypeError("Unsupported private key type for JWT signing")
    return f"{h_b64}.{p_b64}.{b64url_encode(raw_sig)}"


def sign_es256_jwt(header: dict[str, Any], payload: dict[str, Any], private_key: ec.EllipticCurvePrivateKey) -> str:
    return sign_jwt(header, payload, private_key)


def verify_jwt(
    token: str,
    public_key: ec.EllipticCurvePublicKey | mldsa.MLDSA65PublicKey | dict[str, Any],
    *,
    expected_typ: str | None = None,
    expected_iss: str | None = None,
    expected_aud: str | None = None,
    allowed_algs: tuple[str, ...] = SUPPORTED_SIG_ALGS,
) -> tuple[bool, dict[str, Any], dict[str, Any], str]:
    """Fail-closed JWS verification supporting ES256 and NIST FIPS 204 ML-DSA-65."""
    try:
        parts = token.split(".")
        if len(parts) != 3:
            return False, {}, {}, "Malformed JWT structure"
        header = json.loads(b64url_decode(parts[0]))
        payload = json.loads(b64url_decode(parts[1]))
        if not isinstance(header, dict) or not isinstance(payload, dict):
            return False, {}, {}, "JWT header/payload must be JSON objects"
        alg = str(header.get("alg", ""))
        if alg not in allowed_algs:
            return False, header, payload, f"Unsupported JWT alg: {alg}"
        if expected_typ is not None and header.get("typ") != expected_typ:
            return False, header, payload, f"Unexpected JWT typ: {header.get('typ')}"

        key_obj = public_key.get(alg) if isinstance(public_key, dict) else public_key
        if key_obj is None:
            return False, header, payload, f"No public key configured for alg: {alg}"

        raw_sig = b64url_decode(parts[2])
        signing_input = f"{parts[0]}.{parts[1]}".encode("ascii")

        if alg == "ES256":
            if not isinstance(key_obj, ec.EllipticCurvePublicKey):
                return False, header, payload, "Key type mismatch: expected EC P-256 public key for ES256"
            if len(raw_sig) != 64:
                return False, header, payload, "Invalid ES256 signature length"
            r = int.from_bytes(raw_sig[:32], "big")
            s = int.from_bytes(raw_sig[32:], "big")
            der_sig = encode_dss_signature(r, s)
            key_obj.verify(der_sig, signing_input, ec.ECDSA(hashes.SHA256()))
        elif alg == "ML-DSA-65":
            if not isinstance(key_obj, mldsa.MLDSA65PublicKey):
                return False, header, payload, "Key type mismatch: expected ML-DSA-65 public key"
            if len(raw_sig) != 3309:
                return False, header, payload, f"Invalid ML-DSA-65 signature length: {len(raw_sig)}"
            key_obj.verify(raw_sig, signing_input)
        else:
            return False, header, payload, f"Unsupported JWT alg: {alg}"

        now = int(time.time())
        if "exp" in payload and now > int(payload["exp"]):
            return False, header, payload, "JWT expired"
        if "nbf" in payload and now + DPOP_MAX_CLOCK_SKEW_SEC < int(payload["nbf"]):
            return False, header, payload, "JWT not yet valid"
        if "iat" in payload and abs(now - int(payload["iat"])) > 600:
            return False, header, payload, "JWT iat outside acceptable clock skew"
        if expected_iss is not None and payload.get("iss") != expected_iss:
            return False, header, payload, "JWT iss mismatch"
        if expected_aud is not None and payload.get("aud") != expected_aud:
            return False, header, payload, "JWT aud mismatch"
        return True, header, payload, "OK"
    except (InvalidSignature, ValueError, KeyError, TypeError, json.JSONDecodeError) as exc:
        return False, {}, {}, f"JWT verification failed: {exc}"


def verify_es256_jwt(
    token: str,
    public_key: ec.EllipticCurvePublicKey,
    *,
    expected_typ: str | None = None,
    expected_iss: str | None = None,
    expected_aud: str | None = None,
) -> tuple[bool, dict[str, Any], dict[str, Any], str]:
    return verify_jwt(
        token,
        public_key,
        expected_typ=expected_typ,
        expected_iss=expected_iss,
        expected_aud=expected_aud,
        allowed_algs=("ES256",),
    )


def ec_public_key_to_jwk(pub: ec.EllipticCurvePublicKey, kid: str | None = None) -> dict[str, str]:
    nums = pub.public_numbers()
    jwk = {
        "kty": "EC",
        "crv": "P-256",
        "x": b64url_encode(nums.x.to_bytes(32, "big")),
        "y": b64url_encode(nums.y.to_bytes(32, "big")),
    }
    if kid:
        jwk["kid"] = kid
    return jwk


def mldsa_public_key_to_jwk(pub: mldsa.MLDSA65PublicKey, kid: str | None = None) -> dict[str, str]:
    """Serialize NIST FIPS 204 ML-DSA-65 public key as IETF JOSE AKP JWK (draft-ietf-cose-dilithium)."""
    raw_pub = pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    jwk = {
        "kty": "AKP",
        "alg": "ML-DSA-65",
        "pub": b64url_encode(raw_pub),
    }
    if kid:
        jwk["kid"] = kid
    return jwk


def public_key_to_jwk(
    pub: ec.EllipticCurvePublicKey | mldsa.MLDSA65PublicKey, kid: str | None = None
) -> dict[str, str]:
    if isinstance(pub, mldsa.MLDSA65PublicKey):
        return mldsa_public_key_to_jwk(pub, kid=kid)
    return ec_public_key_to_jwk(pub, kid=kid)


def jwk_thumbprint(jwk: dict[str, Any]) -> str:
    if not isinstance(jwk, dict):
        raise ValueError("JWK must be a dict")
    if jwk.get("kty") == "EC" and jwk.get("crv") == "P-256":
        canonical_obj = {"crv": jwk["crv"], "kty": jwk["kty"], "x": jwk["x"], "y": jwk["y"]}
    elif jwk.get("kty") == "AKP" and jwk.get("alg") == "ML-DSA-65":
        canonical_obj = {"alg": jwk["alg"], "kty": jwk["kty"], "pub": jwk["pub"]}
    else:
        raise ValueError("Unsupported JWK type; expected EC P-256 or AKP ML-DSA-65")
    canonical = json.dumps(canonical_obj, separators=(",", ":"), sort_keys=True).encode("ascii")
    return b64url_encode(hashlib.sha256(canonical).digest())


def jwk_to_ec_public_key(jwk: dict[str, Any]) -> ec.EllipticCurvePublicKey:
    if not isinstance(jwk, dict) or jwk.get("kty") != "EC" or jwk.get("crv") != "P-256":
        raise ValueError("Unsupported JWK; only EC P-256 public keys are accepted")
    x_bytes = b64url_decode(jwk["x"])
    y_bytes = b64url_decode(jwk["y"])
    if len(x_bytes) != 32 or len(y_bytes) != 32:
        raise ValueError("Invalid P-256 coordinate length")
    x = int.from_bytes(x_bytes, "big")
    y = int.from_bytes(y_bytes, "big")
    return ec.EllipticCurvePublicNumbers(x, y, ec.SECP256R1()).public_key()


def jwk_to_mldsa_public_key(jwk: dict[str, Any]) -> mldsa.MLDSA65PublicKey:
    if not isinstance(jwk, dict) or jwk.get("kty") != "AKP" or jwk.get("alg") != "ML-DSA-65":
        raise ValueError("Unsupported JWK; expected AKP ML-DSA-65 public key")
    pub_bytes = b64url_decode(jwk["pub"])
    if len(pub_bytes) != 1952:
        raise ValueError(f"Invalid ML-DSA-65 public key length: {len(pub_bytes)}")
    return mldsa.MLDSA65PublicKey.from_public_bytes(pub_bytes)


def jwk_to_public_key(jwk: dict[str, Any]) -> ec.EllipticCurvePublicKey | mldsa.MLDSA65PublicKey:
    if not isinstance(jwk, dict):
        raise ValueError("JWK must be a JSON object")
    if jwk.get("kty") == "AKP" and jwk.get("alg") == "ML-DSA-65":
        return jwk_to_mldsa_public_key(jwk)
    return jwk_to_ec_public_key(jwk)


def pack_ckwb_frame(ct_b64: str, tag_b64: str, *, compress: bool = False) -> bytes:
    """Pack Base64 ciphertext + HAL tag into a compact binary CKWB v1 stream (-25% vs JSON Base64)."""
    ct_raw = base64.b64decode(ct_b64)
    tag_raw = base64.b64decode(tag_b64)
    body = struct.pack(">II", len(ct_raw), len(tag_raw)) + ct_raw + tag_raw
    flags = 1 if compress else 0
    if compress:
        body = zlib.compress(body, level=1)
    return b"CKWB\x01" + bytes([flags]) + body


def unpack_ckwb_frame(frame: bytes) -> tuple[str, str, dict[str, int]]:
    """Unpack a binary CKWB v1 frame into (ct_b64, tag_b64, byte_stats) with strict bounds checks."""
    if len(frame) < 14 or len(frame) > MAX_CKWB_FRAME_BYTES:
        raise ValueError("Invalid CKWB binary wire frame size")
    if frame[:5] != b"CKWB\x01":
        raise ValueError("Invalid CKWB binary wire magic/version")
    flags = frame[5]
    payload = frame[6:]
    if flags & 1:
        decomp = zlib.decompressobj()
        payload = decomp.decompress(payload, MAX_CKWB_FRAME_BYTES)
        if decomp.unconsumed_tail:
            raise ValueError("Compressed CKWB payload exceeds maximum frame limit")
    if len(payload) < 8:
        raise ValueError("Truncated CKWB binary payload header")
    ct_len, tag_len = struct.unpack(">II", payload[:8])
    if ct_len == 0 or tag_len == 0 or 8 + ct_len + tag_len != len(payload):
        raise ValueError("CKWB binary length header mismatch")
    ct_raw = payload[8 : 8 + ct_len]
    tag_raw = payload[8 + ct_len :]
    return (
        base64.b64encode(ct_raw).decode("ascii"),
        base64.b64encode(tag_raw).decode("ascii"),
        {
            "wire_frame_bytes": len(frame),
            "ct_binary_bytes": ct_len,
            "tag_binary_bytes": tag_len,
            "compressed": bool(flags & 1),
        },
    )


def validate_context_vec(vec: list[float]) -> list[float]:
    if not vec:
        raise ValueError("Clinical context vector cannot be empty")
    if not all(isinstance(v, (int, float)) and math.isfinite(v) for v in vec):
        raise ValueError("Clinical context vector contains non-finite value (NaN or Inf)")
    clamped = [max(0.0, min(1.0, float(v))) for v in vec]
    if sum(v * v for v in clamped) < 1e-12:
        raise ValueError("Clinical context vector cannot be all zeros")
    return clamped


def scale_for_ckks(raw_vec: list[float]) -> list[float]:
    """Scale [0, 1]^d by sqrt(w_i) (default policy weights sum to 1.0) so squared_diff computes
    weighted risk sum_i w_i (x_i - b_i)^2 in [0, 1] and dot_product computes weighted trust
    sum_i w_i x_i b_i in [0, 1] with zero change to the depth-1 OpenFHE CKKS / HAL CF13 circuit."""
    if len(raw_vec) == len(SIGNAL_WEIGHTS):
        return [v * math.sqrt(w) for v, w in zip(raw_vec, SIGNAL_WEIGHTS)]
    inv_sqrt_d = 1.0 / math.sqrt(len(raw_vec))
    return [v * inv_sqrt_d for v in raw_vec]


class NativeCkksHalEngine:
    """In-process ctypes wrapper around libckks_hal (.dylib on macOS, .so on Linux)."""

    def __init__(self, lib_path: Path | None = None) -> None:
        if lib_path is None:
            ext = ".dylib" if platform.system() == "Darwin" else ".so"
            lib_path = Path(__file__).resolve().parent.parent / "engine" / "build" / f"libckks_hal{ext}"
        if not lib_path.exists():
            raise FileNotFoundError(f"Native OpenFHE engine not found at {lib_path}")
        self.lib = ctypes.CDLL(str(lib_path))

        self.lib.ckks_hal_init.argtypes = [ctypes.c_int]
        self.lib.ckks_hal_init.restype = ctypes.c_void_p

        self.lib.ckks_hal_enroll.argtypes = [
            ctypes.c_char_p,
            ctypes.c_char_p,
            ctypes.POINTER(ctypes.c_double),
            ctypes.c_int,
        ]
        self.lib.ckks_hal_enroll.restype = ctypes.c_void_p

        self.lib.ckks_hal_auth_eval.argtypes = [
            ctypes.c_char_p,
            ctypes.c_char_p,
            ctypes.POINTER(ctypes.c_double),
            ctypes.c_int,
            ctypes.c_char_p,
            ctypes.c_char_p,
            ctypes.c_double,
        ]
        self.lib.ckks_hal_auth_eval.restype = ctypes.c_void_p

        # Phase B: Physically separated Client-Cloud Wire-Split C-ABI
        self.lib.ckks_hal_client_enroll_wire.argtypes = [
            ctypes.c_char_p,
            ctypes.c_char_p,
            ctypes.POINTER(ctypes.c_double),
            ctypes.c_int,
        ]
        self.lib.ckks_hal_client_enroll_wire.restype = ctypes.c_void_p

        self.lib.ckks_hal_cloud_store_enrolled.argtypes = [
            ctypes.c_char_p,
            ctypes.c_char_p,
            ctypes.c_char_p,
        ]
        self.lib.ckks_hal_cloud_store_enrolled.restype = ctypes.c_void_p

        self.lib.ckks_hal_client_prepare_probe_wire.argtypes = [
            ctypes.c_char_p,
            ctypes.c_char_p,
            ctypes.POINTER(ctypes.c_double),
            ctypes.c_int,
        ]
        self.lib.ckks_hal_client_prepare_probe_wire.restype = ctypes.c_void_p

        self.lib.ckks_hal_cloud_eval_wire.argtypes = [
            ctypes.c_char_p,
            ctypes.c_char_p,
            ctypes.c_char_p,
            ctypes.c_char_p,
            ctypes.c_char_p,
        ]
        self.lib.ckks_hal_cloud_eval_wire.restype = ctypes.c_void_p

        self.lib.ckks_hal_client_verify_decrypt_wire.argtypes = [
            ctypes.c_char_p,
            ctypes.c_char_p,
            ctypes.c_char_p,
            ctypes.c_double,
            ctypes.c_char_p,
            ctypes.c_char_p,
        ]
        self.lib.ckks_hal_client_verify_decrypt_wire.restype = ctypes.c_void_p

        self.lib.ckks_hal_free_str.argtypes = [ctypes.c_void_p]
        self.lib.ckks_hal_free_str.restype = None

    def _call_json(self, ptr: int) -> dict[str, Any]:
        if not ptr:
            raise RuntimeError("Native engine returned NULL pointer")
        try:
            raw = ctypes.string_at(ptr).decode("utf-8")
            return json.loads(raw)
        finally:
            self.lib.ckks_hal_free_str(ptr)

    def init(self, quantum_security: bool = True) -> dict[str, Any]:
        return self._call_json(self.lib.ckks_hal_init(1 if quantum_security else 0))

    def enroll(self, user_id: str, dataset_id_enroll: str, vec: list[float]) -> dict[str, Any]:
        arr = (ctypes.c_double * len(vec))(*vec)
        return self._call_json(
            self.lib.ckks_hal_enroll(
                user_id.encode("utf-8"),
                dataset_id_enroll.encode("utf-8"),
                arr,
                len(vec),
            )
        )

    def auth_eval(
        self,
        user_id: str,
        dataset_id_session: str,
        probe_vec: list[float],
        circuit_mode: str,
        tamper_mode: str,
        threshold: float,
    ) -> dict[str, Any]:
        arr = (ctypes.c_double * len(probe_vec))(*probe_vec)
        return self._call_json(
            self.lib.ckks_hal_auth_eval(
                user_id.encode("utf-8"),
                dataset_id_session.encode("utf-8"),
                arr,
                len(probe_vec),
                circuit_mode.encode("utf-8"),
                tamper_mode.encode("utf-8"),
                float(threshold),
            )
        )

    def client_enroll_wire(self, user_id: str, dataset_id_enroll: str, vec: list[float]) -> dict[str, Any]:
        arr = (ctypes.c_double * len(vec))(*vec)
        return self._call_json(
            self.lib.ckks_hal_client_enroll_wire(
                user_id.encode("utf-8"),
                dataset_id_enroll.encode("utf-8"),
                arr,
                len(vec),
            )
        )

    def cloud_store_enrolled(self, user_id: str, ct_base_b64: str, tag_base_b64: str) -> dict[str, Any]:
        return self._call_json(
            self.lib.ckks_hal_cloud_store_enrolled(
                user_id.encode("utf-8"),
                ct_base_b64.encode("ascii"),
                tag_base_b64.encode("ascii"),
            )
        )

    def client_prepare_probe_wire(self, user_id: str, dataset_id_session: str, probe_vec: list[float]) -> dict[str, Any]:
        arr = (ctypes.c_double * len(probe_vec))(*probe_vec)
        return self._call_json(
            self.lib.ckks_hal_client_prepare_probe_wire(
                user_id.encode("utf-8"),
                dataset_id_session.encode("utf-8"),
                arr,
                len(probe_vec),
            )
        )

    def cloud_eval_wire(
        self,
        user_id: str,
        circuit_mode: str,
        tamper_mode: str,
        ct_now_b64: str,
        tag_now_b64: str,
    ) -> dict[str, Any]:
        return self._call_json(
            self.lib.ckks_hal_cloud_eval_wire(
                user_id.encode("utf-8"),
                circuit_mode.encode("utf-8"),
                tamper_mode.encode("utf-8"),
                ct_now_b64.encode("ascii"),
                tag_now_b64.encode("ascii"),
            )
        )

    def client_verify_decrypt_wire(
        self,
        user_id: str,
        dataset_id_session: str,
        circuit_mode: str,
        threshold: float,
        ct_out_b64: str,
        tag_out_b64: str,
    ) -> dict[str, Any]:
        return self._call_json(
            self.lib.ckks_hal_client_verify_decrypt_wire(
                user_id.encode("utf-8"),
                dataset_id_session.encode("utf-8"),
                circuit_mode.encode("utf-8"),
                float(threshold),
                ct_out_b64.encode("ascii"),
                tag_out_b64.encode("ascii"),
            )
        )


@dataclass
class EnrolledUserRecord:
    user_id: str
    display_name: str
    tenant_id: str
    enrolled_dataset_id: str
    baseline_raw: list[float]
    enrolled_scaled_vec: list[float]
    passkey_credential_id: str
    enroll_telemetry: dict[str, Any]
    dpop_priv: ec.EllipticCurvePrivateKey = field(default_factory=lambda: ec.generate_private_key(ec.SECP256R1()))
    dpop_mldsa_priv: mldsa.MLDSA65PrivateKey = field(default_factory=mldsa.MLDSA65PrivateKey.generate)


class CkksHalSsoOrchestrator:
    """Thread-safe coordinator for OIDC/DPoP/UPPRESSO + OpenFHE CKKS + Hardened HAL CF13."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self.engine = NativeCkksHalEngine()
        self.idp_kid = "health-idp-es256-2026-01"
        self.idp_priv = ec.generate_private_key(ec.SECP256R1())
        self.idp_pub = self.idp_priv.public_key()
        self.idp_pq_kid = "health-idp-mldsa65-2026-01"
        self.idp_mldsa_priv = mldsa.MLDSA65PrivateKey.generate()
        self.idp_mldsa_pub = self.idp_mldsa_priv.public_key()
        self.idp_pairwise_salt = secrets.token_bytes(32)
        self.tenant_id = "org.healthcenter.clinical-sso"
        self.relying_parties = {
            "ehr.healthcenter.example": {
                "name": "Clinical EHR & Chart Portal",
                "scope": "openid proof:zero_trust_risk proof:hipaa_ephi",
                "category": "Clinical ePHI Workstation",
                "default_risk_threshold": 0.15,
                "default_trust_threshold": 0.70,
            },
            "epcs.healthcenter.example": {
                "name": "Controlled-Substance Ordering (EPCS)",
                "scope": "openid proof:zero_trust_risk proof:dea_epcs",
                "category": "High-Assurance Prescribing",
                "default_risk_threshold": 0.10,
                "default_trust_threshold": 0.78,
            },
            "redcap.healthcenter.example": {
                "name": "REDCap & OMOP Research Cohort",
                "scope": "openid proof:zero_trust_risk proof:irb_research",
                "category": "Clinical Research Enclave",
                "default_risk_threshold": 0.15,
                "default_trust_threshold": 0.70,
            },
            "ops.healthcenter.example": {
                "name": "Faculty & Institutional Operations Portal",
                "scope": "openid proof:zero_trust_risk proof:institutional_ops",
                "category": "Academic Operations & Strategy",
                "default_risk_threshold": 0.20,
                "default_trust_threshold": 0.65,
            },
        }
        self.users: dict[str, EnrolledUserRecord] = {}
        self.audit_log: list[dict[str, Any]] = []
        self._seen_dpop_jtis: dict[str, int] = {}
        self.engine_status: dict[str, Any] = {}
        self.reinitialize(quantum_security=True)

    def _record_and_check_dpop_jti(self, dpop_jti: str, now: int) -> bool:
        """RFC 9449 §4.3 single-use DPoP jti replay protection (caller holds self._lock)."""
        if not dpop_jti:
            return False
        cutoff = now - 600
        if len(self._seen_dpop_jtis) > 512:
            self._seen_dpop_jtis = {k: ts for k, ts in self._seen_dpop_jtis.items() if ts >= cutoff}
        if dpop_jti in self._seen_dpop_jtis:
            return False
        self._seen_dpop_jtis[dpop_jti] = now
        return True

    def _append_audit_locked(self, entry: dict[str, Any]) -> list[dict[str, Any]]:
        self.audit_log.insert(0, entry)
        if len(self.audit_log) > 30:
            del self.audit_log[30:]
        return list(self.audit_log)

    def get_audit_log_snapshot(self) -> list[dict[str, Any]]:
        with self._lock:
            return list(self.audit_log)

    def reinitialize(self, quantum_security: bool = True) -> dict[str, Any]:
        with self._lock:
            self.engine_status = self.engine.init(quantum_security=quantum_security)
            self.users.clear()
            self.audit_log.clear()
            self._seen_dpop_jtis.clear()
            # 5-signal locally collectible normal shift baselines in [0.0, 1.0]
            self.enroll_user(
                user_id="dr.chen",
                display_name="Dr. Elena Chen, MD (Cardiology)",
                embedding=[0.96, 0.98, 0.92, 0.90, 0.97],
            )
            self.enroll_user(
                user_id="dr.patel",
                display_name="Dr. Raj Patel, PhD (Clinical Research)",
                embedding=[0.88, 0.96, 0.85, 0.86, 0.96],
            )
            return dict(self.engine_status)

    def _compute_dataset_id(self, kind: str, sub_or_user: str, jti: str, circuit_hash: str) -> str:
        raw = f"CKKS-HAL-SSO-v1|{kind}|{self.tenant_id}|{sub_or_user}|{jti}|{circuit_hash}".encode("utf-8")
        return hashlib.sha256(raw).hexdigest()

    def _client_blind_rp(self, rp_id: str) -> tuple[tuple[int, int], tuple[int, int], int, str]:
        """Client-side UPPRESSO blinding: computes P_blind = r * H(rp_id) so the IdP never sees rp_id."""
        g_rp = p256_hash_to_point(rp_id)
        blinding_r = secrets.randbelow(_P256_N - 1) + 1
        p_blind = _p256_scalar_mul(blinding_r, g_rp)
        pid_rp = "pid_" + b64url_encode(p256_compress(p_blind))
        return g_rp, p_blind, blinding_r, pid_rp

    def _idp_blind_pairwise_eval(self, user_id: str, p_blind: tuple[int, int]) -> tuple[tuple[int, int], str]:
        """IdP-side oblivious evaluation: takes ONLY (user_id, P_blind), never plaintext rp_id."""
        k_bytes = hmac.new(self.idp_pairwise_salt, f"UPPRESSO-K|{user_id}".encode("utf-8"), hashlib.sha256).digest()
        k_uid = (int.from_bytes(k_bytes, "big") % (_P256_N - 1)) + 1
        q_blind = _p256_scalar_mul(k_uid, p_blind)
        sub_blind = "bsub_" + b64url_encode(p256_compress(q_blind))
        return q_blind, sub_blind

    def _client_unblind_pairwise_sub(
        self, rp_id: str, blinding_r: int, p_blind: tuple[int, int], q_blind: tuple[int, int]
    ) -> tuple[str, bool]:
        """Client unblinds Q_unblind = r^-1 * Q_blind = k_uid * H(rp_id); RP verifies opening against PID_RP."""
        r_inv = pow(blinding_r, -1, _P256_N)
        q_unblind = _p256_scalar_mul(r_inv, q_blind)
        sub_pair = "pair_" + b64url_encode(hashlib.sha256(p256_compress(q_unblind)).digest()[:18])
        # Target RP independently verifies that (rp_id, r) opens PID_RP and matches the IdP's signed Q_blind
        rp_g = p256_hash_to_point(rp_id)
        opening_ok = (_p256_scalar_mul(blinding_r, rp_g) == p_blind) and (
            _p256_scalar_mul(blinding_r, q_unblind) == q_blind
        )
        return sub_pair, opening_ok

    def enroll_user(self, user_id: str, display_name: str, embedding: list[float]) -> dict[str, Any]:
        uid = user_id.strip().lower()
        if not uid:
            raise ValueError("user_id cannot be empty")
        raw_vec = validate_context_vec(embedding)
        scaled_vec = scale_for_ckks(raw_vec)
        d_enroll = self._compute_dataset_id("ENROLL", uid, "clinical-baseline-v1", f"ctx-{len(raw_vec)}d")

        with self._lock:
            res = self.engine.enroll(uid, d_enroll, scaled_vec)
            if not res.get("ok"):
                raise RuntimeError(res.get("error", "Enrollment failed"))

            rec = EnrolledUserRecord(
                user_id=uid,
                display_name=display_name.strip() or uid,
                tenant_id=self.tenant_id,
                enrolled_dataset_id=d_enroll,
                baseline_raw=raw_vec,
                enrolled_scaled_vec=scaled_vec,
                passkey_credential_id="piv_dpop_" + secrets.token_hex(8),
                enroll_telemetry=res,
            )
            self.users[uid] = rec
            return {
                "user_id": rec.user_id,
                "display_name": rec.display_name,
                "passkey_credential_id": rec.passkey_credential_id,
                "enrolled_dataset_id": rec.enrolled_dataset_id,
                "embedding_dim": len(raw_vec),
                "baseline_signals": [round(v, 3) for v in raw_vec],
                "telemetry": res,
            }

    def _preset_context_raw(self, baseline: list[float], scenario: str, custom_noise: float | None) -> list[float]:
        canonical = SCENARIO_ALIASES.get(scenario, "normal_shift")
        d = len(baseline)
        if canonical == "normal_shift":
            sigma = 0.03 if custom_noise is None else custom_noise
            return [
                round(max(0.0, min(1.0, v + (secrets.randbelow(2001) - 1000) / 1000.0 * sigma)), 3)
                for v in baseline
            ]
        if canonical == "remote_consult":
            # Managed laptop on hospital VPN off-ward: VPN Wi-Fi (0.52), compliant MDM (0.95), stale/SMS MFA (0.35), evening (0.70), DPoP key (0.92)
            template = [0.52, 0.95, 0.35, 0.70, 0.92]
            return [round(template[i % len(template)], 3) for i in range(d)]
        # stolen_account: external IP, unmanaged host, no MFA, 3 AM off-hours, untrusted proxy
        template = [0.08, 0.22, 0.05, 0.16, 0.28]
        return [round(template[i % len(template)], 3) for i in range(d)]

    def idp_public_key_map(self) -> dict[str, Any]:
        return {
            "ES256": self.idp_pub,
            "ML-DSA-65": self.idp_mldsa_pub,
        }

    def idp_signing_material(self, sig_alg: str) -> tuple[str, str, Any]:
        if sig_alg == "ML-DSA-65":
            return "ML-DSA-65", self.idp_pq_kid, self.idp_mldsa_priv
        if sig_alg == "ES256":
            return "ES256", self.idp_kid, self.idp_priv
        raise ValueError(f"Unsupported signature_alg '{sig_alg}'; expected one of {SUPPORTED_SIG_ALGS}")

    def run_sso_authentication(
        self,
        user_id: str,
        rp_id: str,
        probe_scenario: str = "normal_shift",
        custom_noise: float | None = None,
        context_signals: list[float] | None = None,
        circuit_mode: str = "squared_diff",
        tamper_mode: str = "none",
        threshold: float = 0.15,
        signature_alg: str = "ES256",
    ) -> dict[str, Any]:
        if not math.isfinite(threshold):
            raise ValueError("threshold must be finite")
        if custom_noise is not None and not math.isfinite(custom_noise):
            raise ValueError("custom_noise must be finite")
        if signature_alg not in SUPPORTED_SIG_ALGS:
            raise ValueError(f"signature_alg must be one of {SUPPORTED_SIG_ALGS}")

        uid = user_id.strip().lower()
        with self._lock:
            if uid not in self.users:
                raise ValueError(f"Unknown user '{uid}'")
            if rp_id not in self.relying_parties:
                raise ValueError(f"Unknown Relying Party '{rp_id}'")

            user = self.users[uid]
            now = int(time.time())
            canonical_scenario = SCENARIO_ALIASES.get(probe_scenario, "normal_shift")

            # Build raw [0, 1]^d clinical context vector first so Step 1 UI trace always has real signal values
            if context_signals is not None:
                if len(context_signals) != len(user.baseline_raw):
                    raise ValueError(
                        f"Expected {len(user.baseline_raw)} clinical context signals, got {len(context_signals)}"
                    )
                probe_raw = validate_context_vec(context_signals)
            else:
                probe_raw = self._preset_context_raw(user.baseline_raw, canonical_scenario, custom_noise)
            probe_scaled = scale_for_ckks(probe_raw)

            # ---- PHASE 1: OAuth 2.1 + OIDC + FAPI 2.0 (PKCE S256 + UPPRESSO/POIDC + ES256 DPoP) ----
            code_verifier = b64url_encode(secrets.token_bytes(32))
            code_challenge = b64url_encode(hashlib.sha256(code_verifier.encode("ascii")).digest())
            pkce_verified = hmac.compare_digest(
                b64url_encode(hashlib.sha256(code_verifier.encode("ascii")).digest()),
                code_challenge,
            )
            # Client blinds rp_id on P-256 -> IdP evaluates ONLY on blinded P_blind (never sees plaintext rp_id!)
            _, p_blind, blinding_r, pid_rp = self._client_blind_rp(rp_id)
            q_blind, sub_blind = self._idp_blind_pairwise_eval(uid, p_blind)
            sub_pair, rp_opening_verified = self._client_unblind_pairwise_sub(rp_id, blinding_r, p_blind, q_blind)
            rp_blinding_nonce = f"{blinding_r:064x}"[:16] + "..."
            jti = "jti_" + secrets.token_hex(12)
            circuit_hash = hashlib.sha256(
                f"OPENFHE-CKKS-MODE-A|{circuit_mode}|dim={len(user.baseline_raw)}".encode()
            ).hexdigest()[:24]

            alg_used, kid_used, idp_priv_used = self.idp_signing_material(signature_alg)
            user_dpop_priv = user.dpop_mldsa_priv if alg_used == "ML-DSA-65" else user.dpop_priv
            dpop_jwk = public_key_to_jwk(user_dpop_priv.public_key())
            dpop_jkt = jwk_thumbprint(dpop_jwk)

            # IdP-signed access token carries ONLY blinded sub_blind & pid_rp (zero plaintext rp_id!)
            access_token_payload = {
                "iss": IDP_ISSUER,
                "sub": sub_blind,
                "aud": EVALUATOR_AUD,
                "pid_rp": pid_rp,
                "scope": "openid proof:zero_trust_risk",
                "iat": now,
                "exp": now + 300,
                "jti": jti,
                "cnf": {"jkt": dpop_jkt},
            }
            access_token = sign_jwt(
                {"alg": alg_used, "typ": "at+jwt", "kid": kid_used},
                access_token_payload,
                idp_priv_used,
            )

            dpop_proof_payload = {
                "jti": "dpop_" + secrets.token_hex(8),
                "htm": "POST",
                "htu": EVALUATOR_HTU,
                "iat": now,
                "ath": b64url_encode(hashlib.sha256(access_token.encode("ascii")).digest()),
            }
            if tamper_mode == "forged_dpop":
                forged_priv = (
                    mldsa.MLDSA65PrivateKey.generate()
                    if alg_used == "ML-DSA-65"
                    else ec.generate_private_key(ec.SECP256R1())
                )
                forged_jwk = public_key_to_jwk(forged_priv.public_key())
                dpop_proof = sign_jwt(
                    {"alg": alg_used, "typ": "dpop+jwt", "jwk": forged_jwk},
                    dpop_proof_payload,
                    forged_priv,
                )
            else:
                dpop_proof = sign_jwt(
                    {"alg": alg_used, "typ": "dpop+jwt", "jwk": dpop_jwk},
                    dpop_proof_payload,
                    user_dpop_priv,
                )

            # ---- PHASE 2: Compute Server Fail-Closed OAuth 2.1 + RFC 9449 DPoP Verification ----
            dpop_verified = False
            presented_jkt = ""
            dpop_failure_reason = ""
            try:
                at_ok, _, at_claims, at_err = verify_jwt(
                    access_token,
                    self.idp_public_key_map(),
                    expected_typ="at+jwt",
                    expected_iss=IDP_ISSUER,
                    expected_aud=EVALUATOR_AUD,
                )
                dpop_parts = dpop_proof.split(".")
                if len(dpop_parts) != 3:
                    raise ValueError("Malformed DPoP JWT")
                dpop_header_raw = json.loads(b64url_decode(dpop_parts[0]))
                dpop_jwk_presented = dpop_header_raw["jwk"]
                dpop_pub = jwk_to_public_key(dpop_jwk_presented)
                dpop_sig_ok, _, dpop_claims, dpop_err = verify_jwt(
                    dpop_proof,
                    dpop_pub,
                    expected_typ="dpop+jwt",
                )
                presented_jkt = jwk_thumbprint(dpop_jwk_presented)
                jkt_match = hmac.compare_digest(presented_jkt, at_claims.get("cnf", {}).get("jkt", ""))
                ath_match = hmac.compare_digest(
                    dpop_claims.get("ath", ""),
                    b64url_encode(hashlib.sha256(access_token.encode("ascii")).digest()),
                )
                htm_match = dpop_claims.get("htm") == "POST"
                htu_match = dpop_claims.get("htu") == EVALUATOR_HTU
                iat_fresh = abs(now - int(dpop_claims.get("iat", 0))) <= DPOP_MAX_CLOCK_SKEW_SEC
                jti_unique = self._record_and_check_dpop_jti(str(dpop_claims.get("jti", "")), now)

                dpop_verified = bool(
                    at_ok and dpop_sig_ok and jkt_match and ath_match and htm_match and htu_match and iat_fresh and jti_unique
                )
                if not dpop_verified:
                    dpop_failure_reason = (
                        f"at_ok={at_ok}({at_err}), dpop_sig_ok={dpop_sig_ok}({dpop_err}), "
                        f"jkt_match={jkt_match}, ath_match={ath_match}, htm={htm_match}, htu={htu_match}, jti_unique={jti_unique}"
                    )
            except Exception as exc:
                dpop_verified = False
                dpop_failure_reason = f"Malformed DPoP proof: {exc}"

            dataset_id_session = self._compute_dataset_id("SESSION", sub_blind, jti, circuit_hash)

            sso_block = {
                "user_id": uid,
                "display_name": user.display_name,
                "rp_id": rp_id,
                "rp_name": self.relying_parties[rp_id]["name"],
                "pkce_s256_verified": pkce_verified,
                "uppresso_blinded_pid_rp": pid_rp,
                "uppresso_blinded_sub": sub_blind,
                "uppresso_rp_blinding_nonce": rp_blinding_nonce,
                "uppresso_rp_opening_verified": rp_opening_verified,
                "idp_observed_plaintext_rp": False,
                "pairwise_sub": sub_pair,
                "jti": jti,
                "circuit_hash": circuit_hash,
                "dataset_id_session": dataset_id_session,
                "signature_alg": alg_used,
                "signature_pq_safe": alg_used == "ML-DSA-65",
                "dpop_jkt_expected": dpop_jkt,
                "dpop_jkt_presented": presented_jkt,
                "dpop_verified": dpop_verified,
                "token_sizes_bytes": {
                    "access_token": len(access_token),
                    "dpop_proof": len(dpop_proof),
                    "sd_jwt": 0,
                },
                "access_token_claims": access_token_payload,
            }

            vectors_block = {
                "signals": [
                    {
                        "key": CLINICAL_CONTEXT_SIGNALS[i]["key"] if i < CONTEXT_DIM else f"f{i}",
                        "label": CLINICAL_CONTEXT_SIGNALS[i]["label"] if i < CONTEXT_DIM else f"Signal {i+1}",
                        "weight": CLINICAL_CONTEXT_SIGNALS[i]["weight"] if i < CONTEXT_DIM else round(1.0 / len(user.baseline_raw), 4),
                        "baseline": round(user.baseline_raw[i], 3),
                        "current": round(probe_raw[i], 3),
                        "delta": round(abs(probe_raw[i] - user.baseline_raw[i]), 3),
                    }
                    for i in range(len(user.baseline_raw))
                ],
                "enrolled": [round(v, 4) for v in user.baseline_raw],
                "probe": [round(v, 4) for v in probe_raw],
                "scenario": canonical_scenario,
            }

            if not dpop_verified:
                audit_snap = self._append_audit_locked(
                    {
                        "timestamp": now,
                        "user_id": uid,
                        "rp_id": rp_id,
                        "pairwise_sub": sub_pair,
                        "tamper_mode": tamper_mode,
                        "circuit_mode": circuit_mode,
                        "dpop_verified": False,
                        "hal_verified": False,
                        "decrypt_invoked": False,
                        "auth_granted": False,
                        "outcome": "BLOCKED_AT_DPOP_GATE",
                    }
                )
                return {
                    "ok": True,
                    "stage_stopped": "compute_server_dpop_auth",
                    "outcome": "BLOCKED_AT_DPOP_GATE",
                    "outcome_reason": f"Fail-closed OAuth 2.1 / DPoP check failed ({dpop_failure_reason}); OpenFHE evaluator was never invoked.",
                    "sso": sso_block,
                    "crypto": None,
                    "sd_jwt": None,
                    "vectors": vectors_block,
                    "audit_log": audit_snap,
                }

            # ---- PHASE 3: Run Real Native OpenFHE CKKS + Hardened HAL CF13 Pipeline ----
            crypto_res = self.engine.auth_eval(
                user_id=uid,
                dataset_id_session=dataset_id_session,
                probe_vec=probe_scaled,
                circuit_mode=circuit_mode,
                tamper_mode=tamper_mode,
                threshold=threshold,
            )
            if not crypto_res.get("ok"):
                raise RuntimeError(crypto_res.get("error", "OpenFHE CKKS + HAL evaluation failed"))

            # ---- PHASE 4: Issue Minimal-Disclosure SD-JWT Only If HAL Verified & Risk Cleared ----
            sd_jwt_block = None
            if not crypto_res["hal_verified"]:
                outcome = "BLOCKED_AT_HAL_VERIFY"
                stage_stopped = "client_hal_verify"
                outcome_reason = crypto_res["hal_reason"]
            elif not crypto_res["auth_granted"]:
                outcome = "REJECTED_HIGH_RISK"
                stage_stopped = "client_threshold_check"
                outcome_reason = (
                    f"HAL integrity passed & CKKS decrypted score={crypto_res['ckks_decrypted_score']:.4f}, "
                    f"exceeding the silent-SSO threshold ({threshold:.3f}); step-up MFA required."
                )
            else:
                outcome = "SSO_AUTHENTICATED"
                stage_stopped = "rp_session_established"
                outcome_reason = (
                    f"HAL CF13 verified ({crypto_res['hal_soundness_bits']:.0f}-bit algebraic soundness), "
                    f"OpenFHE CKKS decrypted risk score={crypto_res['ckks_decrypted_score']:.4f} within policy; "
                    f"minimal-disclosure SD-JWT issued to {rp_id}."
                )
                sd_salt = b64url_encode(secrets.token_bytes(16))
                disclosure_arr = [sd_salt, "clinical_risk_cleared", True]
                disclosure_b64 = b64url_encode(json.dumps(disclosure_arr, separators=(",", ":")).encode("utf-8"))
                sd_digest = b64url_encode(hashlib.sha256(disclosure_b64.encode("ascii")).digest())
                # IdP signs SD-JWT over blinded (sub_blind, pid_rp), never observing plaintext rp_id.
                # Client unblinds sub_pair and opens blinding scalar r to the target RP.
                sd_payload = {
                    "iss": IDP_ISSUER,
                    "sub": sub_blind,
                    "aud": pid_rp,
                    "iat": now,
                    "exp": now + 900,
                    "jti": jti,
                    "amr": ["piv_passkey_dpop", "ckks_he_context_risk", "hal_cf13_verified"],
                    "hipaa_auth_rule": "45 CFR 164.312(d)",
                    "raw_context_telemetry_exposed_to_cloud": False,
                    "idp_observed_plaintext_rp": False,
                    "he_security_level": self.engine_status.get("security_level"),
                    "hal_soundness_bits": crypto_res["hal_soundness_bits"],
                    "_sd_alg": "sha-256",
                    "_sd": [sd_digest],
                }
                sd_jwt_token = sign_jwt(
                    {"alg": alg_used, "typ": "vc+sd-jwt", "kid": kid_used},
                    sd_payload,
                    idp_priv_used,
                ) + f"~{disclosure_b64}~"
                sso_block["token_sizes_bytes"]["sd_jwt"] = len(sd_jwt_token)
                sd_jwt_block = {
                    "token": sd_jwt_token,
                    "signature_alg": alg_used,
                    "claims": sd_payload,
                    "disclosed_claim": {
                        "clinical_risk_cleared": True,
                        "risk_tier": "low",
                        "raw_location_or_shift_shared": False,
                        "hipaa_compliant_auth": True,
                    },
                }

            audit_snap = self._append_audit_locked(
                {
                    "timestamp": now,
                    "user_id": uid,
                    "rp_id": rp_id,
                    "pairwise_sub": sub_pair,
                    "tamper_mode": tamper_mode,
                    "circuit_mode": circuit_mode,
                    "signature_alg": alg_used,
                    "dpop_verified": True,
                    "hal_verified": crypto_res["hal_verified"],
                    "decrypt_invoked": crypto_res["decrypt_invoked"],
                    "auth_granted": crypto_res["auth_granted"],
                    "total_ms": crypto_res["timings_ms"]["total"],
                    "outcome": outcome,
                }
            )

            return {
                "ok": True,
                "stage_stopped": stage_stopped,
                "outcome": outcome,
                "outcome_reason": outcome_reason,
                "sso": sso_block,
                "crypto": crypto_res,
                "sd_jwt": sd_jwt_block,
                "vectors": vectors_block,
                "audit_log": audit_snap,
            }

    def get_status(self) -> dict[str, Any]:
        with self._lock:
            es_jwk = ec_public_key_to_jwk(self.idp_pub, self.idp_kid)
            es_jwk["use"] = "sig"
            es_jwk["alg"] = "ES256"
            pq_jwk = mldsa_public_key_to_jwk(self.idp_mldsa_pub, self.idp_pq_kid)
            pq_jwk["use"] = "sig"
            return {
                "engine": dict(self.engine_status),
                "supported_signature_algs": list(SUPPORTED_SIG_ALGS),
                "context_signals": list(CLINICAL_CONTEXT_SIGNALS),
                "idp_jwks": {"keys": [es_jwk, pq_jwk]},
                "relying_parties": dict(self.relying_parties),
                "users": [
                    {
                        "user_id": u.user_id,
                        "display_name": u.display_name,
                        "passkey_credential_id": u.passkey_credential_id,
                        "enrolled_dataset_id": u.enrolled_dataset_id,
                        "embedding_dim": len(u.baseline_raw),
                        "enrolled_preview": [round(v, 3) for v in u.baseline_raw],
                        "ct_enrolled_preview_hex": u.enroll_telemetry.get("ct_enrolled_preview_hex", ""),
                    }
                    for u in self.users.values()
                ],
                "audit_log": list(self.audit_log),
            }
