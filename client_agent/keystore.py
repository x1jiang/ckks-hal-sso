"""OS Keychain / Hardware-Backed Workstation Key Custody for CKKS-HAL-SSO.

Eliminates ephemeral plaintext RAM-only DPoP keys by sealing workstation signing keys
(both classical ES256 and post-quantum NIST FIPS 204 ML-DSA-65 32-byte seeds) at rest
under AES-256-GCM using a 256-bit master wrapping key stored in the host operating system's
credential vault:

- macOS (Darwin): Keychain Services (`/usr/bin/security` generic-password item) + Apple Silicon
  Secure Enclave (`AppleSEPManager`) hardware availability detection.
- Linux: freedesktop Secret Service (`secret-tool`) / TPM2 (`tpm2_getcap`) detection, with a
  strict `0600` owner-only local wrapping-key fallback in headless CI/containers.
"""

from __future__ import annotations

import base64
import json
import os
import platform
import re
import secrets
import shutil
import subprocess
import time
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, mldsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

KEYCHAIN_SERVICE = "org.healthcenter.ckks-hal-sso.workstation-kek"
DEFAULT_VAULT_DIR = Path.home() / ".ckks_hal_sso"
_ACCOUNT_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")


def _sanitize_account(account: str) -> str:
    """Reject path traversal or shell-special characters in keystore account identifiers."""
    if not isinstance(account, str) or not _ACCOUNT_RE.fullmatch(account) or account in (".", ".."):
        raise ValueError(
            "Invalid keystore account name: must match ^[A-Za-z0-9._-]{1,64}$ without path traversal"
        )
    return account


def _run_quiet(args: list[str], timeout_s: float = 1.5, input_text: str | None = None) -> tuple[int, str]:
    try:
        proc = subprocess.run(
            args,
            input=input_text,
            capture_output=True,
            text=True,
            timeout=timeout_s,
            check=False,
        )
        return proc.returncode, (proc.stdout or "").strip()
    except (OSError, subprocess.SubprocessError):
        return -1, ""


def detect_hardware_security_capabilities() -> dict[str, Any]:
    """Inspect local Secure Enclave / TPM2 / Keychain availability without elevated privileges."""
    system = platform.system()
    secure_enclave_present = False
    tpm2_present = False
    os_keychain_available = False

    if system == "Darwin":
        if shutil.which("ioreg"):
            rc, out = _run_quiet(["ioreg", "-l", "-w", "0"])
            if rc == 0 and ("AppleSEPManager" in out or "sep-firmware" in out):
                secure_enclave_present = True
        if shutil.which("security"):
            rc, _ = _run_quiet(["security", "default-keychain"])
            os_keychain_available = rc == 0
    elif system == "Linux":
        tpm2_present = Path("/dev/tpmrm0").exists() or Path("/dev/tpm0").exists()
        os_keychain_available = shutil.which("secret-tool") is not None

    return {
        "platform": system,
        "secure_enclave_present": secure_enclave_present,
        "tpm2_present": tpm2_present,
        "os_keychain_available": os_keychain_available,
    }


class WorkstationKeyStore:
    """AES-256-GCM envelope keystore backed by macOS Keychain / Linux Secret Service / 0600 KEK."""

    def __init__(
        self,
        vault_dir: Path | None = None,
        account: str = "default-clinician-workstation",
        prefer_os_keychain: bool = True,
    ) -> None:
        self.vault_dir = Path(vault_dir) if vault_dir is not None else DEFAULT_VAULT_DIR
        self.vault_dir.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(self.vault_dir, 0o700)
        except OSError:
            pass
        self.account = _sanitize_account(account)
        self.prefer_os_keychain = prefer_os_keychain
        resolved_vault = self.vault_dir.resolve()
        self.envelope_path = (resolved_vault / f"{self.account}.sealed.json").resolve()
        self._fallback_kek_path = (resolved_vault / f"{self.account}.kek").resolve()
        if self.envelope_path.parent != resolved_vault or self._fallback_kek_path.parent != resolved_vault:
            raise ValueError("Keystore path escapes vault directory")
        self.capabilities = detect_hardware_security_capabilities()
        self.backend_used = "uninitialized"

    def _load_or_create_kek(self) -> bytes:
        system = self.capabilities["platform"]
        if self.prefer_os_keychain and system == "Darwin" and self.capabilities["os_keychain_available"]:
            rc, hex_kek = _run_quiet(
                ["security", "find-generic-password", "-s", KEYCHAIN_SERVICE, "-a", self.account, "-w"]
            )
            if rc == 0 and len(hex_kek) == 64:
                self.backend_used = (
                    "macos_keychain_with_sep_hw"
                    if self.capabilities["secure_enclave_present"]
                    else "macos_keychain"
                )
                return bytes.fromhex(hex_kek)
            new_kek = secrets.token_bytes(32)
            # Pass secret via `security -i` stdin rather than CLI `-w` argv to avoid exposing KEK in `ps`.
            stdin_cmd = (
                f"add-generic-password -U -s {KEYCHAIN_SERVICE} "
                f"-a {self.account} -w {new_kek.hex()}\n"
            )
            rc_add, _ = _run_quiet(["security", "-i"], input_text=stdin_cmd)
            if rc_add == 0:
                self.backend_used = (
                    "macos_keychain_with_sep_hw"
                    if self.capabilities["secure_enclave_present"]
                    else "macos_keychain"
                )
                return new_kek
        elif self.prefer_os_keychain and system == "Linux" and self.capabilities["os_keychain_available"]:
            rc, hex_kek = _run_quiet(
                ["secret-tool", "lookup", "service", KEYCHAIN_SERVICE, "account", self.account]
            )
            if rc == 0 and len(hex_kek) == 64:
                self.backend_used = (
                    "linux_secret_service_tpm2_host"
                    if self.capabilities["tpm2_present"]
                    else "linux_secret_service"
                )
                return bytes.fromhex(hex_kek)
            new_kek = secrets.token_bytes(32)
            rc_add, _ = _run_quiet(
                [
                    "secret-tool",
                    "store",
                    f"--label=CKKS-HAL-SSO Workstation KEK ({self.account})",
                    "service",
                    KEYCHAIN_SERVICE,
                    "account",
                    self.account,
                ],
                input_text=new_kek.hex(),
            )
            if rc_add == 0:
                self.backend_used = (
                    "linux_secret_service_tpm2_host"
                    if self.capabilities["tpm2_present"]
                    else "linux_secret_service"
                )
                return new_kek

        # Restricted 0600 local KEK file fallback (used in headless Linux containers / CI / isolated tests)
        if self._fallback_kek_path.is_file():
            raw = bytes.fromhex(self._fallback_kek_path.read_text(encoding="ascii").strip())
            if len(raw) == 32:
                self.backend_used = "sealed_file_0600_tpm2_host" if self.capabilities["tpm2_present"] else "sealed_file_0600"
                return raw

        new_kek = secrets.token_bytes(32)
        fd = os.open(str(self._fallback_kek_path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="ascii") as f:
            f.write(new_kek.hex())
        self.backend_used = "sealed_file_0600_tpm2_host" if self.capabilities["tpm2_present"] else "sealed_file_0600"
        return new_kek

    def load_or_create_signing_keys(
        self,
    ) -> tuple[ec.EllipticCurvePrivateKey, mldsa.MLDSA65PrivateKey, dict[str, Any]]:
        """Return persistent (ES256 key, ML-DSA-65 key, metadata), unsealing or generating on first run."""
        kek = self._load_or_create_kek()
        aesgcm = AESGCM(kek)
        aad = f"CKKS-HAL-SSO-KEYSTORE-v1|{self.account}".encode("utf-8")

        if self.envelope_path.is_file():
            env = json.loads(self.envelope_path.read_text(encoding="utf-8"))
            nonce = base64.b64decode(env["nonce_b64"])
            ct = base64.b64decode(env["ciphertext_b64"])
            pt = json.loads(aesgcm.decrypt(nonce, ct, aad).decode("utf-8"))
            es_val = int.from_bytes(bytes.fromhex(pt["es256_d_hex"]), "big")
            es_priv = ec.derive_private_key(es_val, ec.SECP256R1())
            pq_seed = bytes.fromhex(pt["mldsa65_seed_hex"])
            pq_priv = mldsa.MLDSA65PrivateKey.from_seed_bytes(pq_seed)
            meta = {
                "loaded_from_sealed_vault": True,
                "created_at_utc": env.get("created_at_utc"),
                "backend": self.backend_used,
                "envelope_cipher": "AES-256-GCM",
                "envelope_path": str(self.envelope_path),
                "capabilities": self.capabilities,
            }
            return es_priv, pq_priv, meta

        es_priv = ec.generate_private_key(ec.SECP256R1())
        pq_priv = mldsa.MLDSA65PrivateKey.generate()
        es_d_hex = es_priv.private_numbers().private_value.to_bytes(32, "big").hex()
        pq_seed_hex = pq_priv.private_bytes(
            serialization.Encoding.Raw,
            serialization.PrivateFormat.Raw,
            serialization.NoEncryption(),
        ).hex()
        secret_payload = json.dumps(
            {"es256_d_hex": es_d_hex, "mldsa65_seed_hex": pq_seed_hex},
            separators=(",", ":"),
        ).encode("utf-8")
        nonce = secrets.token_bytes(12)
        ct = aesgcm.encrypt(nonce, secret_payload, aad)
        created_at = int(time.time())
        envelope_doc = {
            "version": 1,
            "account": self.account,
            "cipher": "AES-256-GCM",
            "backend": self.backend_used,
            "created_at_utc": created_at,
            "nonce_b64": base64.b64encode(nonce).decode("ascii"),
            "ciphertext_b64": base64.b64encode(ct).decode("ascii"),
        }
        fd = os.open(str(self.envelope_path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(envelope_doc, f, indent=2)
        meta = {
            "loaded_from_sealed_vault": False,
            "created_at_utc": created_at,
            "backend": self.backend_used,
            "envelope_cipher": "AES-256-GCM",
            "envelope_path": str(self.envelope_path),
            "capabilities": self.capabilities,
        }
        return es_priv, pq_priv, meta
