"""Cryptographic utilities for protecting sensitive credentials at rest."""
from __future__ import annotations

import base64
import json
import logging
import os
import re
from typing import Any
from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

logger = logging.getLogger("toolbridge.security.crypto")

_SENSITIVE_KEY_PATTERNS = re.compile(
    r"(token|password|secret|key|auth|credential|api_key|access_token|private_key)",
    re.IGNORECASE,
)

_SALT = b"toolbridge_persistent_upstream_salt_v1"
_ENC_PREFIX = "enc:v1:"


def _get_fernet() -> Fernet:
    """Derive or obtain Fernet cipher for local credential encryption at rest."""
    explicit_key = os.environ.get("TOOLBRIDGE_ENCRYPTION_KEY", "").strip()
    if explicit_key:
        try:
            return Fernet(explicit_key.encode() if isinstance(explicit_key, str) else explicit_key)
        except Exception:
            pass

    # Deterministically derive key from admin key or fallback secret seed
    admin_key = os.environ.get("TOOLBRIDGE_ADMIN_KEY", "toolbridge-internal-storage-key-seed-32ch").strip()
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=_SALT,
        iterations=100_000,
    )
    derived_key = base64.urlsafe_b64encode(kdf.derive(admin_key.encode("utf-8")))
    return Fernet(derived_key)


def encrypt_secret(plaintext: str) -> str:
    """Encrypt a plaintext secret returning a prefixed ciphertext string."""
    if not plaintext:
        return ""
    if plaintext.startswith(_ENC_PREFIX):
        return plaintext
    fernet = _get_fernet()
    enc_bytes = fernet.encrypt(plaintext.encode("utf-8"))
    return f"{_ENC_PREFIX}{enc_bytes.decode('utf-8')}"


def decrypt_secret(ciphertext: str) -> str:
    """Decrypt a secret; returns original text if not encrypted or unparseable."""
    if not ciphertext or not ciphertext.startswith(_ENC_PREFIX):
        return ciphertext
    raw_token = ciphertext[len(_ENC_PREFIX):]
    try:
        fernet = _get_fernet()
        return fernet.decrypt(raw_token.encode("utf-8")).decode("utf-8")
    except InvalidToken:
        logger.warning("Failed to decrypt secret token; possible key change or corruption.")
        return ""
    except Exception as e:
        logger.warning(f"Error during secret decryption: {e}")
        return ""


def is_sensitive_key(key: str) -> bool:
    """Determine whether a configuration key is sensitive."""
    return bool(_SENSITIVE_KEY_PATTERNS.search(str(key)))


def mask_secret_value(value: str) -> str:
    """Mask a sensitive value for safe public presentation."""
    if not value:
        return ""
    if len(value) <= 8:
        return "[REDACTED]"
    return f"{value[:4]}***[REDACTED]"


def protect_env_dict(env: dict[str, str]) -> str:
    """Serializes an environment dictionary with sensitive keys encrypted."""
    stored_dict: dict[str, str] = {}
    for k, v in env.items():
        if is_sensitive_key(k):
            stored_dict[k] = encrypt_secret(str(v))
        else:
            stored_dict[k] = str(v)
    return json.dumps(stored_dict)


def unprotect_env_json(env_json: str) -> dict[str, str]:
    """Deserializes and decrypts environment variables for subprocess execution."""
    if not env_json:
        return {}
    try:
        raw_dict = json.loads(env_json)
        if not isinstance(raw_dict, dict):
            return {}
        result: dict[str, str] = {}
        for k, v in raw_dict.items():
            val_str = str(v)
            if val_str.startswith(_ENC_PREFIX):
                result[k] = decrypt_secret(val_str)
            else:
                result[k] = val_str
        return result
    except Exception as e:
        logger.error(f"Failed to deserialize env_json: {e}")
        return {}


def mask_env_json(env_json: str) -> dict[str, str]:
    """Returns an environment dictionary suitable for public API exposure (masked)."""
    if not env_json:
        return {}
    try:
        raw_dict = json.loads(env_json)
        if not isinstance(raw_dict, dict):
            return {}
        result: dict[str, str] = {}
        for k, v in raw_dict.items():
            if is_sensitive_key(k):
                result[k] = "[REDACTED]"
            else:
                result[k] = str(v)
        return result
    except Exception:
        return {}
