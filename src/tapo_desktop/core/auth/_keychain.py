"""macOS secret protection: AES-GCM under one random master key kept in the login Keychain.

Same contract as the DPAPI helpers in ``vault.py`` (``protect`` / ``unprotect`` with optional entropy).
The ``entropy`` is bound as AES-GCM associated data, so a wrong value fails to decrypt. Blob layout:
``version(1 byte) | nonce(12) | ciphertext+tag``. Only the master key lives in the Keychain; the
``security`` command line is never used (the secret would show in ``ps``).
"""
from __future__ import annotations

import secrets
import threading

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from tapo_desktop.core.errors import TapoError

_SERVICE = "Tepo Desktop"
_ACCOUNT = "vault-master-key"
_VERSION = b"\x01"
_NONCE_LEN = 12
_KEY_LEN = 32

_key: bytes | None = None
_lock = threading.Lock()


def _master_key() -> bytes:
    """Return the master key, creating it in the Keychain on first use."""
    global _key
    with _lock:
        if _key is None:
            try:
                import keyring
                stored = keyring.get_password(_SERVICE, _ACCOUNT)
                if stored is None:
                    stored = secrets.token_hex(_KEY_LEN)
                    keyring.set_password(_SERVICE, _ACCOUNT, stored)
                key = bytes.fromhex(stored)
            except Exception as exc:  # keyring raises its own error types
                raise TapoError(f"Keychain is not available ({type(exc).__name__})") from None
            if len(key) != _KEY_LEN:
                raise TapoError("Keychain master key has the wrong size")
            _key = key
        return _key


def protect(data: bytes, entropy: bytes | None = None) -> bytes:
    nonce = secrets.token_bytes(_NONCE_LEN)
    return _VERSION + nonce + AESGCM(_master_key()).encrypt(nonce, bytes(data), entropy)


def unprotect(blob: bytes, entropy: bytes | None = None) -> bytes:
    blob = bytes(blob)
    if len(blob) < 1 + _NONCE_LEN + 16 or blob[:1] != _VERSION:
        raise TapoError("vault blob is corrupt")
    try:
        return AESGCM(_master_key()).decrypt(blob[1:1 + _NONCE_LEN], blob[1 + _NONCE_LEN:], entropy)
    except InvalidTag:
        raise TapoError("vault blob cannot be decrypted (wrong key, entropy or corrupt)") from None
