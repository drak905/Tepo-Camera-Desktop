"""Run-time loader of the Kami password HMAC key [spec:kami.auth.password_hash].

The key is a vendor secret that sits as a constant in the Kami app. It is deliberately NOT part of this repository.
Lookup order:
1. Encrypted entry in ``CredentialVault`` (``camera_id="kami"``, ``kind="app_key"``).
2. Environment variable ``TAPO_KAMI_APP_KEY`` (dev/test override).
3. Legacy plaintext file ``kami_app_key.txt`` in the app data folder (``%TAPO_DESKTOP_HOME%`` or platform default).

Nothing here logs or raises the key value.
"""
from __future__ import annotations

import logging
import os
import pathlib
import stat
import sys
from typing import Any

from tapo_desktop.core.auth.vault import CredentialVault
from tapo_desktop.core.errors import TapoError, VaultIntegrityError
from tapo_desktop.models import KAMI_APP_KEY_VAULT_ID, CredentialKind, Credentials

log = logging.getLogger(__name__)

ENV_VAR = "TAPO_KAMI_APP_KEY"
KEY_FILE_NAME = "kami_app_key.txt"
VAULT_FILE_NAME = "vault.json"
VAULT_CAMERA_ID = KAMI_APP_KEY_VAULT_ID


def data_dir() -> pathlib.Path:
    """Same folder rule as ``services.config_store.default_data_dir`` (kept here so core never imports services)."""
    home = os.environ.get("TAPO_DESKTOP_HOME", "").strip()
    if home:
        return pathlib.Path(home)
    appdata = os.environ.get("APPDATA", "").strip()
    if not appdata and sys.platform == "darwin":
        return pathlib.Path.home() / "Library" / "Application Support" / "TapoDesktop"
    return (pathlib.Path(appdata) if appdata else pathlib.Path.home() / "AppData" / "Roaming") / "TapoDesktop"


def key_file_path() -> pathlib.Path:
    return data_dir() / KEY_FILE_NAME


def vault_path() -> pathlib.Path:
    return data_dir() / VAULT_FILE_NAME


def check_key_file_permissions(path: pathlib.Path | None = None) -> bool:
    """On POSIX, warn if ``kami_app_key.txt`` is readable/writable by group or others (``mode & 0o077 != 0``).

    Returns True if permissions are safe (or on Windows / when missing), False if overly permissive.
    Never logs the file's contents.
    """
    if os.name == "nt":
        return True
    target = path if path is not None else key_file_path()
    try:
        st = target.stat()
    except OSError:
        return True
    mode = stat.S_IMODE(st.st_mode)
    if mode & 0o077:
        log.warning(
            "Kami key file %s has permissive mode 0o%o (expected 0o600); migrate it to CredentialVault",
            target, mode,
        )
        return False
    return True


def store_app_key(key: str, *, vault: Any = None) -> None:
    """Encrypt and store ``key`` inside ``CredentialVault`` (``camera_id="kami"``, ``kind="app_key"``)."""
    cleaned = (key or "").strip()
    if not cleaned:
        raise ValueError("Kami app key must not be empty")
    target_vault = vault if vault is not None else CredentialVault(vault_path())
    target_vault.set(VAULT_CAMERA_ID, CredentialKind.APP_KEY, Credentials(VAULT_CAMERA_ID, cleaned))


def _secure_delete(path: pathlib.Path) -> None:
    """Best-effort overwrite with zeros before unlinking a plaintext secret file."""
    try:
        size = path.stat().st_size
        if size > 0:
            with path.open("r+b") as fh:
                fh.write(b"\x00" * size)
                fh.flush()
                os.fsync(fh.fileno())
    except OSError:
        pass
    path.unlink()


def migrate_legacy_key_file(*, vault: Any = None, path: pathlib.Path | None = None,
                            delete_plaintext: bool = False) -> bool:
    """Import a key from ``kami_app_key.txt`` into ``CredentialVault``.

    Returns True when a key was migrated. If ``delete_plaintext`` is True, securely deletes the
    plaintext file; otherwise logs a warning recommending its removal.
    """
    target = path if path is not None else key_file_path()
    check_key_file_permissions(target)
    try:
        text = target.read_text(encoding="utf-8-sig").strip()
    except (OSError, UnicodeDecodeError):
        return False
    if not text:
        return False
    store_app_key(text, vault=vault)
    if delete_plaintext:
        _secure_delete(target)
    else:
        log.warning(
            "Migrated Kami app key from %s into CredentialVault; delete the legacy plaintext file",
            target,
        )
    return True


def load_app_key(*, vault: Any = None, auto_migrate: bool = False, delete_plaintext: bool = False) -> str | None:
    """Return the Kami app key from vault, env override, or legacy file (``None`` if absent)."""
    target_vault = vault
    if target_vault is None:
        vp = vault_path()
        if vp.is_file():
            target_vault = CredentialVault(vp)
    if target_vault is not None:
        try:
            entry = target_vault.get(VAULT_CAMERA_ID, CredentialKind.APP_KEY)
        except VaultIntegrityError:
            raise
        except (TapoError, OSError) as exc:
            log.warning("kami: could not read app key from vault (%s)", type(exc).__name__)
            entry = None
        if entry is not None:
            stored = entry.password.strip()
            if stored:
                return stored

    value = os.environ.get(ENV_VAR, "").strip()
    if value:
        return value

    p = key_file_path()
    try:
        if not p.is_file():
            return None
        check_key_file_permissions(p)
        text = p.read_text(encoding="utf-8-sig").strip()
    except (OSError, UnicodeDecodeError):
        return None
    if not text:
        return None
    if auto_migrate:
        try:
            migrate_legacy_key_file(vault=vault, path=p, delete_plaintext=delete_plaintext)
        except (TapoError, OSError) as exc:
            log.warning("kami: could not auto-migrate legacy key file (%s)", type(exc).__name__)
    return text
