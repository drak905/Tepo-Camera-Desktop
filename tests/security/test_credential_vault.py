"""Security tests for CredentialVault encryption, anti-swap protection, and kami_app_key migration."""
from __future__ import annotations

import json
import logging
import os
import secrets

import pytest
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from tapo_desktop.core.auth import vault as vault_mod
from tapo_desktop.core.auth.vault import CredentialVault
from tapo_desktop.core.errors import TapoError, VaultIntegrityError
from tapo_desktop.core.kami import app_key as app_key_mod
from tapo_desktop.models import CredentialKind, Credentials
from tapo_desktop.services.config_store import ConfigStore

pytestmark = pytest.mark.unit


@pytest.fixture(autouse=True)
def mock_vault_backend(monkeypatch):
    """Cross-OS AES-GCM vault backend replacing OS DPAPI/Keychain calls in unit tests."""
    master = bytes(range(32))

    def fake_protect(data: bytes, entropy: bytes | None = None) -> bytes:
        nonce = secrets.token_bytes(12)
        return b"\x01" + nonce + AESGCM(master).encrypt(nonce, bytes(data), entropy)

    def fake_unprotect(blob: bytes, entropy: bytes | None = None) -> bytes:
        if len(blob) < 1 + 12 + 16 or blob[:1] != b"\x01":
            raise TapoError("corrupt vault blob")
        try:
            return AESGCM(master).decrypt(blob[1:13], blob[13:], entropy)
        except InvalidTag as exc:
            raise TapoError("invalid vault blob") from exc

    monkeypatch.setattr(vault_mod, "dpapi_protect", fake_protect)
    monkeypatch.setattr(vault_mod, "dpapi_unprotect", fake_unprotect)


def test_vault_roundtrip_and_no_plaintext_on_disk(tmp_path):
    vpath = tmp_path / "vault.json"
    v = CredentialVault(vpath)
    secret_pw = "V3ry-S3cret-Vault-Pw!"
    kami_secret = "vendor-kami-app-key-999"

    v.set("cam1", CredentialKind.CLOUD, Credentials("admin", secret_pw))
    v.set_kami_app_key(kami_secret)

    v2 = CredentialVault(vpath)
    assert v2.get("cam1", CredentialKind.CLOUD) == Credentials("admin", secret_pw)
    assert v2.get_kami_app_key() == kami_secret
    assert v2.get("kami", CredentialKind.APP_KEY) == Credentials("kami", kami_secret)

    raw_disk = vpath.read_text(encoding="utf-8")
    assert secret_pw not in raw_disk
    assert kami_secret not in raw_disk


def test_vault_swapping_ciphertext_across_camera_or_kind_raises_integrity_error(tmp_path):
    vpath = tmp_path / "vault.json"
    v = CredentialVault(vpath)
    v.set("cam1", CredentialKind.CLOUD, Credentials("admin", "pw-1"))
    v.set("cam2", CredentialKind.CLOUD, Credentials("admin", "pw-2"))
    v.set("cam1", CredentialKind.CAMERA_ACCOUNT, Credentials("camuser", "pw-3"))

    doc = json.loads(vpath.read_text(encoding="utf-8"))
    # Swap ciphertext between two camera_ids
    swapped_cam = json.loads(json.dumps(doc))
    swapped_cam["cameras"]["cam1"]["cloud"] = doc["cameras"]["cam2"]["cloud"]
    vpath.write_text(json.dumps(swapped_cam), encoding="utf-8")
    with pytest.raises(VaultIntegrityError):
        CredentialVault(vpath).get("cam1", CredentialKind.CLOUD)

    # Swap ciphertext between two credential kinds on the same camera
    swapped_kind = json.loads(json.dumps(doc))
    swapped_kind["cameras"]["cam1"]["cloud"] = doc["cameras"]["cam1"]["camera_account"]
    vpath.write_text(json.dumps(swapped_kind), encoding="utf-8")
    with pytest.raises(VaultIntegrityError):
        CredentialVault(vpath).get("cam1", CredentialKind.CLOUD)


def test_kami_app_key_vault_precedence_migration_and_config_never_stores_secret(tmp_path, monkeypatch, caplog):
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("TAPO_DESKTOP_HOME", str(home))
    monkeypatch.delenv("TAPO_KAMI_APP_KEY", raising=False)

    legacy = home / "kami_app_key.txt"
    legacy_key = "legacy-file-app-key-abc"
    legacy.write_text(legacy_key + "\n", encoding="utf-8")
    if os.name != "nt":
        legacy.chmod(0o600)

    env_key = "env-override-app-key-def"
    vault_key = "vault-encrypted-app-key-ghi"

    # Without vault entry or env var, legacy file is read (and not auto-migrated unless requested)
    assert app_key_mod.load_app_key() == legacy_key
    monkeypatch.setenv("TAPO_KAMI_APP_KEY", env_key)
    assert app_key_mod.load_app_key() == env_key

    # Vault entry takes precedence over both TAPO_KAMI_APP_KEY and legacy file
    vault = CredentialVault(home / "vault.json")
    app_key_mod.store_app_key(vault_key, vault=vault)
    assert app_key_mod.load_app_key(vault=vault) == vault_key
    assert app_key_mod.load_app_key() == vault_key  # opens vault.json in data_dir

    # Migrate legacy file into fresh vault and securely delete plaintext file
    vault_migrated = CredentialVault(tmp_path / "vault_migrated.json")
    caplog.set_level(logging.WARNING)
    assert app_key_mod.migrate_legacy_key_file(vault=vault_migrated, path=legacy, delete_plaintext=True) is True
    assert not legacy.exists()
    assert vault_migrated.get_kami_app_key() == legacy_key
    assert legacy_key not in caplog.text

    # config.json never contains raw key or password
    store = ConfigStore(home / "config.json")
    store.save([])
    store.set_setting("kami_account", {"label": "o***@example.com", "country": "DE", "region": "eu"})
    cfg_text = store.path.read_text(encoding="utf-8")
    assert legacy_key not in cfg_text and env_key not in cfg_text and vault_key not in cfg_text


@pytest.mark.skipif(os.name == "nt", reason="POSIX file permission bits")
def test_posix_permission_check_flags_world_readable_and_accepts_0600(tmp_path, caplog):
    key_file = tmp_path / "kami_app_key.txt"
    secret = "secret-vendor-key-posix-test"
    key_file.write_text(secret, encoding="utf-8")

    caplog.set_level(logging.WARNING)
    key_file.chmod(0o644)
    assert app_key_mod.check_key_file_permissions(key_file) is False
    assert "0o644" in caplog.text or "permission" in caplog.text.lower()
    assert secret not in caplog.text

    caplog.clear()
    key_file.chmod(0o600)
    assert app_key_mod.check_key_file_permissions(key_file) is True
    assert caplog.text == ""
