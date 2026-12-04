"""Tier 1: the macOS vault cipher (AES-GCM under one Keychain master key), run on every OS with a fake key."""
from __future__ import annotations

import json
import sys

import pytest

from tapo_desktop.core.auth import _keychain
from tapo_desktop.core.errors import TapoError

pytestmark = pytest.mark.unit

KEY = bytes(range(32))


@pytest.fixture(autouse=True)
def fake_master_key(monkeypatch):
    monkeypatch.setattr(_keychain, "_master_key", lambda: KEY)


def test_roundtrip_with_and_without_entropy():
    assert _keychain.unprotect(_keychain.protect(b"hello")) == b"hello"
    assert _keychain.unprotect(_keychain.protect(b"x", b"salt"), b"salt") == b"x"


def test_blob_hides_plaintext_and_is_random():
    a, b = _keychain.protect(b"hello world"), _keychain.protect(b"hello world")
    assert b"hello world" not in a
    assert a != b


def test_wrong_entropy_raises():
    blob = _keychain.protect(b"payload", b"salt-1")
    with pytest.raises(TapoError):
        _keychain.unprotect(blob, b"salt-2")


@pytest.mark.parametrize("bad", [b"", b"\x01short", b"\x09" + bytes(40)])
def test_corrupt_blob_raises_tapo_error(bad):
    with pytest.raises(TapoError):
        _keychain.unprotect(bad)


def test_flipped_byte_raises():
    blob = bytearray(_keychain.protect(b"payload"))
    blob[-1] ^= 1
    with pytest.raises(TapoError):
        _keychain.unprotect(bytes(blob))


def test_other_master_key_cannot_decrypt(monkeypatch):
    blob = _keychain.protect(b"payload")
    monkeypatch.setattr(_keychain, "_master_key", lambda: bytes(32))
    with pytest.raises(TapoError):
        _keychain.unprotect(blob)


@pytest.mark.skipif(sys.platform != "darwin", reason="vault routes to the Keychain on macOS only")
def test_credential_vault_roundtrip_has_no_plaintext(tmp_path):
    from tapo_desktop.core.auth.vault import CredentialVault
    from tapo_desktop.models import CredentialKind, Credentials

    path = tmp_path / "vault.json"
    vault = CredentialVault(path)
    vault.set("cam1", CredentialKind("cloud"), Credentials("admin", "Sup3r-Secret-PW"))
    text = path.read_text()
    assert "Sup3r-Secret-PW" not in text and "admin" not in text
    assert json.loads(text)["cameras"]["cam1"]
    assert vault.get("cam1", CredentialKind("cloud")) == Credentials("admin", "Sup3r-Secret-PW")
