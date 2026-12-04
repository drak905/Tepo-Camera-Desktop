"""Tier 1: tools/audit_release.py on a macOS bundle layout (third-party ffmpeg is name-checked only)."""
from __future__ import annotations

import importlib.util
import pathlib

import pytest

pytestmark = pytest.mark.unit

_SPEC = importlib.util.spec_from_file_location("audit_release", pathlib.Path(__file__).parents[2] / "tools" / "audit_release.py")
audit_release = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(audit_release)


def test_ffmpeg_binary_is_not_content_scanned(tmp_path, monkeypatch):
    monkeypatch.setenv("KAMI_APP_KEY_FILE", str(tmp_path / "absent.txt"))
    app = tmp_path / "TepoDesktop.app" / "Contents" / "MacOS"
    app.mkdir(parents=True)
    (app / "ffmpeg").write_bytes(b"com.tnp. appears in this third-party binary")
    assert audit_release.audit(tmp_path / "TepoDesktop.app")["passed"]


def test_other_binary_with_forbidden_content_still_fails(tmp_path, monkeypatch):
    monkeypatch.setenv("KAMI_APP_KEY_FILE", str(tmp_path / "absent.txt"))
    (tmp_path / "TepoDesktop").write_bytes(b"xx com.tnp. xx")
    assert not audit_release.audit(tmp_path)["passed"]


def test_key_file_path_is_overridable_and_a_missing_file_passes(tmp_path, monkeypatch):
    monkeypatch.setenv("KAMI_APP_KEY_FILE", str(tmp_path / "absent.txt"))
    assert audit_release._vendor_key() is None
