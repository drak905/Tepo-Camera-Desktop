"""Tier 1: the data folder on macOS (both copies of the rule). Runs on every OS by faking ``sys.platform``."""
from __future__ import annotations

import pathlib

import pytest

from tapo_desktop.core.kami import app_key
from tapo_desktop.services.config_store import default_data_dir

pytestmark = pytest.mark.unit


@pytest.fixture(params=[default_data_dir, app_key.data_dir], ids=["config_store", "app_key"])
def rule(request, monkeypatch, tmp_path):
    monkeypatch.setattr("sys.platform", "darwin")
    monkeypatch.delenv("TAPO_DESKTOP_HOME", raising=False)
    monkeypatch.delenv("APPDATA", raising=False)
    monkeypatch.setattr(pathlib.Path, "home", classmethod(lambda cls: tmp_path))
    return request.param


def test_mac_default_is_application_support(rule, tmp_path):
    assert rule() == tmp_path / "Library" / "Application Support" / "TapoDesktop"


def test_mac_env_override_wins(rule, monkeypatch, tmp_path):
    monkeypatch.setenv("TAPO_DESKTOP_HOME", str(tmp_path / "x"))
    assert rule() == tmp_path / "x"
