"""Tier 1: on macOS hwaccel "auto" means VideoToolbox, with the same software fallback as d3d11va on Windows."""
from __future__ import annotations

import pytest

from tapo_desktop.core.media_engine import supervisor
from tapo_desktop.core.media_engine.ffmpeg import build_ffmpeg_args
from tapo_desktop.core.media_engine.supervisor import StreamSupervisor

pytestmark = pytest.mark.unit


def test_auto_is_videotoolbox_on_macos(monkeypatch):
    monkeypatch.setattr("sys.platform", "darwin")
    assert StreamSupervisor._resolve_hwaccel("auto") == "videotoolbox"
    assert StreamSupervisor._resolve_hwaccel("AUTO ") == "videotoolbox"


def test_auto_is_still_d3d11va_elsewhere(monkeypatch):
    monkeypatch.setattr("sys.platform", "win32")
    assert StreamSupervisor._resolve_hwaccel("auto") == "d3d11va"


@pytest.mark.parametrize("plat", ["darwin", "win32"])
def test_explicit_and_software_values_are_unchanged(monkeypatch, plat):
    monkeypatch.setattr("sys.platform", plat)
    assert StreamSupervisor._resolve_hwaccel("software") is None
    assert StreamSupervisor._resolve_hwaccel(None) is None
    assert StreamSupervisor._resolve_hwaccel("cuda") == "cuda"


def test_command_line_uses_videotoolbox():
    args = build_ffmpeg_args("rtsp://127.0.0.1/s", 640, 360, hwaccel="videotoolbox")
    assert args[args.index("-hwaccel") + 1] == "videotoolbox"


def test_videotoolbox_is_a_hardware_failure_marker():
    assert "videotoolbox" in supervisor._HW_FAILURE_MARKERS


class _Decoder:
    played = False

    def stderr_lines(self):
        return ["[hwaccel @ 0x1] Failed setup for format videotoolbox_vld: hwaccel initialisation returned error."]

    def lacks_audio_stream(self):
        return False


def test_videotoolbox_failure_before_first_frame_falls_back_to_software(monkeypatch):
    monkeypatch.setattr("sys.platform", "darwin")
    sup = StreamSupervisor.__new__(StreamSupervisor)
    sup._hwaccel, sup._hw_disabled = "videotoolbox", False
    outcome = sup._classify(_Decoder(), supervisor._Outcome(played=False, reason="exit"), lambda s: s)
    assert outcome.hw_unusable
