"""Security tests for FFmpeg binary resolution, subprocess execution, RTSP redaction, and AudioListener."""
from __future__ import annotations

import logging
import os
import pathlib
import subprocess
import sys
import threading

import pytest

from tapo_desktop.core.media_engine import _decoder
from tapo_desktop.core.media_engine.ffmpeg import build_ffmpeg_args, find_ffmpeg
from tapo_desktop.core.media_engine.profiles import redact_url

pytestmark = pytest.mark.unit

_EXE_NAME = "ffmpeg.exe" if os.name == "nt" else "ffmpeg"


def _make_exec(directory: pathlib.Path, name: str = _EXE_NAME) -> pathlib.Path:
    directory.mkdir(parents=True, exist_ok=True)
    p = directory / name
    p.write_bytes(b"#!/bin/sh\n")
    p.chmod(0o755)
    return p


@pytest.fixture
def isolated_env(monkeypatch, tmp_path):
    monkeypatch.delenv("TAPO_FFMPEG", raising=False)
    empty_path = tmp_path / "empty_path"
    empty_path.mkdir()
    monkeypatch.setenv("PATH", str(empty_path))
    exe_dir = tmp_path / "app"
    exe_dir.mkdir()
    monkeypatch.setattr(sys, "executable", str(exe_dir / ("TepoDesktop.exe" if os.name == "nt" else "TepoDesktop")))
    monkeypatch.delattr(sys, "_MEIPASS", raising=False)
    monkeypatch.delattr(sys, "frozen", raising=False)
    return tmp_path


def test_frozen_mode_ignores_env_and_path_and_returns_bundled(isolated_env, monkeypatch):
    bundled = _make_exec(isolated_env / "meipass")
    env_bin = _make_exec(isolated_env / "evil_env")
    _make_exec(isolated_env / "empty_path")

    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(sys, "_MEIPASS", str(isolated_env / "meipass"), raising=False)
    monkeypatch.setenv("TAPO_FFMPEG", str(env_bin))

    assert os.path.normcase(find_ffmpeg()) == os.path.normcase(str(bundled))


def test_frozen_mode_without_bundled_does_not_fallback_to_env_or_path(isolated_env, monkeypatch):
    env_bin = _make_exec(isolated_env / "evil_env")
    _make_exec(isolated_env / "empty_path")

    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(sys, "_MEIPASS", str(isolated_env / "meipass_empty"), raising=False)
    (isolated_env / "meipass_empty").mkdir()
    monkeypatch.setenv("TAPO_FFMPEG", str(env_bin))

    with pytest.raises(FileNotFoundError):
        find_ffmpeg()


def test_frozen_mode_allows_override_when_explicitly_enabled(isolated_env, monkeypatch):
    _make_exec(isolated_env / "meipass")
    env_bin = _make_exec(isolated_env / "custom_env")

    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(sys, "_MEIPASS", str(isolated_env / "meipass"), raising=False)
    monkeypatch.setenv("TAPO_FFMPEG", str(env_bin))

    assert os.path.normcase(find_ffmpeg(allow_env_override=True)) == os.path.normcase(str(env_bin))


def test_app_cli_allow_custom_ffmpeg_flag(isolated_env, monkeypatch, qapp):
    from tapo_desktop import app
    from tapo_desktop.core.media_engine import ffmpeg as ffmpeg_mod

    _make_exec(isolated_env / "meipass")
    env_bin = _make_exec(isolated_env / "custom_env")
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(sys, "_MEIPASS", str(isolated_env / "meipass"), raising=False)
    monkeypatch.setenv("TAPO_FFMPEG", str(env_bin))
    monkeypatch.setenv("TAPO_DESKTOP_HOME", str(isolated_env / "home"))

    try:
        rc = app.main(["--allow-custom-ffmpeg", "--selftest"])
        assert rc == 0
        assert os.path.normcase(find_ffmpeg()) == os.path.normcase(str(env_bin))
    finally:
        ffmpeg_mod.set_allow_custom_ffmpeg(False)


@pytest.mark.parametrize("rel_path", ["ffmpeg", "./ffmpeg", "../evil/ffmpeg", "sub/ffmpeg"])
def test_relative_tapo_ffmpeg_is_rejected(isolated_env, monkeypatch, rel_path):
    monkeypatch.setenv("TAPO_FFMPEG", rel_path)
    with pytest.raises(ValueError, match="absolute"):
        find_ffmpeg()


def test_directory_or_broken_symlink_in_tapo_ffmpeg_is_never_returned(isolated_env, monkeypatch):
    dir_path = isolated_env / "some_dir"
    dir_path.mkdir()
    monkeypatch.setenv("TAPO_FFMPEG", str(dir_path))
    with pytest.raises(FileNotFoundError):
        find_ffmpeg()

    if hasattr(os, "symlink"):
        broken = isolated_env / "broken_ffmpeg"
        try:
            broken.symlink_to(isolated_env / "nonexistent_target")
        except OSError:
            return
        monkeypatch.setenv("TAPO_FFMPEG", str(broken))
        with pytest.raises(FileNotFoundError):
            find_ffmpeg()


def test_build_ffmpeg_args_returns_list_and_decoder_uses_shell_false(monkeypatch):
    url = "rtsp://camuser:S3cr3tPass@192.168.1.10:554/stream1"
    args = build_ffmpeg_args(url, 640, 360)
    assert isinstance(args, list)
    assert all(isinstance(x, str) for x in args)

    recorded: dict = {}

    class FakePipe:
        def readinto(self, _buf):
            return 0

        def read(self, _n=-1):
            return b""

        def close(self):
            pass

    class FakePopen:
        def __init__(self, cmd, **kwargs):
            recorded["cmd"] = cmd
            recorded["kwargs"] = kwargs
            self.pid = 12345
            self.stdin = None
            self.stdout = FakePipe()
            self.stderr = FakePipe()

        def poll(self):
            return 0

        def wait(self, timeout=None):
            return 0

        def kill(self):
            pass

    monkeypatch.setattr(subprocess, "Popen", FakePopen)
    dec = _decoder.FfmpegDecoder(["/usr/bin/ffmpeg", *args], 640, 360, on_frame=lambda _f, _t: None)
    dec.start()
    try:
        assert isinstance(recorded["cmd"], list)
        assert recorded["kwargs"].get("shell") is False
    finally:
        dec.close()


def test_redact_url_and_decoder_stderr_scrub_rtsp_credentials(caplog):
    url = "rtsp://admin:SuperSecret99@192.168.1.55:554/stream1"
    redacted = redact_url(url)
    assert "SuperSecret99" not in redacted
    assert "admin:***@192.168.1.55:554/stream1" in redacted

    caplog.set_level(logging.DEBUG)
    build_ffmpeg_args(url, 640, 360)
    assert "SuperSecret99" not in caplog.text

    dec = _decoder.FfmpegDecoder(["ffmpeg"], 64, 36, on_frame=lambda _f, _t: None)
    dec._note_stderr(f"[rtsp @ 0x1] method DESCRIBE failed for {url}: 401 Unauthorized".encode("utf-8"))
    lines = dec.stderr_lines()
    assert lines
    assert all("SuperSecret99" not in ln for ln in lines)
    assert any("admin:***@192.168.1.55:554/stream1" in ln for ln in lines)


def test_audio_listener_rejects_non_loopback_peer():
    listener = _decoder.AudioListener()
    try:
        rejected_sock = type("FakeSock", (), {"closed": False, "close": lambda self: setattr(self, "closed", True)})()
        accepted_sock = type("FakeSock2", (), {"closed": False, "close": lambda self: setattr(self, "closed", True)})()
        responses = iter([(rejected_sock, ("192.168.1.99", 44444)), (accepted_sock, ("127.0.0.1", 55555))])

        class FakeListenerSock:
            def accept(self):
                return next(responses)

            def close(self):
                pass

        listener._sock.close()
        listener._sock = FakeListenerSock()  # type: ignore[assignment]
        closed = threading.Event()
        conn = listener.accept(closed)
        assert conn is accepted_sock
        assert rejected_sock.closed is True
        assert accepted_sock.closed is False
    finally:
        listener.close()
