"""Locating ffmpeg and building its decode command line."""
from __future__ import annotations

import logging
import os
import shutil
import stat
import sys

from tapo_desktop.core.media_engine.profiles import redact_url

__all__ = ["find_ffmpeg", "build_ffmpeg_args", "set_allow_custom_ffmpeg", "allow_custom_ffmpeg"]

logger = logging.getLogger(__name__)

_EXE_NAME = "ffmpeg.exe" if os.name == "nt" else "ffmpeg"
# Socket I/O timeout handed to ffmpeg's RTSP demuxer (microseconds). The supervisor's own stall
# watchdog normally fires first; this only stops an orphaned ffmpeg from hanging forever.
_RTSP_SOCKET_TIMEOUT_US = 5_000_000
_ALLOW_CUSTOM_FFMPEG = False


def set_allow_custom_ffmpeg(allowed: bool) -> None:
    """Allow or forbid ``TAPO_FFMPEG`` / PATH overrides in frozen release builds."""
    global _ALLOW_CUSTOM_FFMPEG
    _ALLOW_CUSTOM_FFMPEG = bool(allowed)


def allow_custom_ffmpeg() -> bool:
    """Return True if frozen builds currently permit custom ``TAPO_FFMPEG`` / PATH overrides."""
    return _ALLOW_CUSTOM_FFMPEG


def _is_valid_binary(path: str) -> bool:
    """True when ``path`` resolves (following valid symlinks) to an existing regular file."""
    try:
        return stat.S_ISREG(os.stat(path).st_mode)
    except OSError:
        return False


def find_ffmpeg(*, allow_env_override: bool = False) -> str:
    """Return the path of the ffmpeg executable.

    In frozen builds (``getattr(sys, "frozen", False)``), bundled locations (``sys._MEIPASS`` and
    ``os.path.dirname(sys.executable)``) are resolved exclusively and ``TAPO_FFMPEG`` / ``PATH``
    are ignored unless ``allow_env_override=True`` or ``--allow-custom-ffmpeg`` was passed.

    In dev/test mode (or when override is enabled), search order is: absolute ``TAPO_FFMPEG`` env
    var; ``ffmpeg`` beside ``sys.executable``; ``ffmpeg`` in ``sys._MEIPASS``; ``ffmpeg`` on
    ``PATH``. Relative paths in ``TAPO_FFMPEG`` raise ``ValueError``. Non-regular files (such as
    directories or broken symlinks) are skipped.
    """
    frozen = bool(getattr(sys, "frozen", False))
    override = allow_env_override or _ALLOW_CUSTOM_FFMPEG
    exe_dir = os.path.dirname(os.path.abspath(sys.executable))
    meipass = getattr(sys, "_MEIPASS", None)

    if frozen and not override:
        bundled_dirs = [str(meipass)] if meipass else []
        if exe_dir not in bundled_dirs:
            bundled_dirs.append(exe_dir)
        for directory in bundled_dirs:
            path = os.path.join(directory, _EXE_NAME)
            if _is_valid_binary(path):
                return path
        raise FileNotFoundError(
            "bundled ffmpeg executable not found in frozen release (pass --allow-custom-ffmpeg to override)"
        )

    env = os.environ.get("TAPO_FFMPEG")
    if env:
        if not os.path.isabs(env):
            raise ValueError(f"TAPO_FFMPEG must be an absolute path, got {env!r}")
        if _is_valid_binary(env):
            return env
        logger.warning("TAPO_FFMPEG=%s does not exist or is not a regular file; searching elsewhere", env)

    candidates = ([str(meipass), exe_dir] if (frozen and meipass) else
                  ([exe_dir, str(meipass)] if meipass else [exe_dir]))
    for directory in candidates:
        path = os.path.join(directory, _EXE_NAME)
        if _is_valid_binary(path):
            return path
    on_path = shutil.which("ffmpeg")
    if on_path and _is_valid_binary(on_path):
        return on_path
    raise FileNotFoundError("ffmpeg executable not found (set TAPO_FFMPEG or put ffmpeg on PATH)")


def build_ffmpeg_args(
    url: str,
    width: int,
    height: int,
    *,
    hwaccel: str | None = "d3d11va",
    transport: str = "tcp",
    fps: int | None = None,
    audio_url: str | None = None,
    input_format: str | None = None,
) -> list[str]:
    """Return the ffmpeg argument list (WITHOUT the executable itself).

    Input options (before ``-i``): ``-rtsp_transport <transport> -fflags nobuffer -flags low_delay``
    and ``-hwaccel <hwaccel>`` unless ``hwaccel`` is None.
    Video output: ``-map 0:v:0 -vf scale=W:H:force_original_aspect_ratio=decrease,pad=W:H:(ow-iw)/2:(oh-ih)/2
    -pix_fmt rgb24 -f rawvideo pipe:1`` (``fps`` limits the output rate via ``-r`` or an fps filter).
    Audio output only when ``audio_url`` is given, after ``pipe:1``:
    ``-map 0:a:0? -ac 1 -ar 8000 -f s16le <audio_url>``.
    ``input_format`` (e.g. ``"mpegts"`` with ``url="pipe:0"``) forces the demuxer with ``-f``,
    replaces the RTSP-only ``-rtsp_transport`` option and (without ``fps``) adds
    ``-fps_mode passthrough``.
    Never logs the password (use ``redact_url``).

    Credential exposure note: local ``:8800`` and cloud relay streams already pipe MPEG-TS over
    ``stdin`` (``pipe:0``), keeping credentials out of OS process listings. Legacy RTSP ``:554``
    passes the RTSP URL via ``-i`` because stock FFmpeg lacks stdin credential injection without a
    local proxy; logs and captured stderr scrub credentials via ``redact_url``.

    Implementation note (measured against the mock camera, FFmpeg 8.1): default stream probing
    delays the first frame by ~3 s; adding ``-probesize 32768 -analyzeduration 0`` as input options
    brings it to ~1.1 s, which the 3 s reconnect budget in the supervisor contract needs.
    """
    if width <= 0 or height <= 0:
        raise ValueError("width and height must be positive")
    args = ["-hide_banner", "-nostdin", "-loglevel", "error"]
    if input_format:
        args += ["-f", input_format]
    else:
        args += ["-rtsp_transport", transport]
    args += ["-fflags", "nobuffer", "-flags", "low_delay"]
    args += ["-probesize", "32768", "-analyzeduration", "0"]
    if url.lower().startswith(("rtsp://", "rtsps://")):
        args += ["-timeout", str(_RTSP_SOCKET_TIMEOUT_US)]
    if hwaccel:
        args += ["-hwaccel", hwaccel]
    args += ["-i", url, "-map", "0:v:0"]
    args += [
        "-vf",
        f"scale={width}:{height}:force_original_aspect_ratio=decrease,pad={width}:{height}:(ow-iw)/2:(oh-ih)/2",
    ]
    if fps:
        args += ["-r", str(int(fps))]
    elif input_format:
        # one output frame per decoded frame: with a tiny probe ffmpeg may guess the wrong input
        # rate for a piped TS (measured: 30 fps for the 15 fps HD clip) and duplicate frames
        args += ["-fps_mode", "passthrough"]
    args += ["-pix_fmt", "rgb24", "-f", "rawvideo", "pipe:1"]
    if audio_url:
        args += ["-map", "0:a:0?", "-ac", "1", "-ar", "8000", "-f", "s16le", audio_url]
    logger.debug(
        "ffmpeg args for %s: %dx%d hwaccel=%s transport=%s fps=%s audio=%s",
        redact_url(url), width, height, hwaccel, transport, fps, bool(audio_url),
    )
    return args
