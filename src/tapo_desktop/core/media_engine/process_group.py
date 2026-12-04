"""POSIX process-group stand-in for the Windows Job Object (macOS).

Same shape as ``JobObject`` (``assign``, ``terminate_all``, ``close``, context manager). Children must
be spawned with ``process_group=0`` so each one leads its own group; ``assign`` only records it
(a running process cannot be moved into a group).

shortcut: macOS has no kill-on-close. A hard kill of the app leaves ffmpeg to end on its own
(socket timeout, broken stdout pipe). ``sweep_orphans`` kills what a previous run left behind, using
a pid file. Upgrade to a launcher/helper process if that proves too slow.
"""
from __future__ import annotations

import ctypes
import json
import logging
import os
import pathlib
import signal
import subprocess
import sys
import threading

__all__ = ["ProcessGroup", "sweep_orphans"]

logger = logging.getLogger(__name__)


class ProcessGroup:
    def __init__(self, pidfile: pathlib.Path | None = None):
        self._lock = threading.Lock()
        self._procs: list[subprocess.Popen] = []
        self._closed = False
        self._pidfile = pidfile
        if pidfile is not None:
            sweep_orphans(pidfile)

    def assign(self, proc: subprocess.Popen) -> None:
        """Record a child that was spawned with ``process_group=0``."""
        if proc.poll() is not None:
            raise ProcessLookupError(f"process {proc.pid} has already exited")
        try:
            pgid = os.getpgid(proc.pid)
        except ProcessLookupError:
            raise ProcessLookupError(f"process {proc.pid} has already exited") from None
        if pgid != proc.pid:
            raise OSError(f"process {proc.pid} is not the leader of its own process group")
        with self._lock:
            if self._closed:
                raise OSError("process group is closed")
            self._procs.append(proc)
            self._write_pidfile()

    def terminate_all(self) -> None:
        """SIGKILL every recorded child's group. The group stays usable."""
        with self._lock:
            if self._closed:
                raise OSError("process group is closed")
            self._kill_all()

    def close(self) -> None:
        """Kill every recorded child. Idempotent."""
        with self._lock:
            if self._closed:
                return
            self._closed = True
            self._kill_all()

    def _kill_all(self) -> None:
        for proc in self._procs:
            if proc.poll() is None:  # never signal a reaped pid: it may belong to someone else now
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except OSError:
                    pass
        self._procs.clear()
        self._write_pidfile()

    def _write_pidfile(self) -> None:
        if self._pidfile is None:
            return
        live = [p.pid for p in self._procs if p.poll() is None]
        try:
            if live:
                self._pidfile.parent.mkdir(parents=True, exist_ok=True)
                self._pidfile.write_text(json.dumps(live), encoding="utf-8")
            else:
                self._pidfile.unlink(missing_ok=True)
        except OSError as exc:
            logger.warning("could not update %s: %s", self._pidfile, exc)

    def __enter__(self) -> "ProcessGroup":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()

    def __repr__(self) -> str:
        return f"ProcessGroup(children={len(self._procs)})"


def _process_name(pid: int) -> str:
    """Executable name of ``pid`` ("" if gone). libproc on macOS, ``/proc`` elsewhere; no ``ps`` (it shows in sandboxes)."""
    try:
        if sys.platform == "darwin":
            libproc = ctypes.CDLL("/usr/lib/libproc.dylib", use_errno=True)
            buf = ctypes.create_string_buffer(256)
            return buf.value.decode("utf-8", "replace") if libproc.proc_name(pid, buf, len(buf)) > 0 else ""
        return pathlib.Path(f"/proc/{pid}/comm").read_text(encoding="utf-8").strip()
    except (OSError, AttributeError):
        return ""


def sweep_orphans(pidfile: pathlib.Path, name: str = "ffmpeg") -> int:
    """Kill processes a previous run listed in ``pidfile`` (only if still named ``name``). Returns the count."""
    killed = 0
    try:
        pids = json.loads(pathlib.Path(pidfile).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return 0
    for pid in pids if isinstance(pids, list) else []:
        if isinstance(pid, int) and pid > 1 and _process_name(pid) == name:
            try:
                os.killpg(pid, signal.SIGKILL)
            except OSError:
                try:
                    os.kill(pid, signal.SIGKILL)
                except OSError:
                    continue
            killed += 1
            logger.info("killed orphan %s (pid %s) from a previous run", name, pid)
    try:
        pathlib.Path(pidfile).unlink(missing_ok=True)
    except OSError:
        pass
    return killed
