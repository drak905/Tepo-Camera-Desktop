"""Tier 1: macOS/Linux process group that stands in for the Windows Job Object (same shape, no kill-on-close)."""
from __future__ import annotations

import os
import subprocess
import sys
import time

import pytest

pytestmark = [pytest.mark.unit, pytest.mark.skipif(sys.platform == "win32", reason="POSIX process groups")]

from tapo_desktop.core.media_engine.process_group import ProcessGroup, sweep_orphans  # noqa: E402

SLEEP = ["sleep", "60"]


@pytest.fixture
def procs():
    spawned: list[subprocess.Popen] = []
    yield spawned
    for p in spawned:
        if p.poll() is None:
            p.kill()
        p.wait(5)


def _spawn(procs, cmd=SLEEP, own_group=True, **kw):
    p = subprocess.Popen(cmd, process_group=0 if own_group else None, **kw)
    procs.append(p)
    return p


def _gone(p, timeout=2.0):
    try:
        p.wait(timeout)
        return True
    except subprocess.TimeoutExpired:
        return False


def test_terminate_all_kills_child_and_grandchild(procs):
    group = ProcessGroup()
    p = _spawn(procs, ["sh", "-c", "sleep 60 & echo $!; wait"], stdout=subprocess.PIPE)  # prints the grandchild pid
    p2 = _spawn(procs)
    group.assign(p)
    group.assign(p2)
    grandchild = int(p.stdout.readline()) if p.stdout else None
    t0 = time.monotonic()
    group.terminate_all()
    assert _gone(p) and _gone(p2)
    assert time.monotonic() - t0 < 2.0
    if grandchild:
        with pytest.raises(ProcessLookupError):
            os.kill(grandchild, 0)


def test_assign_rejects_process_in_our_own_group(procs):
    p = _spawn(procs, own_group=False)
    with pytest.raises(OSError):
        ProcessGroup().assign(p)
    assert p.poll() is None  # our own group must never be signalled


def test_assign_exited_process_raises_lookup_error(procs):
    p = _spawn(procs, ["true"])
    p.wait(5)
    with pytest.raises(ProcessLookupError):
        ProcessGroup().assign(p)


def test_close_kills_is_idempotent_and_blocks_assign(procs):
    group = ProcessGroup()
    p = _spawn(procs)
    group.assign(p)
    group.close()
    assert _gone(p)
    group.close()
    with pytest.raises(OSError):
        group.assign(_spawn(procs))
    with pytest.raises(OSError):
        group.terminate_all()


def test_context_manager_closes(procs):
    p = _spawn(procs)
    with ProcessGroup() as group:
        group.assign(p)
    assert _gone(p)


def test_exited_child_is_not_signalled_again(procs):
    group = ProcessGroup()
    p = _spawn(procs)
    group.assign(p)
    p.kill()
    p.wait(5)
    group.terminate_all()  # must not raise or touch a reused pid


def test_sweep_orphans_kills_listed_process_by_name_only(tmp_path, procs):
    pidfile = tmp_path / "pids.json"
    victim = _spawn(procs)
    bystander = _spawn(procs, ["sh", "-c", "sleep 60; true"])
    pidfile.write_text(f"[{victim.pid}, {bystander.pid}]")
    killed = sweep_orphans(pidfile, name="sleep")
    assert killed == 1
    assert _gone(victim)
    assert bystander.poll() is None  # name is "sh", not "sleep"
    assert not pidfile.exists()


def test_sweep_orphans_ignores_missing_or_garbled_file(tmp_path):
    assert sweep_orphans(tmp_path / "none.json") == 0
    bad = tmp_path / "bad.json"
    bad.write_text("not json")
    assert sweep_orphans(bad) == 0


def test_pidfile_tracks_assigned_children(tmp_path, procs):
    pidfile = tmp_path / "pids.json"
    group = ProcessGroup(pidfile=pidfile)
    p = _spawn(procs)
    group.assign(p)
    assert str(p.pid) in pidfile.read_text()
    group.close()
    assert not pidfile.exists() or str(p.pid) not in pidfile.read_text()


@pytest.mark.skipif(sys.platform != "darwin", reason="default_job() is the process group on macOS")
def test_default_job_is_a_process_group_on_macos(monkeypatch, tmp_path):
    from tapo_desktop.core.media_engine import job_object

    monkeypatch.setenv("TAPO_DESKTOP_HOME", str(tmp_path))
    monkeypatch.setattr(job_object, "_default_job", None)
    assert isinstance(job_object.default_job(), ProcessGroup)


@pytest.mark.skipif(sys.platform != "darwin", reason="darwin spawn flag")
def test_decoder_child_lands_in_its_own_group(procs):
    from tapo_desktop.core.media_engine._decoder import FfmpegDecoder

    group = ProcessGroup()
    dec = FfmpegDecoder(SLEEP, 2, 2, on_frame=lambda *_: None, job=group)
    dec.start()
    try:
        pid = dec.pid
        assert pid is not None and os.getpgid(pid) == pid != os.getpgrp()
        group.terminate_all()
        deadline = time.monotonic() + 2
        while dec.pid is not None and time.monotonic() < deadline:
            time.sleep(0.02)
        assert dec.pid is None
    finally:
        dec.close()
