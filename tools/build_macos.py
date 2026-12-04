"""macOS build: PyInstaller .app (+ optional .dmg), then the clean-room audit and a packaged --selftest.

Output (default ``release/<timestamp>/``, override with TAPO_DIST):
  TepoDesktop.app                              (windowed app, static ffmpeg bundled)
  TepoDesktop-<version>-macos-arm64.dmg        (hdiutil)

ffmpeg: set TAPO_FFMPEG to a STATIC build (a Homebrew ffmpeg links to /opt/homebrew dylibs and breaks on
another Mac). The bundle is ad-hoc signed; Developer ID signing and notarization need the owner's
Apple account and are not done here (see README_MACOS.md section 5).
"""
from __future__ import annotations

import os
import plistlib
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DIST = Path(os.environ.get("TAPO_DIST", ROOT / "release" / time.strftime("%Y%m%d-%H%M%S")))
BUILD = ROOT / "build"
APP = "TepoDesktop"
BUNDLE_ID = "com.tepo.desktop"
MIN_MACOS = "13.0"
sys.path.insert(0, str(ROOT / "src"))
from tapo_desktop import __version__  # noqa: E402


def run(cmd: list[str], **kw) -> None:
    print("+", " ".join(str(c) for c in cmd), flush=True)
    subprocess.run(cmd, check=True, **kw)


def make_icon() -> Path:
    """Render the app icon (same drawing as the UI) into build/app.icns through an .iconset folder."""
    iconset = BUILD / "app.iconset"
    shutil.rmtree(iconset, ignore_errors=True)
    iconset.mkdir(parents=True)
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    from PyQt6.QtWidgets import QApplication
    from tapo_desktop.ui import _theme
    app = QApplication.instance() or QApplication([])
    for base in (16, 32, 128, 256, 512):
        for scale in (1, 2):
            if not _theme._icon_pixmap(base * scale).save(str(iconset / f"icon_{base}x{base}{'@2x' if scale == 2 else ''}.png"), "PNG"):
                raise RuntimeError("could not write an icon PNG")
    del app
    icns = BUILD / "app.icns"
    run(["iconutil", "-c", "icns", str(iconset), "-o", str(icns)])
    return icns


def patch_plist(app: Path) -> None:
    """Add the keys PyInstaller has no option for. Without NSLocalNetworkUsageDescription, LAN access can fail silently."""
    path = app / "Contents" / "Info.plist"
    info = plistlib.loads(path.read_bytes())
    info.update({
        "CFBundleDisplayName": "Tepo Desktop",
        "CFBundleShortVersionString": __version__,
        "LSMinimumSystemVersion": MIN_MACOS,
        "NSHighResolutionCapable": True,
        "NSLocalNetworkUsageDescription": "Tepo Desktop looks for your cameras on the local network and streams video from them.",
    })
    path.write_bytes(plistlib.dumps(info))


def main() -> int:
    if sys.platform != "darwin":
        print("build_macos.py runs on macOS only")
        return 2
    py = sys.executable
    icon = make_icon()
    ffmpeg = os.environ.get("TAPO_FFMPEG") or shutil.which("ffmpeg")
    DIST.mkdir(parents=True, exist_ok=True)
    args = [py, "-m", "PyInstaller", "--noconfirm", "--clean", "--windowed", "--name", APP,
            "--osx-bundle-identifier", BUNDLE_ID,
            "--distpath", str(DIST), "--workpath", tempfile.mkdtemp(prefix="tapo_pyi_"), "--specpath", str(BUILD),
            "--paths", str(ROOT / "src"), "--icon", str(icon),
            "--exclude-module", "tests", "--exclude-module", "pytest", "--exclude-module", "hypothesis",
            "--exclude-module", "PyQt6.QtWebEngineCore", "--exclude-module", "PyQt6.QtQml",
            "--exclude-module", "PyQt6.QtQuick", "--exclude-module", "PyQt6.Qt3DCore",
            "--exclude-module", "tkinter",
            str(ROOT / "tools" / "pyi_entry.py")]
    if ffmpeg:
        args[-1:-1] = ["--add-binary", f"{Path(ffmpeg).resolve()}:."]
    else:
        print("WARNING: ffmpeg not found; the package will need ffmpeg on PATH")
    run(args, cwd=ROOT)

    app = DIST / f"{APP}.app"
    patch_plist(app)
    run(["codesign", "--force", "--deep", "--sign", "-", str(app)])  # ad-hoc: required for native code on Apple Silicon
    run(["codesign", "--verify", "--deep", "--strict", str(app)])

    (ROOT / "artifacts").mkdir(exist_ok=True)
    run([py, str(ROOT / "tools" / "audit_release.py"), str(app), "--json", str(ROOT / "artifacts" / "release_audit.json")])
    env = dict(os.environ, QT_QPA_PLATFORM="offscreen", TAPO_DESKTOP_HOME=tempfile.mkdtemp(prefix="tepo_selftest_"))
    run([str(app / "Contents" / "MacOS" / APP), "--selftest"], env=env, timeout=120)

    dmg = DIST / f"{APP}-{__version__}-macos-arm64.dmg"
    run(["hdiutil", "create", "-volname", "Tepo Desktop", "-srcfolder", str(app), "-ov", "-format", "UDZO", str(dmg)])
    print("app:", app)
    print("dmg:", dmg)
    return 0


if __name__ == "__main__":
    sys.exit(main())
