# Tepo Desktop on macOS: porting guide for an AI coding agent

This file is a work order. Read it, then read `AGENTS.md` (rules in its section 6), then start at section 4.
Everything below was read from the code of this repository. When it was written nothing had run on a Mac, so each
"expected to fail" or "should work" was a prediction to check (section 4, step 0).

**Status:** the port in sections 3-5 is done (branch `macos-port`): Keychain vault, Mac data folder, process groups
with an orphan sweep, VideoToolbox, `getifaddrs` discovery, `tools/setup_dev.sh`, `tools/run.sh`,
`tools/build_macos.py` and `tools/packaged_kill_test_macos.py`. Kami sign-in needs a key file: section 7.

## 1. Goal and what stays the same

Goal: Tepo Desktop (Python + PyQt6 + FFmpeg subprocesses) runs on macOS 13+ (Apple Silicon first), and a
`.app` / `.dmg` can be built from this repository.

Must stay the same:
- **The Windows build keeps working.** Every Windows code path keeps its behaviour, byte for byte where it
  writes data. The Windows installer, the saved settings in `%APPDATA%\TapoDesktop` and the DPAPI vault are not touched.
- **Tests first** (`AGENTS.md` section 6): write the failing test, commit it, then implement. Do not weaken or
  delete an existing test. If a requirement truly changes, edit the test in a commit whose message says so.
- **Add, do not rewrite.** Put Mac code in new files and call it from the existing seam with a
  `sys.platform == "darwin"` branch. Do not move Windows code around.
- One data folder name everywhere: `TapoDesktop` (the app is named Tepo Desktop, the folder keeps its old name).
- `TAPO_DESKTOP_HOME` keeps overriding the data folder on every platform.

Already portable (no work expected, but test it): the PyQt6 UI and its Fusion dark theme, the control client,
cloud client, TPAP, the `:8800` media protocol, the single-instance guard (Qt `QLocalServer`), the tray icon
(Qt `QSystemTrayIcon`), the download folder (`QStandardPaths` Movies), `_CREATE_NO_WINDOW` (already `0` when `os.name != "nt"`).

## 2. Set up a Mac

```bash
xcode-select --install                      # compilers, only if missing
brew install python@3.12 ffmpeg git gh
git clone https://github.com/drak905/Tepo-Camera-Desktop.git && cd Tepo-Camera-Desktop
git config core.autocrlf false
python3.12 -m venv .venv
.venv/bin/python -m pip install --upgrade pip
.venv/bin/python -m pip install -e ".[dev]"
```

Run from source. Point the app at a scratch data folder until the data-folder fix (step 2 in section 4) is done,
otherwise it writes to `~/AppData/Roaming/TapoDesktop` (the current non-Windows fallback):

```bash
export TAPO_DESKTOP_HOME="$(mktemp -d)"
.venv/bin/python -m tapo_desktop --selftest       # builds the window, no network, exit code 0
.venv/bin/python -m tapo_desktop                  # the app
```

Run the tests (about 7 minutes on Windows). The UI tests need the offscreen Qt platform:

```bash
export QT_QPA_PLATFORM=offscreen
.venv/bin/python -m pytest tests -q -m "not soak and not hardware" -p no:cacheprovider --timeout 120
.venv/bin/python tools/specs_tool.py verify       # spec gate
```

Pytest markers: `unit integration chaos soak hardware ui`. Never run `-m hardware` (live cameras) without the owner's consent.
`ffmpeg` is found through the `TAPO_FFMPEG` env var, then beside the executable, then in the PyInstaller bundle, then on `PATH`.

## 3. Windows-only parts and the macOS replacement

### 3.1 Source and tools

| File | What it does on Windows | macOS replacement |
|---|---|---|
| `src/tapo_desktop/core/auth/vault.py` (`dpapi_protect`, `dpapi_unprotect`, `CredentialVault`) | Encrypts every secret with DPAPI (`CryptProtectData` through `ctypes.WinDLL`). `vault.json` holds base64 blobs per camera id and kind. On other systems it raises `TapoError("DPAPI is only available on Windows")`, so the app cannot save a password. Callers: `app.py`, `services/camera_service.py`, `services/controller.py`, `services/config_store.py`, and every account manager. | New file `core/auth/_keychain.py`. Keep one master key (32 random bytes) as one Keychain item (Python package `keyring`, macOS backend = Security framework). Encrypt each secret with AES-GCM from `cryptography` (already a dependency), using `entropy` as the associated data. Same `vault.json` layout, same function names, so no caller changes. In `vault.py`, branch on `sys.platform` inside `dpapi_protect` / `dpapi_unprotect`. Add `keyring` to `pyproject.toml` with the marker `; sys_platform == "darwin"` so Windows installs stay the same. Never use the `security` command line (the secret would show in `ps`). A vault file is tied to its Mac user, as it is to its Windows user today. |
| `src/tapo_desktop/core/media_engine/job_object.py` (`JobObject`, `default_job`) | A Windows Job Object with `KILL_ON_JOB_CLOSE`: every ffmpeg child dies when the app dies, even after a hard kill. `default_job()` raises `OSError` on other systems. `supervisor.py` catches it, logs "no job object available" and runs without one. | New file `core/media_engine/process_group.py` with a class of the same shape (`assign`, `terminate_all`, `close`, context manager) built on `os.killpg`. Spawn each child in its own group: add `process_group=0` (Python 3.11+) to the `Popen` calls in `core/media_engine/_decoder.py` and `core/vod/downloader.py` when `sys.platform == "darwin"`. (A process cannot be moved into a group after it started running, so `assign` must only record it.) `default_job()` returns this class on macOS. macOS has no kill-on-close: add an orphan sweep at start (pid file in the data folder, kill stale ffmpeg from the last run) and rely on the existing ffmpeg socket timeout (`_RTSP_SOCKET_TIMEOUT_US` in `ffmpeg.py`) and on the broken stdout pipe to end ffmpeg after a hard kill. Verify the pipe claim with a Mac version of `tools/packaged_kill_test.py`. |
| `src/tapo_desktop/core/media_engine/supervisor.py` (`_AUTO_HWACCEL`, `_HW_FAILURE_MARKERS`), `core/media_engine/ffmpeg.py` (`build_ffmpeg_args(hwaccel="d3d11va")`), `services/stream_policy.py` (`HARDWARE_DECODER = "auto"`) | `"auto"` means d3d11va (Windows GPU decoding) with software fallback before the first frame. Grid tiles always use software; only full-screen HD uses `"auto"`. | On `darwin`, make `"auto"` resolve to `videotoolbox` and add `videotoolbox` to `_HW_FAILURE_MARKERS`. Without this change `"auto"` tries `d3d11va`, fails, and falls back to software, which works but costs one failed start per stream. Keep the Windows value as is. |
| `src/tapo_desktop/core/media_engine/ffmpeg.py` (`_EXE_NAME`, `find_ffmpeg`) | Looks for `ffmpeg.exe` on Windows and `ffmpeg` elsewhere (already handled with `os.name`). | No change. Make sure the `.app` bundles an `ffmpeg` binary (section 5). |
| `src/tapo_desktop/services/config_store.py` (`default_data_dir`) and the second copy of the same rule in `src/tapo_desktop/core/kami/app_key.py` (`data_dir`) | `TAPO_DESKTOP_HOME`, else `%APPDATA%\TapoDesktop`, else `~/AppData/Roaming/TapoDesktop`. | On `darwin`: `TAPO_DESKTOP_HOME`, else `~/Library/Application Support/TapoDesktop`. Change **both** copies in the same commit (the second one exists so `core` never imports `services`). Keep the Windows branch untouched. Update `tests/unit/test_services_config_store.py` only by adding Mac cases. |
| `src/tapo_desktop/ui/snapshot.py` (`snapshot_dir`), tooltip text in `src/tapo_desktop/ui/controls_panel.py` | PNG snapshots go to `%USERPROFILE%\Pictures\Tepo Desktop`. | Already gives `~/Pictures/Tepo Desktop` on a Mac (`USERPROFILE` is unset, so it uses the home folder). Keep it. Only the tooltip text says `Pictures\Tepo Desktop`; `tests/phase10/test_rename_tepo.py` checks that text, so change it only with a new Mac-aware test. |
| `src/tapo_desktop/ui/single_instance.py` | One instance per user, through `QLocalServer`. The docstring says "Windows user". | Qt uses a Unix socket on macOS. No code change expected. Add a test that starts the guard twice. The server name is a short hash, so the macOS socket path length limit is not a concern. |
| `src/tapo_desktop/ui/tray.py`, close-to-tray in `ui/main_window.py` (setting `minimize_to_tray`), motion notifications | `QSystemTrayIcon` icon, menu and toast. | Portable. On macOS the icon lives in the menu bar and `showMessage` goes to Notification Center. Check: closing the window with `minimize_to_tray` on keeps the app running, "Show" and "Quit" work, a notification appears. When run from source the notification comes from "Python"; a bundled `.app` has its own name. Consider a monochrome template icon for the menu bar. |
| `src/tapo_desktop/core/discovery/tdp.py` (`_windows_ipv4_interfaces`, `default_targets`) | LAN camera discovery lists local interfaces with `ctypes.windll.iphlpapi`. On other systems it falls back to `_fallback_ipv4_interfaces`, which uses the host name and assumes a /24 mask, so it can miss a network. | Add `_darwin_ipv4_interfaces()` using `getifaddrs` through `ctypes` (standard library, no new package), returning `(address, netmask)` pairs. Choose it in `default_targets` when `sys.platform == "darwin"`. Unit-test it with a fake table. Note: recent macOS versions ask for "Local Network" permission before an app may reach or broadcast to LAN devices (section 5). |
| `tools/build_windows.py` | PyInstaller one-folder `.exe`, `.ico` icon, `--add-binary "<ffmpeg>;."` (the `;` separator is Windows only), `.exe` selftest, portable `win64.zip`, Inno Setup. | New `tools/build_macos.py`. See section 5. |
| `tools/installer.iss` | Inno Setup installer: Start Menu and desktop shortcuts, optional start with Windows (registry `Run` key), in-place upgrade from the old app name. | Drag-and-drop `.dmg` (no installer). Start at login is optional: a LaunchAgent plist or a Login Item. The app itself has no autostart code. Skip unless the owner asks. |
| `tools/setup_dev.ps1`, `tools/run.ps1` | PowerShell: venv, deps, ffmpeg and Inno checks; tasks `verify-specs`, `test-tdd`, `test-soak`, `test-hardware`, `smoke`, `build-windows`, `audit-release`. | New `tools/setup_dev.sh` and `tools/run.sh` with the same task names (`set -euo pipefail`, `.venv/bin/python`, `export QT_QPA_PLATFORM=offscreen`). Do not edit the `.ps1` files. |
| `tools/packaged_kill_test.py` | Starts `release/TepoDesktop/TepoDesktop.exe` against a mock camera, hard-kills it, expects every `ffmpeg.exe` child gone within 200 ms. | Mac copy (`tools/packaged_kill_test_macos.py`): path to the `.app` binary, process name `ffmpeg`. Expect a looser bound than 200 ms (no kill-on-close). Record the measured time in the report. |
| `tools/audit_release.py` | Clean-room audit of a build folder. `SKIP_CONTENT` names `ffmpeg.exe`. One check reads an optional local file from a hard-coded Windows drive path. | Add `ffmpeg` to `SKIP_CONTENT`. Make the hard-coded path overridable by an env var, and keep the "file missing" case a pass. The audit must pass on the `.app` too. |
| `tools/diag_all_streams.py` and other `tools/diag_*.py` | Developer scripts against real cameras. `diag_all_streams.py` reads `os.environ["APPDATA"]` and matches `ffmpeg.exe`. | Leave them alone unless a Mac task needs one. Read a script before you run it (real-device rules, section 6). |
| `pyproject.toml` | The description says "Native Windows desktop client". | Leave. Add only the `keyring` line with the macOS marker. |

### 3.2 Tests that are Windows-only or will break on a Mac

The repository already marks some tests with `@pytest.mark.skipif(sys.platform != "win32", reason="...")`.
Use the same style for new work: `skipif(sys.platform != "darwin", ...)` for Mac-only tests and
`skipif(sys.platform == "darwin", ...)` for a Windows test that you must keep.

| Test | Status | What to do |
|---|---|---|
| `tests/unit/test_vault.py` | Skipped on non-Windows (`skipif`). It checks DPAPI blobs. | Keep it as is. Add `tests/unit/test_vault_macos.py` (skipped unless `darwin`) for the Keychain path, and a platform-neutral round trip test that uses a fake key store, so it runs everywhere. |
| `tests/phase2/test_account_sign_in.py` (line about the DPAPI vault) | Skipped on non-Windows. | Keep. Cover the same flow with the fake key store. |
| `tests/unit/test_media_job_object.py` | Skipped on non-Windows. | Keep. Add `tests/unit/test_media_process_group.py` (Mac and Linux) with the same cases: assign, terminate all, close, children die. |
| `tests/integration/test_media_supervisor.py` (uses `JobObject()` near line 204) | Not skipped. Predicted to fail on a Mac. | Add a skip on non-Windows for that test, plus a twin that uses the new class. |
| `tests/unit/test_media_ffmpeg.py` (`find_ffmpeg` tests create a file named `ffmpeg.exe`) | Predicted to fail on a Mac, because `find_ffmpeg` looks for `ffmpeg` there. | Make the helper create the platform's real name. Do not change what `find_ffmpeg` does. |
| `tests/phase10/test_rename_tepo.py`, `tests/phase2/test_account_ui.py` (`USERPROFILE`, `Pictures\Tepo Desktop`) | Probably pass: they set `USERPROFILE` themselves. | Run and see. |
| `tests/unit/test_services_config_store.py` (sets `APPDATA`) | Passes today. After the data-folder change, add Mac cases next to it. | Add, do not edit. |
| Tests that use the real vault: `tests/e2e/fakes.py`, `tests/phase2/test_lat_account.py`, `tests/phase2/test_lat_mobile_flow.py`, `tests/unit/test_kami_seam.py` | Fail on a Mac until the vault works there. | They should turn green by themselves after step 1 of section 4. If one does not, fix the vault, not the test. |
| `tests/conftest.py` (`require_loopback_http_stream`) | Skips when a Windows web filter (AdGuard) rewrites loopback HTTP. | Harmless on a Mac. |
| `tests/soak/*`, `tests/hardware/*` | Marked `soak` / `hardware`. | Not part of the fast suite. Do not run hardware tests without consent. |

## 4. Suggested order of work

Work on a branch such as `macos-port` from `main`. One small commit per step; tests first inside each step.

0. **Baseline.** Install (section 2), run the fast suite once with no code changes, and save the list of failures to `artifacts/macos-baseline.txt` (that folder is git-ignored; do not commit it). Compare it with section 3.2. Anything that fails and is not listed there is a surprise: write it down before you fix it.
1. **Vault** (first, because the app cannot store a password without it). Add the failing tests (fake key store round trip, wrong entropy rejected, corrupt blob raises `TapoError`, no plaintext in `vault.json`), then `core/auth/_keychain.py` and the `darwin` branch in `vault.py`.
2. **Data folder.** Failing tests for `default_data_dir` and the second copy, then the `darwin` branch in both. Windows tests stay unchanged.
3. **Process cleanup.** Failing tests for the process-group class, then the class, then pass `process_group=0` on `darwin` in `_decoder.py` and `downloader.py`, then `default_job()`. Then the orphan sweep.
4. **Decoder.** Resolve `"auto"` to `videotoolbox` on `darwin`. Add a command-line test (`build_ffmpeg_args`) and a fallback test.
5. **LAN discovery.** `getifaddrs` helper with a unit test using a fake interface table.
6. **UI checks on a Mac.** Run `python -m tapo_desktop --selftest`, then the app with a mock camera from `tests/fixtures` (see `tools/smoke_e2e.py` and `tools/smoke_mobile_flow.py`; they only talk to mocks). Check tray, notification, single instance, snapshot folder, full-screen switch. Fix only what is broken.
7. **Tools.** `tools/setup_dev.sh`, `tools/run.sh`, then `tools/build_macos.py`, then the Mac kill test.
8. **Build and test the `.app`** (section 5). Leave `README.md` and `AGENTS.md` as they are; each has only the one pointer line to this file.

If a platform seam grows past one small function, put it in `src/tapo_desktop/platform_mac/` (new package) and keep the existing modules as the only callers. Do not create a general "platform layer" that rewrites the Windows code.

Done means: fast suite green on the Mac (Windows-only tests skipped with a stated reason), fast suite still green on Windows (there is no CI: ask the owner to run it there), `specs_tool.py verify` passes, `--selftest` of the built `.app` exits 0, and `tools/audit_release.py` passes on the `.app`.

## 5. Build and packaging on macOS

Create `tools/build_macos.py` as a copy of the shape of `tools/build_windows.py`:

1. Icon: render the app icon with `ui/_theme.app_icon()` at 1024 px to a PNG, then `iconutil -c icns` from an `.iconset` folder.
2. `python -m PyInstaller --noconfirm --clean --windowed --name TepoDesktop --osx-bundle-identifier <reverse.dns.id> --icon app.icns --paths src ... tools/pyi_entry.py`, with the same `--exclude-module` list as the Windows script. `--windowed` gives `TepoDesktop.app`.
3. Bundle ffmpeg: `--add-binary "/path/to/ffmpeg:."` (the separator on macOS is `:`). Do not copy a Homebrew `ffmpeg` alone: it links to many `.dylib` files under `/opt/homebrew`, so it breaks on another Mac. Use a static `arm64` build, and check its licence (a GPL build brings GPL duties; `AGENTS.md` lists the missing licence file as an open item, so tell the owner which build you chose).
4. Info.plist keys (through a `.spec` file or PyInstaller `--osx-*` options): `CFBundleDisplayName`, `LSMinimumSystemVersion`, and `NSLocalNetworkUsageDescription` (text for the "Local Network" prompt). Without the last one, LAN discovery and camera access can fail silently on newer macOS.
5. `tools/audit_release.py dist/TepoDesktop.app` must pass.
6. Selftest with an empty data folder: `TAPO_DESKTOP_HOME="$(mktemp -d)" QT_QPA_PLATFORM=offscreen dist/TepoDesktop.app/Contents/MacOS/TepoDesktop --selftest` must exit 0. Never run `--selftest` against a real data folder.
7. `.dmg`: `hdiutil create -volname "Tepo Desktop" -srcfolder dist/TepoDesktop.app -ov -format UDZO dist/TepoDesktop-<version>-macos-arm64.dmg`. Name it with the `__version__` from `src/tapo_desktop/__init__.py`.

Signing is optional and needs the owner's Apple Developer account, so do not start it on your own:
- No signature: the app runs on the machine that built it. A downloaded copy carries a quarantine flag and Gatekeeper blocks it. The user opens it with right-click, Open, or runs `xattr -dr com.apple.quarantine /Applications/TepoDesktop.app`. Say this in the release notes. On Apple Silicon an ad-hoc signature is required for any native code; check `codesign -dv dist/TepoDesktop.app` and add `codesign --force --deep --sign - dist/TepoDesktop.app` if it is missing.
- Developer ID: `codesign --force --deep --options runtime --timestamp --sign "Developer ID Application: ..." TepoDesktop.app`, then `xcrun notarytool submit <dmg> --wait`, then `xcrun stapler staple <dmg>`. The bundled ffmpeg must be signed too. Keep certificates and the notarization password outside the repository.

## 6. Safety rules (short copy of `AGENTS.md` section 6; the file wins on any difference)

- **Camera lockout:** every failed local login counts against the camera. Never loop logins or try password variants. TPAP makes at most 2 attempts per login and the auth breaker blocks retries for 120 s after a wrong password. Keep that.
- **Real devices:** read-only or no-op actions only, and only with the owner's consent. Never move, toggle, format or reboot a real camera. Read a `tools/diag_*.py` script before you run it. Use the mock camera in `tests/fixtures` for everything else.
- **Personal data:** never commit or log camera IPs, names, Wi-Fi names, e-mails, ids, device ids, tokens or passwords. Use placeholders (`192.168.1.x`, "Home Camera A"). Before every push run
  `git grep -I -n -P "192\.168\.(?!1\.)\d|localAccessToken\x22:\s*\x22[0-9A-Fa-f]{8}"` and check every hit (the made-up `192.168.0.2` in unit tests is expected). Also search your new files for `@`, your user name and `/Users/`.
- **Clean room:** never commit APK files, decompiled sources, vendor assets or key files. Spec evidence stays at 2 short lines or less. `tools/audit_release.py` must pass for every build.
- **Files:** UTF-8 without BOM, LF line endings, `core.autocrlf=false`.
- **No push to `main` or `master`.** The host blocks it. Push a feature branch and open a pull request; the owner merges.
- Keep to what was asked. Preserve existing behaviour unless explicitly told to change it.

## 7. Kami Home key file on macOS

Kami sign-in needs the vendor's app key. This repository does not contain it and must never contain it; it does not
explain how to get it either. Without it the Kami sign-in window says "The Kami password key is missing" and names
the folder. The owner or user places it by hand:

```bash
mkdir -p ~/Library/Application\ Support/TapoDesktop
cp /path/to/kami_app_key.txt ~/Library/Application\ Support/TapoDesktop/kami_app_key.txt
chmod 600 ~/Library/Application\ Support/TapoDesktop/kami_app_key.txt
```

The file holds the key on one line. With `TAPO_DESKTOP_HOME` set, the file goes in that folder instead. The other
route is the environment variable `TAPO_KAMI_APP_KEY` (it wins over the file), which only reaches an app started
from the same shell:
`TAPO_KAMI_APP_KEY="$(cat /path/to/kami_app_key.txt)" /Applications/TepoDesktop.app/Contents/MacOS/TepoDesktop`.
Quit and start the app again after placing the file. Windows steps: `README.md`, section "Kami Home key file".

For agents: never print, log, commit or test with the real key, and never put it in a build. To check that a build
does not contain it, run `KAMI_APP_KEY_FILE=~/Library/Application\ Support/TapoDesktop/kami_app_key.txt
.venv/bin/python tools/audit_release.py release/<timestamp>/TepoDesktop.app` (it compares bytes and never prints
the value). Tests use the made-up key in `tests/fixtures/mock_kami_cloud.py`.
