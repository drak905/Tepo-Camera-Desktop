# Tepo Camera Desktop — Agent CLI Security Hardening & TDD Execution Plan

**Target Repository:** `https://github.com/drak905/Tepo-Camera-Desktop`  
**Target Package:** `tapo-desktop` (`v0.2.0+`, Python `>= 3.12`, PyQt6, PyInstaller)  
**Objective:** Harden `Tepo-Camera-Desktop` for safe public distribution to individual end-users via a 3-step roadmap (CI/CD + Provenance, Code Signing/Notarization, Application Hardening) enforced by a strict Test-Driven Development (TDD) security verification suite.

> **Note on Repository Placement:** This document is an executable Agent CLI master plan. Once Step 3.4 completes, generate the public-facing GitHub vulnerability disclosure policy as the repository root `SECURITY.md` and archive this execution plan under `docs/security_hardening_plan.md` before tagging the next release.

---

## Agent CLI Execution Rules & Safety Guardrails

1. **Critical One-Way Delegation Guardrail:** Only Antigravity may delegate tasks to other Agent CLIs or subagents. Other Agent CLIs (`codex`, `claude`, `opencode`, `cursor`, `kiro`, etc.) **MUST NEVER** spawn, delegate, dispatch, or retry tasks to Antigravity (`--agent antigravity`).
2. **Parallel Subagent Execution:** Independent workstreams (Step 1 CI workflow, Step 3.1 FFmpeg hardening, Step 3.2 Kami vault migration, Step 3.3 TOFU UX) may be executed concurrently by isolated subagents on separate branches/worktrees, then merged after passing all TDD gates.
3. **Strict TDD Rule:** Write failing security tests (`RED`) **before** modifying production code. Do not mark any task complete until `pytest`, `bandit`, `pip-audit`, and workflow validation pass (`GREEN`).
4. **5-Hour Quota Handoff Protocol:** Maintain a live `HANDOFF_STATE.md` at the repo root during execution. Before exiting or hitting quota, record: current git branch/commit, completed vs. pending checklist items, failed approaches not to repeat, verified secret/env status (names only—never values), and a copy-pasteable pickup prompt reinforcing the one-way Antigravity guardrail.

---

## Phase 0: Environment Audit & Prerequisite Provisioning

Before making any code changes, run an automated environment audit and install missing developer/security tools:

```bash
#!/usr/bin/env bash
set -euo pipefail

echo "=== [Phase 0] Environment Audit ==="
python3 --version
git --version
command -v gh >/dev/null && gh --version || echo "MISSING: gh (GitHub CLI)"

# Create or activate virtual environment
if [ ! -d ".venv" ]; then
  python3 -m venv .venv
fi
source .venv/bin/activate

# Install project + dev + security tooling
python -m pip install --upgrade pip
pip install -e ".[dev]"
pip install pytest pytest-cov bandit pip-audit pyyaml pip-tools

# Verify baseline test suite before making changes
pytest -q
```

**Verification Gate:** Python `>= 3.12`, `pytest`, `bandit`, `pip-audit`, and `pyyaml` are installed and baseline tests pass.

---

## Part 1: 3-Step Pre-Distribution Security Hardening Roadmap

### Step 1: Automated CI/CD Release Pipeline & Build Provenance

**Goal:** Eliminate manual local builds by compiling Windows and macOS binaries directly in GitHub Actions with reproducible dependencies and cryptographic provenance attestations.

#### 1.1 Reproducible Dependency Locking
1. Generate a hash-pinned lockfile from `pyproject.toml` (`PyQt6>=6.7`, `cryptography>=42`, `keyring>=24` on macOS):
   - Use `pip-compile --generate-hashes --output-file=requirements-lock.txt pyproject.toml` (or per-OS lockfiles `requirements-win64.lock` and `requirements-macos-arm64.lock` due to platform-specific `keyring` and Qt wheels).
2. Commit lockfiles to git and update CI build steps to install strictly via `pip install --require-hashes -r <lockfile>`.

#### 1.2 Create `.github/workflows/release.yml`
Create a dedicated release workflow alongside the existing `.github/workflows/pages.yml`:
1. **Triggers:** `push.tags: ["v*.*.*"]` and `workflow_dispatch` (with `dry_run` boolean input for PR/branch testing).
2. **Least-Privilege Permissions:** Set top-level `permissions: read-all` (or `{}`), and grant elevated permissions **only** on the release/attestation jobs:
   - `contents: write` (upload GitHub Release assets)
   - `id-token: write` (OIDC token for Sigstore/Attestation)
   - `attestations: write` (GitHub Artifact Attestations)
3. **Pin All Actions by Full Commit SHA:** Every `uses:` entry (`actions/checkout`, `actions/setup-python`, `actions/upload-artifact`, `actions/attest-build-provenance`, `softprops/action-gh-release`) **must** reference an immutable 40-character commit SHA with a trailing version comment (e.g., `# v4.2.2`).
4. **Build Matrix:**
   - `windows-latest`: Build `TepoDesktop-<version>-setup.exe` and `TepoDesktop-<version>-win64.zip` via PyInstaller.
   - `macos-14` (Apple Silicon): Bundle static FFmpeg, build `TepoDesktop.app`, and package `TepoDesktop-<version>-macos-arm64.dmg`.
5. **Checksums & Provenance Attestations:**
   - Generate `SHA256SUMS.txt` across all release artifacts.
   - Run `actions/attest-build-provenance` on every `.exe`, `.zip`, and `.dmg` artifact so end-users can verify provenance with `gh attestation verify <file> --owner drak905`.

---

### Step 2: Binary Code Signing & Notarization (macOS & Windows)

**Goal:** Remove OS security warnings (macOS Gatekeeper / Windows SmartScreen) and eliminate the need to instruct users to run `xattr -dr com.apple.quarantine`.

#### 2.1 macOS Code Signing & Notarization (`macos-14` job)
1. **Required GitHub Actions Secrets (configured in `release` environment):**
   - `MACOS_CERT_P12_BASE64`: Base64-encoded Developer ID Application `.p12` certificate.
   - `MACOS_CERT_PASSWORD`: Password for `.p12`.
   - `APPLE_ID`: Apple Developer account email.
   - `APPLE_TEAM_ID`: 10-character Apple Team ID.
   - `APPLE_APP_SPECIFIC_PASSWORD`: App-specific password for `notarytool`.
2. **Entitlements File (`packaging/macos/entitlements.plist`):**
   - Create a minimal hardened-runtime entitlements plist (only what PyInstaller + Python + VideoToolbox + Local Network require; never enable unnecessary entitlements like `com.apple.security.cs.disable-executable-page-protection` unless strictly required and documented).
3. **CI Signing & Notarization Sequence (guarded by `if: env.MACOS_CERT_P12_BASE64 != ''`):**
   - Create a temporary isolated keychain (`security create-keychain`), import `.p12`, and set key partition list (`apple-tool:,apple:,codesign:`).
   - Sign bundled FFmpeg binary and all `.dylib`/`.so` inside `TepoDesktop.app` first, then sign `TepoDesktop.app` with `--options runtime --timestamp --entitlements packaging/macos/entitlements.plist`.
   - Package `.dmg`, sign `.dmg`, submit via `xcrun notarytool submit ... --wait`, and staple ticket via `xcrun stapler staple`.
   - Verify with `codesign --verify --deep --strict` and `spctl --assess --type open --context context:primary-signature`.
   - Always delete the temporary keychain in an `if: always()` cleanup step.
4. **Release Notes Update:** Once notarization is active, remove the `xattr -dr com.apple.quarantine` workaround from release notes and README.

#### 2.2 Windows Authenticode Signing (`windows-latest` job)
1. **Option A (Recommended for OSS — Zero Cost):** Register `drak905/Tepo-Camera-Desktop` with **SignPath Foundation** and trigger signing via the official SignPath GitHub Action on tag builds (strictly scoped to `release` branch/tags with artifact hash verification).
2. **Option B (Direct Certificate / Trusted Signing):** Use Azure Trusted Signing or a hardware/cloud-backed certificate via `signtool.exe sign /fd SHA256 /tr http://timestamp.digicert.com /td SHA256` on both `TepoDesktop.exe` and `TepoDesktop-<version>-setup.exe`.
3. **Graceful Fork/Dry-Run Fallback:** If signing secrets are not present (e.g., PRs or forks), skip signing and append `-unsigned` to artifact filenames so unsigned test builds can never be mistaken for official releases.

---

### Step 3: Application-Level Hardening & Public Security Disclosure

**Goal:** Close operational attack surfaces identified in the codebase audit before wider user adoption.

#### 3.1 Lock `find_ffmpeg()` Resolution Order in Frozen Releases
- **Target File:** `src/tapo_desktop/core/media_engine/ffmpeg.py`
- **Problem:** `find_ffmpeg()` currently checks `TAPO_FFMPEG` before `sys._MEIPASS`, allowing environment variable hijacking on end-user machines.
- **Implementation:**
  1. Detect frozen release builds via `getattr(sys, "frozen", False)`.
  2. When frozen (`True`): resolve bundled FFmpeg in `sys._MEIPASS` and `os.path.dirname(sys.executable)` **first**. Ignore `TAPO_FFMPEG` and `shutil.which("ffmpeg")` unless the user explicitly passes a CLI flag (`--allow-custom-ffmpeg`) or `allow_env_override=True` in dev/test mode.
  3. Validate the resolved binary path is a regular file (not a directory or broken symlink) and refuse relative paths in `TAPO_FFMPEG`.
  4. Audit `build_ffmpeg_args()` in `ffmpeg.py` and `_decoder.py` to confirm RTSP credentials are redacted from all logs/exceptions; where FFmpeg supports stdin/header or local proxy transport, document or migrate RTSP credential passing to reduce exposure in OS process listings (`ps`).

#### 3.2 Encrypt `kami_app_key` Inside `CredentialVault`
- **Target Files:** `src/tapo_desktop/core/kami/app_key.py`, `src/tapo_desktop/core/auth/vault.py`, `src/tapo_desktop/services/kami_account.py`, UI settings dialog.
- **Problem:** `kami_app_key.txt` is stored in plaintext on disk; non-technical Windows users rarely configure strict NTFS ACLs.
- **Implementation:**
  1. Add a dedicated vault entry (`camera_id="kami"`, `kind="app_key"`) in `CredentialVault` (protected by Windows DPAPI / macOS Keychain AES-GCM).
  2. Update `app_key.py` resolution order: (a) `CredentialVault` encrypted entry → (b) `TAPO_KAMI_APP_KEY` env var (dev override) → (c) legacy `kami_app_key.txt`.
  3. On loading from legacy `kami_app_key.txt`, offer automatic migration into `CredentialVault` and secure deletion/warning for the plaintext file. On POSIX, warn if `kami_app_key.txt` has group/other read bits (`mode & 0o077 != 0`).
  4. Never write `kami_app_key` to `config.json`, stdout, stderr, or exception tracebacks.

#### 3.3 Harden LAN TOFU Certificate Pinning UX
- **Target Files:** `src/tapo_desktop/core/control_client/transport.py`, UI error/camera dialog.
- **Problem:** `HttpsTransport` uses `CERT_NONE` + TOFU (`pins.json`), which is vulnerable to first-connection MitM on shared LANs and risky if users blindly dismiss `CertificateMismatchError`.
- **Implementation:**
  1. Ensure `CertificateMismatchError` carries structured attributes: `host`, `expected_sha256`, and `observed_sha256`.
  2. Display both formatted SHA-256 fingerprints in the UI mismatch dialog with a clear warning about potential network interception or camera factory reset.
  3. Require explicit user confirmation (never auto-overwrite `pins.json`) to re-pin a changed certificate, and log the re-pin event (fingerprints only, no secrets).

#### 3.4 Publish Public GitHub Security Policy
- Create the public-facing `SECURITY.md` at the repository root containing:
  1. **Supported Versions Table** (`0.2.x` macOS, `0.1.x` Windows, etc.).
  2. **Private Vulnerability Reporting:** Direct reporters to **GitHub Private Vulnerability Reporting (Security Advisories)** rather than public Issues, with expected triage SLA (e.g., 72 hours).
  3. **Security Architecture & Local-First Statement:** Explicitly document that credentials stay local (Windows DPAPI / macOS Keychain), zero telemetry is collected, and provide the `gh attestation verify` + SHA-256 verification commands for downloaded releases.

---

## Part 2: Test-Driven Development (TDD) Security Verification Plan

Follow **Red → Green → Refactor** for every change. All security tests live under `tests/security/` and must run in CI on every push and pull request.

### Security Test Suite Matrix (`tests/security/`)

| Test File | Security Control Verified | Required Test Cases (Write Failing Tests First) |
| :--- | :--- | :--- |
| `tests/security/test_ffmpeg_resolution.py` | Binary hijack prevention & safe subprocess execution | 1. Frozen mode (`sys.frozen = True`, mocked `sys._MEIPASS`) ignores `TAPO_FFMPEG` and `PATH`, returning bundled binary.<br>2. Relative path in `TAPO_FFMPEG` is rejected.<br>3. `build_ffmpeg_args()` returns `list[str]` (never shell string); `_decoder.py` invokes `subprocess.Popen` with `shell=False`.<br>4. `redact_url()` strips `user:pass` from RTSP URLs in logs and `stderr` capture.<br>5. `AudioListener` rejects non-`127.0.0.1` peer addresses. |
| `tests/security/test_credential_vault.py` | OS-native secret storage, anti-swap, Kami key encryption | 1. Round-trip encrypt/decrypt via `CredentialVault` (with mocked DPAPI/Keychain backend on cross-OS CI).<br>2. Swapping ciphertext blob between two `camera_id` or `kind` records raises integrity/anti-swap error.<br>3. `kami_app_key` stored in vault takes precedence over plaintext file; `config.json` never contains raw key or password.<br>4. POSIX permission check flags world-readable `kami_app_key.txt` (`0o644`) and accepts `0o600`. |
| `tests/security/test_tls_and_tofu.py` | Cloud TLS trust & LAN TOFU pinning integrity | 1. First LAN HTTPS connection records exact DER SHA-256 in `pins.json`.<br>2. Subsequent connection with a different certificate raises `CertificateMismatchError` containing both `expected_sha256` and `observed_sha256`, and does **not** overwrite `pins.json`.<br>3. TP-Link Cloud SSL context (`core/cloud/_trust.py`) keeps `verify_mode == ssl.CERT_REQUIRED` and `check_hostname is True`, rejecting arbitrary self-signed certificates. |
| `tests/security/test_kami_hardening.py` | Lockout enforcement, DoS body cap & zero secret leakage | 1. Failed Kami sign-in sets `kami_blocked_until` (120s) persisted across service re-instantiation; retries during lockout are blocked without network calls.<br>2. `restore_session` uses stored token only and never persists raw Kami password.<br>3. Response body exceeding `_MAX_BODY` (4 MB) is rejected cleanly.<br>4. Log capture (`caplog`) during failed login and HTTP error contains zero occurrences of password, password hash, query string, or `kami_app_key`. |
| `tests/security/test_release_workflow.py` | CI/CD supply-chain & signing workflow integrity | 1. Parse `.github/workflows/release.yml` with `pyyaml`.<br>2. Assert every `uses:` action is pinned to a 40-char hex SHA.<br>3. Assert `actions/attest-build-provenance` step exists.<br>4. Assert `SHA256SUMS.txt` generation step exists.<br>5. Assert macOS keychain cleanup runs with `if: always()`.<br>6. Assert unsigned dry-run builds cannot publish under official release asset names. |

### Automated Security Quality Gates

Run all four gates locally and in `.github/workflows/security-ci.yml` on every PR and push to `main`:

```bash
# Gate 1: Security TDD unit & integration tests (must be 100% green)
pytest tests/security -v --tb=short

# Gate 2: Full regression test suite
pytest -q

# Gate 3: Static Application Security Testing (SAST) — 0 Medium/High issues
bandit -r src/tapo_desktop -ll

# Gate 4: Dependency vulnerability audit — 0 unpatched High/Critical CVEs
pip-audit -r requirements-lock.txt
```

### Verification & Definition of Done (Checklist)

- [x] Phase 0 environment audit passes cleanly.
- [x] `requirements-lock.txt` (or per-OS hash-pinned lockfiles) generated and committed.
- [x] `.github/workflows/release.yml` created with SHA-pinned actions, matrix builds, `SHA256SUMS.txt`, and `actions/attest-build-provenance`.
- [x] macOS signing/notarization (`entitlements.plist` + `notarytool` + `stapler`) and Windows signing (SignPath / `signtool`) wired with safe unsigned fallback for forks/PRs.
- [x] `find_ffmpeg()` locks bundled binary priority in frozen builds.
- [x] `kami_app_key` supported inside `CredentialVault` with legacy migration & permission checks.
- [x] `CertificateMismatchError` exposes both SHA-256 fingerprints and requires explicit UI confirmation before re-pinning.
- [x] Public-facing `SECURITY.md` published at repo root; this execution plan moved to `docs/security_hardening_plan.md`.
- [x] All 4 Automated Security Quality Gates (`pytest tests/security`, full `pytest`, `bandit -ll`, `pip-audit`) pass with zero errors.
- [x] `HANDOFF_STATE.md` updated (or removed upon full completion and merge).
