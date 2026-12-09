# Security Policy

## Supported Versions

| Version | Platform | Support Status |
| :--- | :--- | :--- |
| `0.3.x` | macOS (Apple Silicon) & Windows (x64) | Supported (security updates) |
| `0.2.x` | macOS (Apple Silicon) & Windows (x64) | Supported (security updates) |
| `0.1.x` | Windows (x64) | Supported (security fixes for critical issues) |
| `< 0.1.0` | All | Unsupported |

## Reporting a Vulnerability

**Please do not report security vulnerabilities through public GitHub Issues, discussions, or pull requests.**

Report vulnerabilities privately through **GitHub Private Vulnerability Reporting (Security Advisories)**:

- **Repository Advisories:** [https://github.com/drak905/Tepo-Camera-Desktop/security/advisories/new](https://github.com/drak905/Tepo-Camera-Desktop/security/advisories/new)

Please include:
1. Affected version, platform (Windows / macOS), and camera/protocol path (LAN HTTPS, TPAP, `:8800`, RTSP, cloud relay, Kami, or iMou).
2. Clear reproduction steps or a minimal proof of concept.
3. Impact assessment and any suggested remediation.

### Triage & Disclosure SLA
- **Initial acknowledgment:** Within **72 hours** of report receipt.
- **Triage & fix coordination:** We will evaluate severity, confirm reproduction without touching live third-party accounts or hardware, and coordinate a fix and release advisory before public disclosure.

## Security Architecture & Local-First Design

Tepo Desktop is a local-first desktop application:

- **Zero Telemetry:** The application collects no analytics, crash telemetry, or tracking data. Network traffic goes only to your cameras and the vendor services you explicitly sign in to.
- **OS-Native Credential Storage:** Passwords, local access tokens, session secrets, and vendor keys (including `kami_app_key`) are stored encrypted in `vault.json` protected by **Windows DPAPI** (`CryptProtectData`) on Windows or **AES-GCM under a Login Keychain master key** on macOS, with per-entry identity binding to detect ciphertext swapping (`VaultIntegrityError`).
- **Cloud TLS Verification:** Connections to TP-Link Cloud enforce `ssl.CERT_REQUIRED` and hostname verification (`check_hostname = True`) anchored to TP-Link's root CAs.
- **LAN TOFU Certificate Pinning:** Local camera HTTPS (`:443`) certificates are pinned by SHA-256 DER fingerprint on first connection (`pins.json`). Certificate changes raise `CertificateMismatchError`, display both expected and observed SHA-256 fingerprints with a MitM warning, and never overwrite pins without explicit user confirmation.
- **Frozen Binary Execution Hardening:** Frozen release builds resolve the bundled FFmpeg binary exclusively (`sys._MEIPASS` / executable directory) and ignore `TAPO_FFMPEG` and `PATH` unless explicitly overridden via `--allow-custom-ffmpeg`. Subprocesses always run with `shell=False`, and RTSP credentials are scrubbed from logs and captured stderr.
- **Lockout & DoS Protections:** Failed logins respect persistent lockout timers (such as Kami's 120-second `kami_blocked_until` guard) and cap HTTP/SOAP response sizes.

## Verifying Official Releases

Official releases are built in GitHub Actions from hash-pinned dependencies with cryptographic build provenance attestations. Signed and notarized macOS releases pass Apple Gatekeeper directly without requiring `xattr` overrides.

### 1. Verify Build Provenance Attestation (macOS & Windows)
Install the [GitHub CLI](https://cli.github.com/) (`gh`) and run:

```bash
gh attestation verify TepoDesktop-<version>-macos-arm64.dmg --owner drak905
gh attestation verify TepoDesktop-<version>-setup.exe --owner drak905
gh attestation verify TepoDesktop-<version>-win64.zip --owner drak905
```

### 2. Verify SHA-256 Checksums
Download `SHA256SUMS.txt` from the GitHub Release assets:

- **macOS:**
  ```bash
  shasum -a 256 -c SHA256SUMS.txt --ignore-missing
  ```
- **Windows (PowerShell):**
  ```powershell
  Get-FileHash .\TepoDesktop-<version>-setup.exe -Algorithm SHA256
  Get-Content .\SHA256SUMS.txt
  ```
