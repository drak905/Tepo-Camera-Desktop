"""Security tests for Kami account lockout, token-only restore, DoS body cap, and zero secret leakage."""
from __future__ import annotations

import logging
import os
import secrets
from http.server import BaseHTTPRequestHandler, HTTPServer
import threading

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import pytest
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from tapo_desktop.core.auth import vault as vault_mod
from tapo_desktop.core.auth.vault import CredentialVault
from tapo_desktop.core.errors import TapoError
from tapo_desktop.core.kami.client import _MAX_BODY, KamiClient
from tapo_desktop.core.kami.dtos import KamiProtocolError, KamiServerError
from tapo_desktop.core.kami.signing import password_hash
from tapo_desktop.models import KAMI_ACCOUNT_VAULT_ID, CredentialKind
from tapo_desktop.services.config_store import ConfigStore
from tapo_desktop.services.controller import AppController
from tapo_desktop.services.kami_account import KamiAccountManager
from tests.fixtures.mock_kami_cloud import MOCK_APP_KEY, MockKamiCloud

pytestmark = pytest.mark.unit


@pytest.fixture(autouse=True)
def mock_vault_backend(monkeypatch):
    master = bytes(range(32))

    def fake_protect(data: bytes, entropy: bytes | None = None) -> bytes:
        nonce = secrets.token_bytes(12)
        return b"\x01" + nonce + AESGCM(master).encrypt(nonce, bytes(data), entropy)

    def fake_unprotect(blob: bytes, entropy: bytes | None = None) -> bytes:
        if len(blob) < 1 + 12 + 16 or blob[:1] != b"\x01":
            raise TapoError("corrupt vault blob")
        try:
            return AESGCM(master).decrypt(blob[1:13], blob[13:], entropy)
        except InvalidTag as exc:
            raise TapoError("invalid vault blob") from exc

    monkeypatch.setattr(vault_mod, "dpapi_protect", fake_protect)
    monkeypatch.setattr(vault_mod, "dpapi_unprotect", fake_unprotect)


def test_failed_login_persists_120s_lockout_across_reinstantiation(tmp_path, qtbot):
    mock = MockKamiCloud().start()
    mock.add_account("owner@example.com", "CorrectPw!1")
    try:
        t = [1_000_000.0]
        clock = lambda: t[0]  # noqa: E731
        store = ConfigStore(tmp_path / "config.json")
        vault = CredentialVault(tmp_path / "vault.json")
        ctrl = AppController(store, vault)
        factory = lambda r, c: KamiClient(r, c, app_key=MOCK_APP_KEY, base_url=mock.url, timeout=5.0)  # noqa: E731

        try:
            mgr1 = KamiAccountManager(ctrl, vault, store, client_factory=factory, clock=clock)
            mgr1.sign_in("owner@example.com", "WrongPw!9", "DE")
            assert mgr1.wait_idle(5000)
            qtbot.wait(20)
            assert mock.login_count == 1
            assert mgr1.blocked_until() == pytest.approx(t[0] + 120.0)

            # Re-instantiate manager with same ConfigStore -> lockout persists, no network calls
            t[0] += 30.0
            mgr2 = KamiAccountManager(ctrl, vault, store, client_factory=factory, clock=clock)
            assert mgr2.blocked_until() == pytest.approx(1_000_120.0)
            failed_msgs: list[str] = []
            mgr2.sign_in_failed.connect(failed_msgs.append)
            mgr2.sign_in("owner@example.com", "CorrectPw!1", "DE")
            assert mgr2.wait_idle(5000)
            qtbot.wait(20)
            assert mock.login_count == 1  # zero new network calls during lockout
            assert failed_msgs and "90" in failed_msgs[0]
        finally:
            ctrl.stop_all()
    finally:
        mock.stop()


def test_restore_session_uses_token_only_and_never_persists_raw_password(tmp_path, qtbot):
    mock = MockKamiCloud().start()
    raw_pw = "UltraSecretKamiPw#42"
    mock.add_account("owner@example.com", raw_pw)
    try:
        store = ConfigStore(tmp_path / "config.json")
        vault = CredentialVault(tmp_path / "vault.json")
        ctrl = AppController(store, vault)
        factory = lambda r, c: KamiClient(r, c, app_key=MOCK_APP_KEY, base_url=mock.url, timeout=5.0)  # noqa: E731

        try:
            mgr1 = KamiAccountManager(ctrl, vault, store, client_factory=factory)
            mgr1.sign_in("owner@example.com", raw_pw, "DE")
            assert mgr1.wait_idle(5000)
            qtbot.wait(20)
            assert mgr1.is_signed_in()
            assert mock.login_count == 1

            # Neither vault.json nor config.json contains the raw password or password_hash
            pw_hash = password_hash(raw_pw, MOCK_APP_KEY)
            for p in (store.path, tmp_path / "vault.json"):
                text = p.read_text(encoding="utf-8")
                assert raw_pw not in text
                assert pw_hash not in text

            # Restore on a new manager must not call /v4/users/login (uses stored token only)
            mgr2 = KamiAccountManager(ctrl, vault, store, client_factory=factory)
            mgr2.restore_session()
            assert mgr2.wait_idle(5000)
            qtbot.wait(20)
            assert mgr2.is_signed_in()
            assert mock.login_count == 1
            assert vault.get(KAMI_ACCOUNT_VAULT_ID, CredentialKind.KAMI_ACCOUNT) is not None
        finally:
            ctrl.stop_all()
    finally:
        mock.stop()


def test_response_body_exceeding_max_body_is_rejected_cleanly():
    class BigHandler(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            payload = b'{"code":20000,"data":"' + (b"x" * (_MAX_BODY + 64)) + b'"}'
            self.send_response(200)
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def log_message(self, *_args):
            pass

    srv = HTTPServer(("127.0.0.1", 0), BigHandler)
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    try:
        client = KamiClient("eu", "DE", app_key=MOCK_APP_KEY, base_url=f"http://127.0.0.1:{srv.server_port}", timeout=5.0)
        with pytest.raises(KamiProtocolError, match="large"):
            client.login("owner@example.com", "any-pw")
    finally:
        srv.shutdown()
        srv.server_close()
        th.join(2)


def test_logs_contain_zero_secrets_during_failed_login_and_http_errors(caplog):
    raw_pw = "MyTopSecretPassword!77"
    app_key = "MyTopSecretVendorKey!88"
    pw_hmac = password_hash(raw_pw, app_key)

    mock = MockKamiCloud().start()
    mock.add_account("owner@example.com", "DifferentPw")
    caplog.set_level(logging.DEBUG)
    try:
        client = KamiClient("eu", "DE", app_key=app_key, base_url=mock.url, timeout=5.0)
        # 1. Wrong password -> KamiAuthError
        with pytest.raises(Exception):
            client.login("owner@example.com", raw_pw)

        # 2. HTTP 500 -> KamiServerError
        mock.http_status["/v4/users/login"] = 500
        with pytest.raises(KamiServerError):
            client.login("owner@example.com", raw_pw)
        mock.http_status.clear()
    finally:
        mock.stop()

    # 3. Connection error -> KamiConnectionError (server stopped)
    with pytest.raises(Exception):
        client.login("owner@example.com", raw_pw)

    logs = caplog.text
    for forbidden in (raw_pw, pw_hmac, app_key, "password=", "hmac=", "/v4/users/login?"):
        assert forbidden not in logs, f"Secret/query fragment leaked in logs: {forbidden!r}"
