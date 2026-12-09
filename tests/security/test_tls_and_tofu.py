"""Security tests for TP-Link Cloud TLS trust and LAN TOFU certificate pinning UX."""
from __future__ import annotations

import datetime
import hashlib
import http.client
import ipaddress
import logging
import os
import pathlib
import ssl
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from PyQt6.QtWidgets import QCheckBox, QLabel, QPushButton

from tapo_desktop.core.cloud.client import make_ssl_context
from tapo_desktop.core.control_client.transport import HttpsTransport, PinStore
from tapo_desktop.core.errors import CertificateMismatchError

pytestmark = pytest.mark.unit


def _write_self_signed_cert(directory: pathlib.Path, name: str, cn: str = "127.0.0.1") -> tuple[pathlib.Path, pathlib.Path, str]:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = datetime.datetime.now(datetime.timezone.utc)
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=7))
        .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.IPv4Address("127.0.0.1"))]), critical=False)
        .sign(key, hashes.SHA256())
    )
    cert_path = directory / f"{name}.crt"
    key_path = directory / f"{name}.key"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        )
    )
    der = cert.public_bytes(serialization.Encoding.DER)
    return cert_path, key_path, hashlib.sha256(der).hexdigest().lower()


def _start_tls_server(cert_path: pathlib.Path, key_path: pathlib.Path) -> tuple[HTTPServer, threading.Thread, int]:
    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):  # noqa: N802
            length = int(self.headers.get("Content-Length", "0"))
            _ = self.rfile.read(length)
            body = b'{"error_code": 0}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_args):
            pass

    srv = HTTPServer(("127.0.0.1", 0), Handler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    return srv, th, int(srv.server_port)


def test_tofu_first_connection_records_exact_sha256_and_mismatch_preserves_pin(tmp_path):
    c1, k1, fp1 = _write_self_signed_cert(tmp_path, "cam1")
    c2, k2, fp2 = _write_self_signed_cert(tmp_path, "cam2")
    assert fp1 != fp2

    pins_file = tmp_path / "pins.json"
    srv1, th1, port = _start_tls_server(c1, k1)
    try:
        pins = PinStore(pins_file)
        transport = HttpsTransport("127.0.0.1", port, pin_store=pins, timeout=3.0)
        status, _hdrs, text = transport.post("/", "{}", {})
        transport.close()
        assert status == 200 and '"error_code": 0' in text
        assert PinStore(pins_file).get("127.0.0.1", port) == fp1
    finally:
        srv1.shutdown()
        srv1.server_close()
        th1.join(2)

    # Rotate cert on a fresh TLS server (same port or simulate rotated cert on recorded port)
    srv2, th2, port2 = _start_tls_server(c2, k2)
    try:
        pins2 = PinStore(pins_file)
        pins2.set("127.0.0.1", port2, fp1)
        transport2 = HttpsTransport("127.0.0.1", port2, pin_store=pins2, timeout=3.0)
        with pytest.raises(CertificateMismatchError) as exc_info:
            transport2.post("/", "{}", {})
        transport2.close()

        err = exc_info.value
        assert err.host == "127.0.0.1"
        assert err.port == port2
        assert err.expected_sha256 == fp1
        assert err.observed_sha256 == fp2
        assert err.expected == fp1
        assert err.actual == fp2
        # Must NEVER silently overwrite pins.json
        assert PinStore(pins_file).get("127.0.0.1", port2) == fp1
    finally:
        srv2.shutdown()
        srv2.server_close()
        th2.join(2)


def test_certificate_mismatch_dialog_requires_explicit_confirmation_and_logs_repin(tmp_path, qtbot, caplog):
    from tapo_desktop.core.control_client.transport import format_sha256_fingerprint
    from tapo_desktop.ui.cert_mismatch_dialog import CertificateMismatchDialog

    fp1 = "a1" * 32
    fp2 = "b2" * 32
    pins_file = tmp_path / "pins.json"
    pins = PinStore(pins_file)
    pins.set("192.168.1.50", 443, fp1)

    dlg = CertificateMismatchDialog("Front Door", "192.168.1.50", 443, fp1, fp2)
    qtbot.addWidget(dlg)

    expected_lbl = dlg.findChild(QLabel, "expectedFingerprintLabel")
    observed_lbl = dlg.findChild(QLabel, "observedFingerprintLabel")
    warning_lbl = dlg.findChild(QLabel, "warningLabel")
    confirm_chk = dlg.findChild(QCheckBox, "confirmRepinCheck")
    trust_btn = dlg.findChild(QPushButton, "trustNewButton")
    cancel_btn = dlg.findChild(QPushButton, "cancelButton")

    assert expected_lbl is not None and format_sha256_fingerprint(fp1) in expected_lbl.text()
    assert observed_lbl is not None and format_sha256_fingerprint(fp2) in observed_lbl.text()
    assert warning_lbl is not None
    warn_lower = warning_lbl.text().lower()
    assert ("intercept" in warn_lower or "man-in-the-middle" in warn_lower) and "factory reset" in warn_lower

    assert confirm_chk is not None and not confirm_chk.isChecked()
    assert trust_btn is not None and not trust_btn.isEnabled()
    assert cancel_btn is not None and cancel_btn.isDefault()
    assert dlg.confirmed() is False

    # Reject leaves pins.json unchanged
    dlg.reject()
    assert PinStore(pins_file).get("192.168.1.50", 443) == fp1

    # Explicit confirmation enables trust button and logs re-pin event (fingerprints only)
    confirm_chk.setChecked(True)
    assert trust_btn.isEnabled()
    assert dlg.confirmed() is True

    caplog.set_level(logging.WARNING)
    pins.repin("192.168.1.50", 443, fp2)
    assert PinStore(pins_file).get("192.168.1.50", 443) == fp2
    assert fp1 in caplog.text and fp2 in caplog.text and "192.168.1.50:443" in caplog.text


def test_tplink_cloud_ssl_context_requires_cert_and_hostname_and_rejects_self_signed(tmp_path):
    ctx = make_ssl_context()
    assert ctx.verify_mode == ssl.CERT_REQUIRED
    assert ctx.check_hostname is True

    cert_path, key_path, _fp = _write_self_signed_cert(tmp_path, "untrusted")
    srv, th, port = _start_tls_server(cert_path, key_path)
    try:
        conn = http.client.HTTPSConnection("127.0.0.1", port, context=ctx, timeout=3.0)
        with pytest.raises(ssl.SSLCertVerificationError):
            conn.request("POST", "/", body=b"{}")
        conn.close()
    finally:
        srv.shutdown()
        srv.server_close()
        th.join(2)


def test_controller_and_main_window_repin_flow_requires_explicit_confirmation(tmp_path, qtbot, monkeypatch):
    from PyQt6.QtWidgets import QDialog

    from tapo_desktop.models import CameraConfig
    from tapo_desktop.services.config_store import ConfigStore
    from tapo_desktop.services.controller import AppController
    from tapo_desktop.ui import cert_mismatch_dialog
    from tapo_desktop.ui.main_window import MainWindow
    from tests.e2e.fakes import FakeVault

    fp1 = "11" * 32
    fp2 = "22" * 32
    store = ConfigStore(tmp_path / "config.json")
    cam = CameraConfig(id="cam-tofu-1", name="Porch", host="192.168.1.77", https_port=443)
    store.save([cam])

    class MismatchService:
        def connect(self):
            if PinStore(tmp_path / "pins.json").get("192.168.1.77", 443) != fp2:
                raise CertificateMismatchError("192.168.1.77", fp1, fp2, port=443)

        def start_events(self, _cb):
            pass

        def get_status(self):
            return {}

        def get_presets(self):
            return []

        def recordings_for_day(self, _day):
            return []

        def start_stream(self, *_args):
            pass

        def stop_stream(self):
            pass

        def stop_events(self):
            pass

        def close(self):
            pass

    ctrl = AppController(store, FakeVault(), service_factory=lambda _cfg: MismatchService())
    pins = ctrl._ensure_pin_store()
    pins.set("192.168.1.77", 443, fp1)

    decision = {"accept": False}

    class StubMismatchDialog:
        def __init__(self, camera_name, host, port, expected, observed, parent=None):
            self._accept = decision["accept"]

        def exec(self):
            return QDialog.DialogCode.Accepted if self._accept else QDialog.DialogCode.Rejected

        def confirmed(self):
            return self._accept

        def deleteLater(self):
            pass

    monkeypatch.setattr(cert_mismatch_dialog, "CertificateMismatchDialog", StubMismatchDialog)

    win = MainWindow(ctrl, tray_enabled=False)
    qtbot.addWidget(win)
    try:
        # Drain startup jobs while rejecting -> pin stays fp1
        assert ctrl.wait_idle(5000)
        qtbot.wait(50)
        assert PinStore(tmp_path / "pins.json").get("192.168.1.77", 443) == fp1

        # Explicit reject on manual refresh -> pin still stays fp1
        ctrl.refresh_status(cam.id)
        assert ctrl.wait_idle(5000)
        qtbot.wait(50)
        assert PinStore(tmp_path / "pins.json").get("192.168.1.77", 443) == fp1

        # Explicit confirm -> pin updates to fp2
        decision["accept"] = True
        ctrl.refresh_status(cam.id)
        assert ctrl.wait_idle(5000)
        qtbot.wait(50)
        assert PinStore(tmp_path / "pins.json").get("192.168.1.77", 443) == fp2
    finally:
        ctrl.stop_all()
