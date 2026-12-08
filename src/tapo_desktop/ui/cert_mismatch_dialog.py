"""Explicit confirmation dialog when a LAN camera's TOFU TLS certificate fingerprint changes."""
from __future__ import annotations

from PyQt6.QtCore import Qt
from PyQt6.QtWidgets import (
    QCheckBox,
    QDialog,
    QFormLayout,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from tapo_desktop.core.control_client.transport import format_sha256_fingerprint


class CertificateMismatchDialog(QDialog):
    """Show both expected and observed SHA-256 fingerprints and require explicit confirmation to re-pin."""

    def __init__(
        self,
        camera_name: str,
        host: str,
        port: int,
        expected_sha256: str,
        observed_sha256: str,
        parent: QWidget | None = None,
    ):
        super().__init__(parent)
        self.setObjectName("certificateMismatchDialog")
        self.setWindowTitle("Certificate Changed - Tepo Desktop")
        self.setModal(True)
        self.setMinimumWidth(520)

        root = QVBoxLayout(self)

        title = QLabel(f"TLS certificate changed for {camera_name} ({host}:{port})", self)
        title.setObjectName("titleLabel")
        font = title.font()
        font.setPointSizeF(font.pointSizeF() * 1.15)
        font.setBold(True)
        title.setFont(font)
        title.setWordWrap(True)
        root.addWidget(title)

        warning = QLabel(
            "Warning: The camera's certificate does not match the previously pinned fingerprint. "
            "This could indicate active network interception (man-in-the-middle attack) on your local "
            "network, or that the camera underwent a factory reset or firmware update.",
            self,
        )
        warning.setObjectName("warningLabel")
        warning.setWordWrap(True)
        warning.setStyleSheet("color: #ff6b6b;")
        root.addWidget(warning)

        form = QFormLayout()
        expected_lbl = QLabel(format_sha256_fingerprint(expected_sha256), self)
        expected_lbl.setObjectName("expectedFingerprintLabel")
        expected_lbl.setWordWrap(True)
        expected_lbl.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        expected_lbl.setStyleSheet("font-family: monospace;")

        observed_lbl = QLabel(format_sha256_fingerprint(observed_sha256), self)
        observed_lbl.setObjectName("observedFingerprintLabel")
        observed_lbl.setWordWrap(True)
        observed_lbl.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        observed_lbl.setStyleSheet("font-family: monospace;")

        form.addRow("Pinned SHA-256:", expected_lbl)
        form.addRow("Observed SHA-256:", observed_lbl)
        root.addLayout(form)

        self._confirm_check = QCheckBox(
            "I verified this change (for example, after a camera factory reset) and want to trust the new certificate.",
            self,
        )
        self._confirm_check.setObjectName("confirmRepinCheck")
        self._confirm_check.setChecked(False)
        root.addWidget(self._confirm_check)

        buttons = QHBoxLayout()
        self._cancel_btn = QPushButton("Cancel (Keep Old Pin)", self)
        self._cancel_btn.setObjectName("cancelButton")
        self._cancel_btn.setDefault(True)
        self._cancel_btn.clicked.connect(lambda _c=False: self.reject())

        self._trust_btn = QPushButton("Trust New Certificate", self)
        self._trust_btn.setObjectName("trustNewButton")
        self._trust_btn.setEnabled(False)
        self._trust_btn.clicked.connect(lambda _c=False: self.accept())

        self._confirm_check.toggled.connect(self._trust_btn.setEnabled)

        buttons.addStretch(1)
        buttons.addWidget(self._cancel_btn)
        buttons.addWidget(self._trust_btn)
        root.addLayout(buttons)

    def confirmed(self) -> bool:
        """True only when the user explicitly checked the re-pin confirmation box."""
        return self._confirm_check.isChecked()
