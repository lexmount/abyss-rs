"""Install and remove local trust for the capture CA.

Captured desktop clients validate the interception certificate against the
operating system trust store. The runtime CA lives in this capture directory;
this module only adds that single certificate to the user's login keychain when
the operator explicitly asks for it. System-wide trust and system keychain
changes are intentionally out of scope.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path


class CertificateError(RuntimeError):
    """The capture CA could not be trusted or untrusted."""


def _run(command: list[str]) -> None:
    try:
        completed = subprocess.run(command, check=False, capture_output=True, text=True)
    except FileNotFoundError as exc:
        raise CertificateError(f"command not found: {command[0]}") from exc
    if completed.returncode != 0:
        detail = completed.stderr.strip() or completed.stdout.strip()
        raise CertificateError(
            f"command failed ({completed.returncode}): {' '.join(command)}: {detail}"
        )


def login_keychain() -> Path:
    """Return the current user's login keychain path."""
    return Path.home() / "Library" / "Keychains" / "login.keychain-db"


def install_login_trust(certificate: Path) -> None:
    """Add *certificate* as a trusted root in the login keychain (macOS only)."""
    if sys.platform != "darwin":
        raise CertificateError(
            "automatic login-keychain trust is implemented for macOS only"
        )
    if not certificate.is_file():
        raise CertificateError(f"capture CA does not exist: {certificate}")
    _run(
        [
            "security",
            "add-trusted-cert",
            "-r",
            "trustRoot",
            "-p",
            "ssl",
            "-k",
            str(login_keychain()),
            str(certificate),
        ]
    )


def remove_login_trust(certificate: Path) -> None:
    """Remove *certificate* from the user's trust settings (macOS only)."""
    if sys.platform != "darwin":
        raise CertificateError(
            "automatic login-keychain trust is implemented for macOS only"
        )
    if not certificate.is_file():
        raise CertificateError(f"capture CA does not exist: {certificate}")
    _run(["security", "remove-trusted-cert", str(certificate)])
