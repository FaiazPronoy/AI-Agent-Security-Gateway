"""Ed25519 and HMAC key storage. Key material is never logged or returned by any API."""

from __future__ import annotations

import base64
import getpass
import hashlib
import os
import secrets
import subprocess
import sys
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)


def public_key_b64(key: Ed25519PublicKey) -> str:
    raw = key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return base64.b64encode(raw).decode("ascii")


def load_public_key(value: str) -> Ed25519PublicKey:
    return Ed25519PublicKey.from_public_bytes(base64.b64decode(value, validate=True))


def key_id(key: Ed25519PublicKey) -> str:
    raw = key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return hashlib.sha256(raw).hexdigest()[:16]


def sign_b64(key: Ed25519PrivateKey, payload: bytes) -> str:
    return base64.b64encode(key.sign(payload)).decode("ascii")


def verify_b64(key: Ed25519PublicKey, signature: str, payload: bytes) -> bool:
    try:
        key.verify(base64.b64decode(signature, validate=True), payload)
    except (InvalidSignature, ValueError):
        return False
    return True


def restrict_file(path: Path) -> None:
    """Make a file readable by its owner only."""
    _restrict(path)


def _restrict(path: Path) -> None:
    if sys.platform == "win32":
        subprocess.run(  # noqa: S603
            ["icacls", str(path), "/inheritance:r", "/grant:r", f"{getpass.getuser()}:F"],  # noqa: S607
            check=False,
            capture_output=True,
        )
    else:
        path.chmod(0o600)


def create_secret_file(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "wb") as handle:
        handle.write(data)
    _restrict(path)


class KeyStore:
    """File-backed keys. With `directory=None`, keys live only in memory."""

    def __init__(self, directory: Path | None) -> None:
        self.directory = directory
        self._signing: dict[str, Ed25519PrivateKey] = {}
        self._secrets: dict[str, bytes] = {}

    def signing_key(self, name: str) -> Ed25519PrivateKey:
        if name in self._signing:
            return self._signing[name]
        if self.directory is None:
            key = Ed25519PrivateKey.generate()
        else:
            path = self.directory / f"{name}.key"
            if not path.exists():
                pem = Ed25519PrivateKey.generate().private_bytes(
                    serialization.Encoding.PEM,
                    serialization.PrivateFormat.PKCS8,
                    serialization.NoEncryption(),
                )
                create_secret_file(path, pem)
            loaded = serialization.load_pem_private_key(path.read_bytes(), password=None)
            if not isinstance(loaded, Ed25519PrivateKey):
                raise ValueError(f"key '{name}' is not an Ed25519 key")
            key = loaded
        self._signing[name] = key
        return key

    def public_key(self, name: str) -> Ed25519PublicKey:
        return self.signing_key(name).public_key()

    def secret(self, name: str) -> bytes:
        if name in self._secrets:
            return self._secrets[name]
        if self.directory is None:
            value = secrets.token_bytes(32)
        else:
            path = self.directory / f"{name}.secret"
            if not path.exists():
                create_secret_file(path, secrets.token_bytes(32))
            value = path.read_bytes()
        self._secrets[name] = value
        return value
