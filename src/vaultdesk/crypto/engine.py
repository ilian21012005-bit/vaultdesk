"""Authenticated encryption, Argon2id key wrapping, and HKDF subkey derivation."""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import os
import sys
from collections.abc import Mapping
from dataclasses import dataclass

if sys.platform != "win32":
    import resource

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

KEY_SIZE = 32
SALT_SIZE = 16
NONCE_SIZE = 12
GCM_TAG_SIZE = 16
SEAL_MAGIC = b"VD01"
KEY_MANIFEST_VERSION = 1
KDF_ALGORITHM = "argon2id"
MAX_KDF_MEMORY_COST = 512 * 1024
MAX_KDF_ITERATIONS = 16
MAX_KDF_LANES = 16
MAX_KDF_WORK_PRODUCT = 4 * 1024 * 1024

_HKDF_SALT = b"vaultdesk-hkdf-v1"
_INFO_DB = b"vaultdesk:db"
_INFO_BLOB = b"vaultdesk:blob"
_INFO_BLOB_ID = b"vaultdesk:blob-id"
_INFO_AUDIT = b"vaultdesk:audit"

_UNLOCK_ERROR_MSG = "Invalid passphrase or corrupted key manifest"


class CryptoError(Exception):
    """Raised on any cryptographic failure without leaking secret material."""


def _is_strict_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _validate_key(key: bytes, label: str = "key") -> None:
    if not isinstance(key, bytes) or len(key) != KEY_SIZE:
        raise CryptoError(f"Invalid {label} length: expected {KEY_SIZE} bytes")


@dataclass(frozen=True, slots=True)
class KdfParams:
    """Argon2id key derivation parameters."""

    memory_cost: int = 65536
    iterations: int = 2
    lanes: int = 4
    length: int = KEY_SIZE

    def __post_init__(self) -> None:
        if (
            not _is_strict_int(self.memory_cost)
            or self.memory_cost < 1024
            or self.memory_cost > MAX_KDF_MEMORY_COST
        ):
            raise ValueError(
                f"memory_cost must be an integer between 1024 and {MAX_KDF_MEMORY_COST}"
            )
        if (
            not _is_strict_int(self.iterations)
            or self.iterations < 1
            or self.iterations > MAX_KDF_ITERATIONS
        ):
            raise ValueError(f"iterations must be an integer between 1 and {MAX_KDF_ITERATIONS}")
        if not _is_strict_int(self.lanes) or self.lanes < 1 or self.lanes > MAX_KDF_LANES:
            raise ValueError(f"lanes must be an integer between 1 and {MAX_KDF_LANES}")
        if not _is_strict_int(self.length) or self.length != KEY_SIZE:
            raise ValueError(f"length must be {KEY_SIZE}")
        if self.memory_cost < 8 * self.lanes:
            raise ValueError("memory_cost must be at least 8 * lanes")
        if self.memory_cost * self.iterations > MAX_KDF_WORK_PRODUCT:
            raise ValueError(f"memory_cost * iterations must be <= {MAX_KDF_WORK_PRODUCT}")

    @classmethod
    def fast_for_tests(cls) -> KdfParams:
        """Low-cost Argon2id parameters strictly for fast unit tests."""
        return cls(memory_cost=1024, iterations=1, lanes=1, length=KEY_SIZE)

    def to_dict(self) -> dict[str, int]:
        return {
            "memory_cost": self.memory_cost,
            "iterations": self.iterations,
            "lanes": self.lanes,
            "length": self.length,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, object]) -> KdfParams:
        if not isinstance(data, Mapping):
            raise ValueError("kdf_params must be a mapping")
        expected_keys = {"memory_cost", "iterations", "lanes", "length"}
        if set(data.keys()) != expected_keys:
            raise ValueError(
                "kdf_params must contain exact keys: memory_cost, iterations, lanes, length"
            )
        memory_cost = data["memory_cost"]
        iterations = data["iterations"]
        lanes = data["lanes"]
        length = data["length"]
        if not (
            _is_strict_int(memory_cost)
            and _is_strict_int(iterations)
            and _is_strict_int(lanes)
            and _is_strict_int(length)
        ):
            raise ValueError("kdf_params fields must be integers")
        assert isinstance(memory_cost, int)
        assert isinstance(iterations, int)
        assert isinstance(lanes, int)
        assert isinstance(length, int)
        return cls(
            memory_cost=memory_cost,
            iterations=iterations,
            lanes=lanes,
            length=length,
        )


@dataclass(frozen=True, slots=True)
class VaultKeys:
    """In-memory master DEK and domain-separated HKDF subkeys."""

    dek: bytes
    k_db: bytes
    k_blob: bytes
    k_id: bytes
    k_audit: bytes

    def __post_init__(self) -> None:
        _validate_key(self.dek, "DEK")
        _validate_key(self.k_db, "k_db")
        _validate_key(self.k_blob, "k_blob")
        _validate_key(self.k_id, "k_id")
        _validate_key(self.k_audit, "k_audit")

    def __repr__(self) -> str:
        return (
            "VaultKeys(dek=<redacted>, k_db=<redacted>, "
            "k_blob=<redacted>, k_id=<redacted>, k_audit=<redacted>)"
        )


def _hkdf_derive(dek: bytes, info: bytes) -> bytes:
    return HKDF(
        algorithm=hashes.SHA256(),
        length=KEY_SIZE,
        salt=_HKDF_SALT,
        info=info,
    ).derive(dek)


def derive_subkeys(dek: bytes) -> VaultKeys:
    """Derive domain-separated 32-byte subkeys from a 32-byte DEK using HKDF-SHA256."""
    _validate_key(dek, "DEK")
    return VaultKeys(
        dek=dek,
        k_db=_hkdf_derive(dek, _INFO_DB),
        k_blob=_hkdf_derive(dek, _INFO_BLOB),
        k_id=_hkdf_derive(dek, _INFO_BLOB_ID),
        k_audit=_hkdf_derive(dek, _INFO_AUDIT),
    )


@dataclass(frozen=True, slots=True)
class KeyManifest:
    """JSON-serializable key manifest stored in vault.key.json."""

    version: int
    kdf: str
    kdf_params: KdfParams
    salt_b64: str
    nonce_b64: str
    wrapped_dek_b64: str

    def to_dict(self) -> dict[str, object]:
        return {
            "version": self.version,
            "kdf": self.kdf,
            "kdf_params": self.kdf_params.to_dict(),
            "salt_b64": self.salt_b64,
            "nonce_b64": self.nonce_b64,
            "wrapped_dek_b64": self.wrapped_dek_b64,
        }

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), indent=2, sort_keys=True) + "\n"

    @classmethod
    def from_dict(cls, data: Mapping[str, object]) -> KeyManifest:
        if not isinstance(data, Mapping):
            raise CryptoError("Malformed key manifest: expected mapping")
        expected_keys = {
            "version",
            "kdf",
            "kdf_params",
            "salt_b64",
            "nonce_b64",
            "wrapped_dek_b64",
        }
        if set(data.keys()) != expected_keys:
            raise CryptoError("Malformed key manifest: unexpected fields")

        version = data["version"]
        kdf = data["kdf"]
        raw_params = data["kdf_params"]
        salt_b64 = data["salt_b64"]
        nonce_b64 = data["nonce_b64"]
        wrapped_dek_b64 = data["wrapped_dek_b64"]

        if not _is_strict_int(version) or version != KEY_MANIFEST_VERSION:
            raise CryptoError("Unsupported key manifest version")
        if kdf != KDF_ALGORITHM:
            raise CryptoError("Unsupported key manifest KDF algorithm")
        if not isinstance(raw_params, Mapping):
            raise CryptoError("Malformed key manifest: invalid kdf_params")
        try:
            kdf_params = KdfParams.from_dict(raw_params)
        except ValueError as exc:
            raise CryptoError("Malformed key manifest: invalid kdf_params") from exc
        if not (
            isinstance(salt_b64, str)
            and isinstance(nonce_b64, str)
            and isinstance(wrapped_dek_b64, str)
        ):
            raise CryptoError("Malformed key manifest: encoded fields must be strings")

        assert isinstance(version, int)
        assert isinstance(kdf, str)
        return cls(
            version=version,
            kdf=kdf,
            kdf_params=kdf_params,
            salt_b64=salt_b64,
            nonce_b64=nonce_b64,
            wrapped_dek_b64=wrapped_dek_b64,
        )

    @classmethod
    def from_json(cls, raw: str) -> KeyManifest:
        try:
            parsed = json.loads(raw)
        except (json.JSONDecodeError, TypeError) as exc:
            raise CryptoError("Malformed key manifest JSON") from exc
        if not isinstance(parsed, Mapping):
            raise CryptoError("Malformed key manifest JSON")
        return cls.from_dict(parsed)


def _manifest_aad(version: int, kdf: str, salt_b64: str, kdf_params: KdfParams) -> bytes:
    payload = {
        "version": version,
        "kdf": kdf,
        "salt_b64": salt_b64,
        "kdf_params": kdf_params.to_dict(),
    }
    return json.dumps(payload, separators=(",", ":"), sort_keys=True, ensure_ascii=True).encode(
        "ascii"
    )


def _derive_kek(passphrase: str, salt: bytes, kdf_params: KdfParams) -> bytes:
    kdf = Argon2id(
        salt=salt,
        length=kdf_params.length,
        iterations=kdf_params.iterations,
        lanes=kdf_params.lanes,
        memory_cost=kdf_params.memory_cost,
    )
    return kdf.derive(passphrase.encode("utf-8"))


def _b64_encode(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def _b64_decode_exact(encoded: str, expected_len: int) -> bytes:
    try:
        decoded = base64.b64decode(encoded.encode("ascii"), validate=True)
    except (ValueError, binascii.Error) as exc:
        raise CryptoError(_UNLOCK_ERROR_MSG) from exc
    if len(decoded) != expected_len:
        raise CryptoError(_UNLOCK_ERROR_MSG)
    return decoded


def _wrap_dek(
    dek: bytes,
    passphrase: str,
    salt: bytes,
    kdf_params: KdfParams,
) -> KeyManifest:
    _validate_key(dek, "DEK")
    salt_b64 = _b64_encode(salt)
    nonce = os.urandom(NONCE_SIZE)
    kek = _derive_kek(passphrase=passphrase, salt=salt, kdf_params=kdf_params)
    aad = _manifest_aad(
        version=KEY_MANIFEST_VERSION,
        kdf=KDF_ALGORITHM,
        salt_b64=salt_b64,
        kdf_params=kdf_params,
    )
    wrapped_dek = AESGCM(kek).encrypt(nonce, dek, aad)
    return KeyManifest(
        version=KEY_MANIFEST_VERSION,
        kdf=KDF_ALGORITHM,
        kdf_params=kdf_params,
        salt_b64=salt_b64,
        nonce_b64=_b64_encode(nonce),
        wrapped_dek_b64=_b64_encode(wrapped_dek),
    )


def create_key_manifest(
    passphrase: str,
    kdf_params: KdfParams | None = None,
) -> tuple[KeyManifest, VaultKeys]:
    """Create a fresh DEK, wrap it under passphrase via Argon2id+AESGCM, and derive subkeys."""
    if not isinstance(passphrase, str) or not passphrase:
        raise ValueError("Passphrase must be a non-empty string")
    params = kdf_params if kdf_params is not None else KdfParams()
    dek = os.urandom(KEY_SIZE)
    salt = os.urandom(SALT_SIZE)
    manifest = _wrap_dek(dek=dek, passphrase=passphrase, salt=salt, kdf_params=params)
    return manifest, derive_subkeys(dek)


def unlock_key_manifest(manifest: KeyManifest, passphrase: str) -> VaultKeys:
    """Unlock a KeyManifest with passphrase and return the derived VaultKeys."""
    if not isinstance(manifest, KeyManifest):
        raise CryptoError(_UNLOCK_ERROR_MSG)
    if not isinstance(passphrase, str) or not passphrase:
        raise CryptoError(_UNLOCK_ERROR_MSG)
    if manifest.version != KEY_MANIFEST_VERSION or manifest.kdf != KDF_ALGORITHM:
        raise CryptoError(_UNLOCK_ERROR_MSG)
    if not isinstance(manifest.kdf_params, KdfParams):
        raise CryptoError(_UNLOCK_ERROR_MSG)
    if not (
        isinstance(manifest.salt_b64, str)
        and isinstance(manifest.nonce_b64, str)
        and isinstance(manifest.wrapped_dek_b64, str)
    ):
        raise CryptoError(_UNLOCK_ERROR_MSG)

    salt = _b64_decode_exact(manifest.salt_b64, SALT_SIZE)
    nonce = _b64_decode_exact(manifest.nonce_b64, NONCE_SIZE)
    wrapped_dek = _b64_decode_exact(manifest.wrapped_dek_b64, KEY_SIZE + GCM_TAG_SIZE)

    kek = _derive_kek(passphrase=passphrase, salt=salt, kdf_params=manifest.kdf_params)
    aad = _manifest_aad(
        version=manifest.version,
        kdf=manifest.kdf,
        salt_b64=manifest.salt_b64,
        kdf_params=manifest.kdf_params,
    )
    try:
        dek = AESGCM(kek).decrypt(nonce, wrapped_dek, aad)
    except InvalidTag as exc:
        raise CryptoError(_UNLOCK_ERROR_MSG) from exc
    if len(dek) != KEY_SIZE:
        raise CryptoError(_UNLOCK_ERROR_MSG)
    return derive_subkeys(dek)


def rewrap_key_manifest(
    manifest: KeyManifest,
    old_passphrase: str,
    new_passphrase: str,
    kdf_params: KdfParams | None = None,
) -> KeyManifest:
    """Rotate passphrase by re-wrapping the existing DEK with a fresh salt and nonce."""
    if not isinstance(new_passphrase, str) or not new_passphrase:
        raise ValueError("New passphrase must be a non-empty string")
    keys = unlock_key_manifest(manifest, old_passphrase)
    params = kdf_params if kdf_params is not None else manifest.kdf_params
    fresh_salt = os.urandom(SALT_SIZE)
    return _wrap_dek(dek=keys.dek, passphrase=new_passphrase, salt=fresh_salt, kdf_params=params)


def seal_bytes(key: bytes, plaintext: bytes, aad: bytes) -> bytes:
    """Encrypt plaintext with AES-256-GCM and prepend VD01 magic + 12-byte random nonce."""
    _validate_key(key)
    nonce = os.urandom(NONCE_SIZE)
    ciphertext = AESGCM(key).encrypt(nonce, plaintext, aad)
    return SEAL_MAGIC + nonce + ciphertext


def open_bytes(key: bytes, sealed: bytes, aad: bytes) -> bytes:
    """Verify magic header, authenticate AAD/ciphertext, and decrypt AES-256-GCM payload."""
    _validate_key(key)
    min_len = len(SEAL_MAGIC) + NONCE_SIZE + GCM_TAG_SIZE
    if not isinstance(sealed, bytes) or len(sealed) < min_len:
        raise CryptoError("Sealed payload is truncated or malformed")
    if sealed[: len(SEAL_MAGIC)] != SEAL_MAGIC:
        raise CryptoError("Invalid sealed payload magic header")
    nonce_start = len(SEAL_MAGIC)
    nonce_end = nonce_start + NONCE_SIZE
    nonce = sealed[nonce_start:nonce_end]
    ciphertext = sealed[nonce_end:]
    try:
        return AESGCM(key).decrypt(nonce, ciphertext, aad)
    except InvalidTag as exc:
        raise CryptoError("Authentication failed for sealed payload") from exc


def hmac_blob_id(k_id: bytes, sha256_hex: str) -> str:
    """Compute keyed HMAC-SHA256 blob identifier from content SHA-256 hex digest."""
    _validate_key(k_id, "k_id")
    if not isinstance(sha256_hex, str) or not sha256_hex:
        raise ValueError("sha256_hex must be a non-empty ASCII string")
    try:
        data = sha256_hex.encode("ascii")
    except UnicodeEncodeError as exc:
        raise ValueError("sha256_hex must be ASCII") from exc
    return hmac.new(k_id, data, hashlib.sha256).hexdigest()


def compute_audit_mac(
    k_audit: bytes,
    seq: int,
    ts: str,
    action: str,
    payload_hash: str,
    prev_mac: str,
) -> str:
    """Compute canonical HMAC-SHA256 chain MAC for an audit log entry."""
    _validate_key(k_audit, "k_audit")
    if not _is_strict_int(seq) or seq < 0:
        raise ValueError("seq must be a non-negative integer")
    canonical = json.dumps(
        [seq, ts, action, payload_hash, prev_mac],
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("ascii")
    return hmac.new(k_audit, canonical, hashlib.sha256).hexdigest()


def verify_audit_mac(
    k_audit: bytes,
    seq: int,
    ts: str,
    action: str,
    payload_hash: str,
    prev_mac: str,
    mac: str,
) -> bool:
    """Verify an audit entry MAC in constant time."""
    expected = compute_audit_mac(
        k_audit=k_audit,
        seq=seq,
        ts=ts,
        action=action,
        payload_hash=payload_hash,
        prev_mac=prev_mac,
    )
    if not isinstance(mac, str):
        return False
    return hmac.compare_digest(expected, mac)


def disable_core_dumps() -> bool:
    """Best-effort attempt to disable OS core dumps for the current process."""
    if sys.platform == "win32":
        return False
    try:
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    except OSError, ValueError:
        return False
    return True
