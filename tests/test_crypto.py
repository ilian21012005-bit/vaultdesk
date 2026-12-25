"""Unit tests for VaultDesk cryptographic primitives."""

from __future__ import annotations

import base64
import dataclasses
import sys
from unittest import mock

if sys.platform != "win32":
    import resource

import pytest

from vaultdesk.crypto import (
    KDF_ALGORITHM,
    KEY_MANIFEST_VERSION,
    KEY_SIZE,
    NONCE_SIZE,
    SEAL_MAGIC,
    CryptoError,
    KdfParams,
    KeyManifest,
    VaultKeys,
    compute_audit_mac,
    create_key_manifest,
    derive_subkeys,
    disable_core_dumps,
    hmac_blob_id,
    open_bytes,
    rewrap_key_manifest,
    seal_bytes,
    unlock_key_manifest,
    verify_audit_mac,
)


def _flip_b64_byte(encoded: str, index: int = 0) -> str:
    raw = bytearray(base64.b64decode(encoded))
    raw[index] ^= 0x01
    return base64.b64encode(bytes(raw)).decode("ascii")


def test_default_kdf_params() -> None:
    params = KdfParams()
    assert params.memory_cost == 65536
    assert params.iterations == 2
    assert params.lanes == 4
    assert params.length == 32


def test_kdf_params_fast_and_dict_roundtrip() -> None:
    fast = KdfParams.fast_for_tests()
    assert fast == KdfParams(memory_cost=1024, iterations=1, lanes=1, length=32)
    as_dict = fast.to_dict()
    assert KdfParams.from_dict(as_dict) == fast


@pytest.mark.parametrize(
    "kwargs",
    [
        {"memory_cost": 512},
        {"memory_cost": 512 * 1024 + 1},
        {"iterations": 0},
        {"iterations": 17},
        {"lanes": 0},
        {"lanes": 17},
        {"memory_cost": 512 * 1024, "iterations": 16},
        {"length": 16},
        {"memory_cost": 1024, "lanes": 256},
        {"memory_cost": True},
        {"iterations": False},
    ],
)
def test_kdf_params_invalid_bounds(kwargs: dict[str, int]) -> None:
    with pytest.raises(ValueError):
        KdfParams(**kwargs)


def test_kdf_params_from_dict_rejects_malformed() -> None:
    with pytest.raises(ValueError):
        KdfParams.from_dict({"memory_cost": 1024, "iterations": 1, "lanes": 1})
    with pytest.raises(ValueError):
        KdfParams.from_dict(
            {"memory_cost": 1024, "iterations": 1, "lanes": 1, "length": 32, "extra": 1}
        )
    with pytest.raises(ValueError):
        KdfParams.from_dict({"memory_cost": "1024", "iterations": 1, "lanes": 1, "length": 32})


def test_derive_subkeys_domain_separation_and_redaction() -> None:
    dek = bytes(range(KEY_SIZE))
    keys = derive_subkeys(dek)
    all_keys = [keys.dek, keys.k_db, keys.k_blob, keys.k_id, keys.k_audit]
    assert all(len(k) == KEY_SIZE for k in all_keys)
    assert len(set(all_keys)) == 5
    assert derive_subkeys(dek) == keys
    assert derive_subkeys(bytes(reversed(range(KEY_SIZE)))) != keys

    rendered = repr(keys)
    assert "<redacted>" in rendered
    assert dek.hex() not in rendered


def test_derive_subkeys_invalid_length() -> None:
    with pytest.raises(CryptoError):
        derive_subkeys(b"short")
    with pytest.raises(CryptoError):
        VaultKeys(
            dek=b"x" * 31,
            k_db=b"x" * 32,
            k_blob=b"x" * 32,
            k_id=b"x" * 32,
            k_audit=b"x" * 32,
        )


def test_key_manifest_create_unlock_and_json_roundtrip() -> None:
    params = KdfParams.fast_for_tests()
    manifest, created_keys = create_key_manifest("correct-horse-battery-staple", params)
    assert manifest.version == KEY_MANIFEST_VERSION
    assert manifest.kdf == KDF_ALGORITHM
    assert manifest.kdf_params == params

    restored = KeyManifest.from_json(manifest.to_json())
    assert restored == manifest

    unlocked_keys = unlock_key_manifest(restored, "correct-horse-battery-staple")
    assert unlocked_keys == created_keys


def test_create_key_manifest_rejects_empty_passphrase() -> None:
    with pytest.raises(ValueError):
        create_key_manifest("", KdfParams.fast_for_tests())


def test_unlock_wrong_or_empty_passphrase_never_leaks_secret() -> None:
    manifest, _ = create_key_manifest("my-secret-passphrase", KdfParams.fast_for_tests())
    wrong = "totally-wrong-passphrase-999"
    with pytest.raises(CryptoError) as exc_info:
        unlock_key_manifest(manifest, wrong)
    assert wrong not in str(exc_info.value)
    assert "my-secret-passphrase" not in str(exc_info.value)

    with pytest.raises(CryptoError):
        unlock_key_manifest(manifest, "")


def test_unlock_detects_manifest_tampering() -> None:
    params = KdfParams.fast_for_tests()
    manifest, _ = create_key_manifest("passphrase-1", params)

    tampered_salt = dataclasses.replace(manifest, salt_b64=_flip_b64_byte(manifest.salt_b64))
    with pytest.raises(CryptoError):
        unlock_key_manifest(tampered_salt, "passphrase-1")

    tampered_params = dataclasses.replace(
        manifest,
        kdf_params=KdfParams(memory_cost=2048, iterations=1, lanes=1, length=32),
    )
    with pytest.raises(CryptoError):
        unlock_key_manifest(tampered_params, "passphrase-1")

    tampered_nonce = dataclasses.replace(manifest, nonce_b64=_flip_b64_byte(manifest.nonce_b64))
    with pytest.raises(CryptoError):
        unlock_key_manifest(tampered_nonce, "passphrase-1")

    tampered_wrapped = dataclasses.replace(
        manifest,
        wrapped_dek_b64=_flip_b64_byte(manifest.wrapped_dek_b64),
    )
    with pytest.raises(CryptoError):
        unlock_key_manifest(tampered_wrapped, "passphrase-1")

    bad_version = dataclasses.replace(manifest, version=99)
    with pytest.raises(CryptoError):
        unlock_key_manifest(bad_version, "passphrase-1")

    bad_b64 = dataclasses.replace(manifest, wrapped_dek_b64="not!!valid!!b64")
    with pytest.raises(CryptoError):
        unlock_key_manifest(bad_b64, "passphrase-1")

    short_salt = dataclasses.replace(
        manifest,
        salt_b64=base64.b64encode(b"short").decode("ascii"),
    )
    with pytest.raises(CryptoError):
        unlock_key_manifest(short_salt, "passphrase-1")


def test_key_manifest_from_json_rejects_malformed() -> None:
    with pytest.raises(CryptoError):
        KeyManifest.from_json("{invalid json")
    with pytest.raises(CryptoError):
        KeyManifest.from_json("[]")
    with pytest.raises(CryptoError):
        KeyManifest.from_dict({"version": 1})


def test_rewrap_key_manifest_preserves_subkeys_and_rotates_salt_nonce() -> None:
    params = KdfParams.fast_for_tests()
    old_manifest, original_keys = create_key_manifest("old-pass", params)

    new_params = KdfParams(memory_cost=2048, iterations=1, lanes=1, length=32)
    new_manifest = rewrap_key_manifest(old_manifest, "old-pass", "new-pass", new_params)

    assert new_manifest.salt_b64 != old_manifest.salt_b64
    assert new_manifest.nonce_b64 != old_manifest.nonce_b64
    assert new_manifest.kdf_params == new_params

    rotated_keys = unlock_key_manifest(new_manifest, "new-pass")
    assert rotated_keys == original_keys

    with pytest.raises(CryptoError):
        unlock_key_manifest(new_manifest, "old-pass")
    with pytest.raises(CryptoError):
        rewrap_key_manifest(old_manifest, "wrong-old-pass", "new-pass")
    with pytest.raises(ValueError):
        rewrap_key_manifest(old_manifest, "old-pass", "")


def test_seal_and_open_bytes_roundtrip_and_random_nonce() -> None:
    key = bytes(range(KEY_SIZE))
    aad = b"vaultdesk:db:gen=1"
    plaintext = b"sensitive sqlite database payload"

    sealed_a = seal_bytes(key, plaintext, aad)
    sealed_b = seal_bytes(key, plaintext, aad)

    assert sealed_a.startswith(SEAL_MAGIC)
    assert sealed_a != sealed_b
    assert open_bytes(key, sealed_a, aad) == plaintext
    assert open_bytes(key, sealed_b, aad) == plaintext

    empty_sealed = seal_bytes(key, b"", aad)
    assert len(empty_sealed) == len(SEAL_MAGIC) + NONCE_SIZE + 16
    assert open_bytes(key, empty_sealed, aad) == b""


def test_seal_and_open_bytes_tampering_and_errors() -> None:
    key = bytes(range(KEY_SIZE))
    wrong_key = bytes(reversed(range(KEY_SIZE)))
    aad = b"vaultdesk:blob:id=abc"
    sealed = seal_bytes(key, b"invoice-pdf-bytes", aad)

    with pytest.raises(CryptoError):
        seal_bytes(b"short", b"data", aad)
    with pytest.raises(CryptoError):
        open_bytes(b"short", sealed, aad)
    with pytest.raises(CryptoError):
        open_bytes(wrong_key, sealed, aad)
    with pytest.raises(CryptoError):
        open_bytes(key, sealed, b"vaultdesk:blob:id=def")

    bad_magic = b"VD99" + sealed[4:]
    with pytest.raises(CryptoError):
        open_bytes(key, bad_magic, aad)

    bad_nonce = bytearray(sealed)
    bad_nonce[5] ^= 0xFF
    with pytest.raises(CryptoError):
        open_bytes(key, bytes(bad_nonce), aad)

    bad_ct = bytearray(sealed)
    bad_ct[-1] ^= 0x01
    with pytest.raises(CryptoError):
        open_bytes(key, bytes(bad_ct), aad)

    truncated = sealed[: len(SEAL_MAGIC) + NONCE_SIZE + 15]
    with pytest.raises(CryptoError):
        open_bytes(key, truncated, aad)


def test_hmac_blob_id() -> None:
    k_id = b"\x11" * KEY_SIZE
    other_k_id = b"\x22" * KEY_SIZE
    sha_hex = "a" * 64

    blob_id = hmac_blob_id(k_id, sha_hex)
    assert len(blob_id) == 64
    assert blob_id == hmac_blob_id(k_id, sha_hex)
    assert blob_id != hmac_blob_id(other_k_id, sha_hex)
    assert blob_id != hmac_blob_id(k_id, "b" * 64)

    with pytest.raises(CryptoError):
        hmac_blob_id(b"short", sha_hex)
    with pytest.raises(ValueError):
        hmac_blob_id(k_id, "")
    with pytest.raises(ValueError):
        hmac_blob_id(k_id, "é" * 64)


def test_audit_mac_compute_and_verify() -> None:
    k_audit = b"\x33" * KEY_SIZE
    mac = compute_audit_mac(
        k_audit=k_audit,
        seq=1,
        ts="2026-11-21T12:00:00Z",
        action="ingest_pdf",
        payload_hash="deadbeef",
        prev_mac="0" * 64,
    )
    assert len(mac) == 64
    assert verify_audit_mac(
        k_audit=k_audit,
        seq=1,
        ts="2026-11-21T12:00:00Z",
        action="ingest_pdf",
        payload_hash="deadbeef",
        prev_mac="0" * 64,
        mac=mac,
    )

    assert not verify_audit_mac(
        k_audit=k_audit,
        seq=2,
        ts="2026-11-21T12:00:00Z",
        action="ingest_pdf",
        payload_hash="deadbeef",
        prev_mac="0" * 64,
        mac=mac,
    )
    assert not verify_audit_mac(
        k_audit=k_audit,
        seq=1,
        ts="2026-11-21T12:00:01Z",
        action="ingest_pdf",
        payload_hash="deadbeef",
        prev_mac="0" * 64,
        mac=mac,
    )
    assert not verify_audit_mac(
        k_audit=k_audit,
        seq=1,
        ts="2026-11-21T12:00:00Z",
        action="delete_doc",
        payload_hash="deadbeef",
        prev_mac="0" * 64,
        mac=mac,
    )
    assert not verify_audit_mac(
        k_audit=k_audit,
        seq=1,
        ts="2026-11-21T12:00:00Z",
        action="ingest_pdf",
        payload_hash="cafebabe",
        prev_mac="0" * 64,
        mac=mac,
    )
    assert not verify_audit_mac(
        k_audit=k_audit,
        seq=1,
        ts="2026-11-21T12:00:00Z",
        action="ingest_pdf",
        payload_hash="deadbeef",
        prev_mac="1" * 64,
        mac=mac,
    )
    assert not verify_audit_mac(
        k_audit=b"\x44" * KEY_SIZE,
        seq=1,
        ts="2026-11-21T12:00:00Z",
        action="ingest_pdf",
        payload_hash="deadbeef",
        prev_mac="0" * 64,
        mac=mac,
    )

    # Canonical encoding prevents delimiter ambiguity across adjacent fields.
    mac_a = compute_audit_mac(k_audit, 1, "t", "a:b", "c", "p")
    mac_b = compute_audit_mac(k_audit, 1, "t", "a", "b:c", "p")
    assert mac_a != mac_b

    with pytest.raises(CryptoError):
        compute_audit_mac(b"bad", 1, "t", "a", "h", "p")
    with pytest.raises(ValueError):
        compute_audit_mac(k_audit, -1, "t", "a", "h", "p")
    assert len(compute_audit_mac(k_audit, 0, "t", "init", "h", "0" * 64)) == 64


def test_manifest_aad_binds_ciphertext_against_none_aad() -> None:
    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    from vaultdesk.crypto.engine import _b64_decode_exact, _derive_kek, _manifest_aad

    params = KdfParams.fast_for_tests()
    manifest, _ = create_key_manifest("correct-horse", params)
    salt = _b64_decode_exact(manifest.salt_b64, 16)
    nonce = _b64_decode_exact(manifest.nonce_b64, NONCE_SIZE)
    wrapped = _b64_decode_exact(manifest.wrapped_dek_b64, KEY_SIZE + 16)
    kek = _derive_kek("correct-horse", salt, params)
    aad = _manifest_aad(manifest.version, manifest.kdf, manifest.salt_b64, manifest.kdf_params)
    assert isinstance(aad, bytes) and len(aad) > 0
    assert AESGCM(kek).decrypt(nonce, wrapped, aad)
    with pytest.raises(InvalidTag):
        AESGCM(kek).decrypt(nonce, wrapped, None)


def test_disable_core_dumps() -> None:
    assert isinstance(disable_core_dumps(), bool)
    if sys.platform != "win32":
        with mock.patch.object(resource, "setrlimit", side_effect=OSError("denied")):
            assert disable_core_dumps() is False


def test_key_manifest_rejects_argon2_dos_upper_bounds() -> None:
    params = KdfParams.fast_for_tests()
    manifest, _ = create_key_manifest("pass-123", params)
    raw = manifest.to_dict()

    for field, bad_val in (
        ("memory_cost", 512 * 1024 + 1),
        ("iterations", 17),
        ("lanes", 17),
    ):
        tampered = dict(raw)
        tampered_kdf = dict(params.to_dict())
        tampered_kdf[field] = bad_val
        tampered["kdf_params"] = tampered_kdf
        with pytest.raises(CryptoError, match="kdf_params"):
            KeyManifest.from_dict(tampered)

    # Product cap (memory_cost * iterations <= 4 MiB-passes) enforced in manifest
    tampered_prod = dict(raw)
    tampered_prod["kdf_params"] = {
        "memory_cost": 512 * 1024,
        "iterations": 16,
        "lanes": 4,
        "length": 32,
    }
    with pytest.raises(CryptoError, match="kdf_params"):
        KeyManifest.from_dict(tampered_prod)

    # Boundary valid product succeeds
    valid_boundary = KdfParams(memory_cost=256 * 1024, iterations=16, lanes=4)
    assert valid_boundary.memory_cost * valid_boundary.iterations == 4 * 1024 * 1024
