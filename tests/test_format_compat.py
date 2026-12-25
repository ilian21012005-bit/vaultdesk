"""Format-version and malformed-JSON compatibility tests for VaultDesk artifacts."""

from __future__ import annotations

import hashlib
import io
import json
import struct
import tarfile
from pathlib import Path

import pytest

from vaultdesk.crypto import CryptoError, KdfParams, KeyManifest, create_key_manifest
from vaultdesk.store import (
    BACKUP_FORMAT_VERSION,
    BACKUP_MANIFEST_FILENAME,
    SNAPSHOT_VERSION,
    VaultError,
    VaultIntegrityError,
    VaultStore,
    create_encrypted_backup,
    restore_encrypted_backup,
    verify_encrypted_backup,
)
from vaultdesk.store.schema import pack_snapshot, unpack_snapshot

_PASS = "correct horse battery staple compat-test"


def _init_fast(vault_dir: Path) -> VaultStore:
    return VaultStore.init_vault(vault_dir, _PASS, kdf_params=KdfParams.fast_for_tests())


def _rewrite_backup_manifest(src: Path, dst: Path, manifest_bytes: bytes) -> None:
    """Repack a backup .tar.gz replacing backup-manifest.json with arbitrary bytes."""
    with tarfile.open(src, "r:gz") as src_tf, tarfile.open(dst, "w:gz") as dst_tf:
        replaced = False
        for member in src_tf.getmembers():
            extracted = src_tf.extractfile(member)
            data = extracted.read() if extracted is not None else b""
            if member.name == BACKUP_MANIFEST_FILENAME:
                data = manifest_bytes
                replaced = True
            info = tarfile.TarInfo(name=member.name)
            info.size = len(data)
            info.mode = 0o600
            info.mtime = 0
            dst_tf.addfile(info, io.BytesIO(data))
        if not replaced:
            info = tarfile.TarInfo(name=BACKUP_MANIFEST_FILENAME)
            info.size = len(manifest_bytes)
            info.mode = 0o600
            info.mtime = 0
            dst_tf.addfile(info, io.BytesIO(manifest_bytes))


@pytest.mark.parametrize("bad_version", [0, 2, 99, "1", True, None])
def test_key_manifest_rejects_unknown_versions(bad_version: object) -> None:
    manifest, _ = create_key_manifest(_PASS, kdf_params=KdfParams.fast_for_tests())
    payload = manifest.to_dict()
    payload["version"] = bad_version
    raw = json.dumps(payload)
    with pytest.raises(CryptoError, match="Unsupported key manifest version"):
        KeyManifest.from_json(raw)


@pytest.mark.parametrize(
    "bad_json",
    [
        "",
        "{truncated",
        "[]",
        '"just-a-string"',
        "null",
        json.dumps({"version": 1}),
    ],
)
def test_key_manifest_rejects_malformed_json_and_schema(bad_json: str) -> None:
    with pytest.raises(CryptoError):
        KeyManifest.from_json(bad_json)


def test_open_vault_rejects_future_key_manifest_version(tmp_path: Path) -> None:
    vault_dir = tmp_path / "vault"
    with _init_fast(vault_dir):
        pass
    key_path = vault_dir / "vault.key.json"
    data = json.loads(key_path.read_text(encoding="utf-8"))
    data["version"] = 99
    key_path.write_text(json.dumps(data), encoding="utf-8")

    with pytest.raises(VaultError, match="Invalid passphrase or corrupted key manifest"):
        VaultStore.open_vault(vault_dir, _PASS)


@pytest.mark.parametrize("bad_version", [0, 2, 99, "1", True, None])
def test_snapshot_header_rejects_unknown_versions(bad_version: object) -> None:
    _, keys = create_key_manifest(_PASS, kdf_params=KdfParams.fast_for_tests())
    db_bytes = b"synthetic-db-bytes"
    packed = pack_snapshot(
        keys.k_db,
        db_bytes,
        generation=1,
        audit_seq=1,
        audit_head_mac="0" * 64,
    )
    (header_len,) = struct.unpack(">I", packed[:4])
    header = json.loads(packed[4 : 4 + header_len].decode("utf-8"))
    header["version"] = bad_version
    new_header_bytes = json.dumps(header, separators=(",", ":"), sort_keys=True).encode("ascii")
    tampered = (
        struct.pack(">I", len(new_header_bytes)) + new_header_bytes + packed[4 + header_len :]
    )

    with pytest.raises(VaultIntegrityError, match="Unsupported sealed snapshot version"):
        unpack_snapshot(keys.k_db, tampered, expected_generation=1)


@pytest.mark.parametrize(
    "raw_header",
    [
        b"{not-json",
        b"[]",
        b'{"version":1}',
        b"\xff\xfe\xfd",
    ],
)
def test_snapshot_header_rejects_malformed_json_and_schema(raw_header: bytes) -> None:
    _, keys = create_key_manifest(_PASS, kdf_params=KdfParams.fast_for_tests())
    fake_payload = b"VD01" + (b"\x00" * 40)
    tampered = struct.pack(">I", len(raw_header)) + raw_header + fake_payload
    with pytest.raises(VaultIntegrityError):
        unpack_snapshot(keys.k_db, tampered, expected_generation=1)


def test_snapshot_header_rejects_truncated_and_bad_header_len() -> None:
    _, keys = create_key_manifest(_PASS, kdf_params=KdfParams.fast_for_tests())
    with pytest.raises(VaultIntegrityError, match="truncated"):
        unpack_snapshot(keys.k_db, b"\x00\x01", expected_generation=1)
    with pytest.raises(VaultIntegrityError, match="invalid header length"):
        unpack_snapshot(keys.k_db, struct.pack(">I", 0) + b"abcd", expected_generation=1)
    with pytest.raises(VaultIntegrityError, match="invalid header length"):
        unpack_snapshot(keys.k_db, struct.pack(">I", 999) + b"{}", expected_generation=1)


def test_open_vault_rejects_future_snapshot_version(tmp_path: Path) -> None:
    vault_dir = tmp_path / "vault"
    with _init_fast(vault_dir):
        pass
    snap_path = sorted(vault_dir.glob("vault.*.sealed"))[-1]
    raw = snap_path.read_bytes()
    (header_len,) = struct.unpack(">I", raw[:4])
    header = json.loads(raw[4 : 4 + header_len].decode("utf-8"))
    header["version"] = SNAPSHOT_VERSION + 1
    new_hdr = json.dumps(header, separators=(",", ":"), sort_keys=True).encode("ascii")
    snap_path.write_bytes(struct.pack(">I", len(new_hdr)) + new_hdr + raw[4 + header_len :])

    with pytest.raises(VaultIntegrityError, match="Unsupported sealed snapshot version"):
        VaultStore.open_vault(vault_dir, _PASS)


@pytest.mark.parametrize("bad_version", [0, 2, 99, "1", True, None])
def test_backup_manifest_rejects_unknown_versions(tmp_path: Path, bad_version: object) -> None:
    vault_dir = tmp_path / "vault"
    with _init_fast(vault_dir) as store:
        store.add_document(b"hello compat", "note.txt", "text/plain", "hello compat")

    src_archive = tmp_path / "valid.tar.gz"
    create_encrypted_backup(vault_dir, src_archive)

    with tarfile.open(src_archive, "r:gz") as tf:
        extracted = tf.extractfile(BACKUP_MANIFEST_FILENAME)
        assert extracted is not None
        manifest = json.loads(extracted.read().decode("utf-8"))

    assert manifest["format_version"] == BACKUP_FORMAT_VERSION
    manifest["format_version"] = bad_version
    bad_archive = tmp_path / f"bad-{type(bad_version).__name__}.tar.gz"
    _rewrite_backup_manifest(src_archive, bad_archive, json.dumps(manifest).encode("utf-8"))

    with pytest.raises(VaultIntegrityError, match="Unsupported backup format_version"):
        verify_encrypted_backup(bad_archive)

    target_dir = tmp_path / f"restore-{type(bad_version).__name__}"
    with pytest.raises(VaultIntegrityError, match="Unsupported backup format_version"):
        restore_encrypted_backup(bad_archive, target_dir)
    assert not target_dir.exists()


@pytest.mark.parametrize(
    "bad_manifest_bytes",
    [
        b"",
        b"{malformed-json",
        b"[]",
        b'{"format_version": 1}',
        b"\xff\xfe",
    ],
)
def test_backup_manifest_rejects_malformed_json_and_schema(
    tmp_path: Path,
    bad_manifest_bytes: bytes,
) -> None:
    vault_dir = tmp_path / "vault"
    with _init_fast(vault_dir):
        pass

    src_archive = tmp_path / "valid.tar.gz"
    create_encrypted_backup(vault_dir, src_archive)
    bad_archive = tmp_path / f"bad-{hashlib.sha256(bad_manifest_bytes).hexdigest()[:8]}.tar.gz"
    _rewrite_backup_manifest(src_archive, bad_archive, bad_manifest_bytes)

    with pytest.raises(VaultIntegrityError):
        verify_encrypted_backup(bad_archive)


def test_store_vault_backwards_compatible_exports() -> None:
    import vaultdesk.store as store_pkg
    import vaultdesk.store.vault as vault_mod

    for name in store_pkg.__all__:
        assert hasattr(store_pkg, name)
    for name in vault_mod.__all__:
        assert hasattr(vault_mod, name)
    assert callable(vault_mod._atomic_write_bytes)
    assert callable(vault_mod._read_regular_nofollow)
    assert callable(vault_mod._pack_snapshot)
    assert callable(vault_mod._unpack_snapshot)
