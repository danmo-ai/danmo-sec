#!/usr/bin/env python3
"""Local security tests for signed backup manifests and retention."""

import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

from backup_restore import (
    BACKUP_NAME,
    SIGNATURE_NAMESPACE,
    check_manifest_files,
    digest,
    load_manifest,
    prune_backups,
    public_key_text,
    sign_manifest,
    validate_signing_key,
    write_private,
)


class BackupSecurityTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.key = self.root / "backup-key"
        subprocess.run([
            "ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(self.key),
        ], check=True, capture_output=True)
        self.public_key = self.root / "backup-key.pub"

    def make_backup(self, signed=True, name="backup"):
        backup = self.root / name
        backup.mkdir()
        write_private(backup / "database.pgdump", b"deterministic fixture")
        manifest = {
            "formatVersion": 1,
            "files": [{
                "path": "database.pgdump",
                "bytes": (backup / "database.pgdump").stat().st_size,
                "sha256": digest(backup / "database.pgdump"),
            }],
        }
        if signed:
            manifest["signature"] = {
                "algorithm": "ssh-ed25519", "namespace": SIGNATURE_NAMESPACE,
            }
        write_private(backup / "manifest.json", json.dumps(manifest).encode())
        if signed:
            sign_manifest(backup, str(self.key))
        write_private(backup / ".complete", digest(backup / "manifest.json").encode())
        return backup

    def test_valid_signature_and_tampered_manifest(self):
        backup = self.make_backup()
        manifest = load_manifest(backup, str(self.public_key))
        check_manifest_files(backup, manifest)
        with (backup / "manifest.json").open("ab") as target:
            target.write(b" ")
        with self.assertRaisesRegex(RuntimeError, "signature verification failed"):
            load_manifest(backup, str(self.public_key))

    def test_payload_hash_is_checked_after_valid_signature(self):
        backup = self.make_backup()
        manifest = load_manifest(backup, str(self.public_key))
        write_private(backup / "database.pgdump", b"tampered")
        with self.assertRaisesRegex(RuntimeError, "integrity mismatch"):
            check_manifest_files(backup, manifest)

    def test_manifest_symlink_is_rejected(self):
        backup = self.make_backup()
        outside = self.root / "outside"
        outside.mkdir()
        write_private(outside / "database.pgdump", b"outside")
        manifest = load_manifest(backup, str(self.public_key))
        (backup / "database.pgdump").unlink()
        (backup / "database.pgdump").symlink_to(outside / "database.pgdump")
        with self.assertRaisesRegex(RuntimeError, "contains a symlink"):
            check_manifest_files(backup, manifest)

    def test_signature_policy_cannot_be_silently_downgraded(self):
        signed = self.make_backup()
        with self.assertRaisesRegex(RuntimeError, "requires --public-key"):
            load_manifest(signed, None)
        (signed / "manifest.json").unlink()
        (signed / "manifest.json.sig").unlink()
        unsigned = self.make_backup(signed=False, name="unsigned")
        with self.assertRaisesRegex(RuntimeError, "regular file"):
            load_manifest(unsigned, str(self.public_key))

    def test_retention_only_prunes_completed_scheduled_backups(self):
        root = self.root / "scheduled"
        root.mkdir()
        for index, day in enumerate(("01", "02", "03"), start=1):
            candidate = root / f"backup-202701{day}T000000Z-aaaaaaaabbbb"
            candidate.mkdir()
            write_private(candidate / ".complete", b"done")
            os.utime(candidate / ".complete", ns=(index, index))
        incomplete = root / "backup-20261231T000000Z-aaaaaaaabbbb"
        incomplete.mkdir()
        unknown = root / "customer-data"
        unknown.mkdir()
        removed = prune_backups(root, 1)
        self.assertEqual(removed, [
            "backup-20270102T000000Z-aaaaaaaabbbb",
            "backup-20270101T000000Z-aaaaaaaabbbb",
        ])
        self.assertTrue((root / "backup-20270103T000000Z-aaaaaaaabbbb").is_dir())
        self.assertTrue(incomplete.is_dir())
        self.assertTrue(unknown.is_dir())
        self.assertIsNotNone(BACKUP_NAME.fullmatch("backup-20270103T000000Z-aaaaaaaabbbb"))

    def test_signing_key_must_be_ed25519(self):
        validate_signing_key(self.key)
        rsa_key = self.root / "rsa-key"
        subprocess.run([
            "ssh-keygen", "-q", "-t", "rsa", "-b", "2048", "-N", "", "-f", str(rsa_key),
        ], check=True, capture_output=True)
        with self.assertRaisesRegex(RuntimeError, "Ed25519 private key"):
            validate_signing_key(rsa_key)

    def test_public_key_must_be_one_ed25519_line(self):
        self.assertTrue(public_key_text(self.public_key).startswith("ssh-ed25519 "))
        invalid = self.root / "invalid.pub"
        invalid.write_text("ssh-ed25519 AAAA\nnot-a-key BBBB\n")
        with self.assertRaisesRegex(RuntimeError, "one OpenSSH Ed25519"):
            public_key_text(invalid)


if __name__ == "__main__":
    unittest.main()