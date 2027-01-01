#!/usr/bin/env python3
"""Backup Danmo Sec PostgreSQL/Agent state and verify a real Podman restore."""

import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import sqlite3
import subprocess
import tempfile
import time
from typing import Optional
from urllib.parse import unquote, urlparse
import uuid

from smoke_m0 import free_port, run, wait_http

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_IMAGE = os.environ.get("SEC_TEST_POSTGRES_IMAGE", "docker.m.daocloud.io/library/postgres:16-alpine")
SIGNATURE_NAMESPACE = "danmo-sec-backup-v1"
BACKUP_NAME = re.compile(r"backup-\d{8}T\d{6}Z-[0-9a-f]{12}")


def digest(path: Path) -> str:
    hasher = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            hasher.update(chunk)
    return hasher.hexdigest()


def write_private(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    path.chmod(0o600)


def regular_file(path: Path) -> Path:
    if path.is_symlink() or not path.is_file():
        raise RuntimeError(f"backup entry is not a regular file: {path.name}")
    return path


def public_key_text(path: Path) -> str:
    value = regular_file(path).read_text().strip()
    lines = value.splitlines()
    if len(lines) != 1 or not lines[0].startswith("ssh-ed25519 ") or len(lines[0].split()) < 2:
        raise RuntimeError("backup public key must be one OpenSSH Ed25519 public key")
    return lines[0]


def validate_signing_key(signing_key: Path) -> None:
    result = subprocess.run(
        ["ssh-keygen", "-y", "-f", str(signing_key.resolve())],
        capture_output=True, text=True,
    )
    if result.returncode != 0 or not result.stdout.strip().startswith("ssh-ed25519 "):
        raise RuntimeError("backup signing key must be a readable OpenSSH Ed25519 private key")


def sign_manifest(backup: Path, signing_key: str) -> None:
    validate_signing_key(Path(signing_key))
    manifest = regular_file(backup / "manifest.json")
    subprocess.run([
        "ssh-keygen", "-Y", "sign", "-f", str(Path(signing_key).resolve()),
        "-n", SIGNATURE_NAMESPACE, str(manifest),
    ], check=True)
    regular_file(backup / "manifest.json.sig").chmod(0o600)


def load_manifest(backup: Path, public_key: Optional[str]) -> dict:
    manifest_path = regular_file(backup / "manifest.json")
    signature = backup / "manifest.json.sig"
    if public_key:
        regular_file(signature)
        with tempfile.TemporaryDirectory() as raw:
            allowed = Path(raw) / "allowed_signers"
            write_private(allowed, f"danmo-sec-backup {public_key_text(Path(public_key))}\n".encode())
            with manifest_path.open("rb") as source:
                result = subprocess.run([
                    "ssh-keygen", "-Y", "verify", "-f", str(allowed),
                    "-I", "danmo-sec-backup", "-n", SIGNATURE_NAMESPACE,
                    "-s", str(signature),
                ], stdin=source, capture_output=True)
            if result.returncode != 0:
                raise RuntimeError("backup manifest signature verification failed")
    elif signature.exists() or signature.is_symlink():
        raise RuntimeError("signed backup requires --public-key")
    manifest = json.loads(manifest_path.read_text())
    declaration = manifest.get("signature")
    expected_declaration = {"algorithm": "ssh-ed25519", "namespace": SIGNATURE_NAMESPACE}
    if public_key and declaration != expected_declaration:
        raise RuntimeError("signed backup manifest has no valid signature declaration")
    if declaration:
        if declaration != expected_declaration:
            raise RuntimeError("unsupported backup signature declaration")
        if not public_key:
            raise RuntimeError("signed backup requires --public-key")
        regular_file(signature)
    return manifest


def check_manifest_files(backup: Path, manifest: dict) -> None:
    entries = manifest.get("files")
    if not isinstance(entries, list) or not entries:
        raise RuntimeError("backup manifest has no files")
    paths = [entry.get("path") for entry in entries if isinstance(entry, dict)]
    if len(paths) != len(entries) or len(set(paths)) != len(paths):
        raise RuntimeError("backup manifest contains invalid or duplicate paths")
    for relative in paths:
        verified_file(backup, manifest, relative)


def database_dump(args, output: Path) -> None:
    output.parent.mkdir(parents=True, exist_ok=True)
    with output.open("wb") as target:
        if args.container:
            command = [
                "podman", "exec", args.container, "pg_dump", "--format=custom",
                "--username", args.user, "--dbname", args.database,
            ]
            subprocess.run(command, stdout=target, check=True)
        else:
            database_url = os.environ.get("DATABASE_URL")
            if not database_url:
                raise RuntimeError("DATABASE_URL is required without --container")
            parsed = urlparse(database_url)
            env = os.environ.copy()
            env.update({
                "PGHOST": parsed.hostname or "127.0.0.1",
                "PGPORT": str(parsed.port or 5432),
                "PGUSER": unquote(parsed.username or "postgres"),
                "PGDATABASE": parsed.path.lstrip("/"),
            })
            if parsed.password:
                env["PGPASSWORD"] = unquote(parsed.password)
            subprocess.run(["pg_dump", "--format=custom"], env=env, stdout=target, check=True)
    output.chmod(0o600)


def backup(args) -> None:
    if args.signing_key:
        validate_signing_key(Path(args.signing_key))
    output = Path(args.output).resolve()
    if output.exists() and any(output.iterdir()):
        raise RuntimeError("backup output must be empty")
    output.mkdir(parents=True, exist_ok=True)
    output.chmod(0o700)
    database = output / "database.pgdump"
    database_dump(args, database)
    files = [database]
    stores = []
    for specification in args.data_store:
        name, separator, raw_path = specification.partition("=")
        if not separator or not re.fullmatch(r"[A-Za-z0-9_-]+", name):
            raise RuntimeError("data store must be NAME=PATH with a simple name")
        source = Path(raw_path).resolve() / "agent.db"
        if not source.is_file():
            continue
        destination = output / "datastores" / name / "agent.db"
        destination.parent.mkdir(parents=True, exist_ok=True)
        source_connection = sqlite3.connect(f"file:{source}?mode=ro", uri=True)
        destination_connection = sqlite3.connect(destination)
        try:
            source_connection.backup(destination_connection)
        finally:
            destination_connection.close()
            source_connection.close()
        destination.chmod(0o600)
        files.append(destination)
        stores.append(name)
    manifest = {
        "formatVersion": 1,
        "createdAt": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "databaseFormat": "postgresql-custom",
        "dataStores": stores,
        "files": [
            {
                "path": path.relative_to(output).as_posix(),
                "bytes": path.stat().st_size,
                "sha256": digest(path),
            }
            for path in files
        ],
    }
    if args.signing_key:
        manifest["signature"] = {"algorithm": "ssh-ed25519", "namespace": SIGNATURE_NAMESPACE}
    write_private(output / "manifest.json", json.dumps(manifest, indent=2).encode())
    if args.signing_key:
        sign_manifest(output, args.signing_key)
    write_private(output / ".complete", digest(output / "manifest.json").encode())
    print(json.dumps({
        "status": "backed_up", "manifest": str(output / "manifest.json"),
        "files": len(files), "dataStores": stores, "signed": bool(args.signing_key),
    }))


def verified_file(backup: Path, manifest: dict, relative: str) -> Path:
    path = PurePosixPath(relative)
    if path.is_absolute() or ".." in path.parts:
        raise RuntimeError("unsafe backup path")
    entry = next((item for item in manifest["files"] if item["path"] == relative), None)
    if not entry:
        raise RuntimeError(f"backup file is not in manifest: {relative}")
    target = backup
    for component in path.parts:
        target = target / component
        if target.is_symlink():
            raise RuntimeError(f"backup entry contains a symlink: {relative}")
    if not target.is_file():
        raise RuntimeError(f"backup entry is not a regular file: {relative}")
    if target.stat().st_size != entry["bytes"] or digest(target) != entry["sha256"]:
        raise RuntimeError(f"backup integrity mismatch: {relative}")
    return target


def verify(args) -> None:
    backup = Path(args.backup).resolve()
    manifest = load_manifest(backup, args.public_key)
    if manifest.get("formatVersion") != 1:
        raise RuntimeError("unsupported backup format")
    check_manifest_files(backup, manifest)
    dump = verified_file(backup, manifest, "database.pgdump")
    store_file = backup / "datastores" / args.restore_store / "agent.db"
    verified_file(backup, manifest, store_file.relative_to(backup).as_posix())
    container = args.container or f"danmo-sec-restore-{os.getpid()}"
    container_started = False
    processes = []
    try:
        subprocess.check_output([
            "podman", "run", "--rm", "-d", "--name", container,
            "-e", "POSTGRES_USER=danmo_test", "-e", "POSTGRES_PASSWORD=danmo_test_only",
            "-e", "POSTGRES_DB=danmo_sec_restore", "-p", "127.0.0.1::5432", args.image,
        ], text=True)
        container_started = True
        deadline = time.monotonic() + 60
        while time.monotonic() < deadline:
            if subprocess.run(["podman", "exec", container, "psql", "-U", "danmo_test", "-d", "danmo_sec_restore", "-c", "SELECT 1"], capture_output=True).returncode == 0:
                break
            time.sleep(0.25)
        else:
            raise RuntimeError("restore PostgreSQL did not become ready")
        with dump.open("rb") as source:
            subprocess.run([
                "podman", "exec", "-i", container,
                "pg_restore", "--no-owner", "--no-privileges",
                "--username", "danmo_test", "--dbname", "danmo_sec_restore",
            ], stdin=source, check=True)
        address = run("podman", "port", container, "5432/tcp").splitlines()[0]
        with tempfile.TemporaryDirectory() as raw:
            data_dir = Path(raw) / "data"
            data_dir.mkdir()
            destination = data_dir / "agent.db"
            destination.write_bytes(store_file.read_bytes())
            destination.chmod(0o600)
            port = free_port()
            api = f"http://127.0.0.1:{port}"
            env = os.environ.copy()
            env.update({
                "DATABASE_URL": f"postgres://danmo_test:danmo_test_only@{address}/danmo_sec_restore",
                "SEC_DEV_AUTH": "true", "SEC_LISTEN": f"127.0.0.1:{port}",
                "SEC_DATA_DIR": str(data_dir), "SEC_REPOSITORY_ROOT": str(Path(args.repository_root).resolve()),
                "SEC_MODEL_BASE_URL": args.model_base_url, "SEC_MODEL_ID": "restore-verification-unused",
                "SEC_INTEL_AUTO_SYNC": "false", "RUST_LOG": "danmo_sec=info",
            })
            if args.web_dist:
                env["SEC_WEB_DIST"] = str(Path(args.web_dist).resolve())
            log = (Path(raw) / "server.log").open("w")
            server = subprocess.Popen([str(ROOT / "target/debug/danmo-sec-control")], cwd=ROOT, env=env, stdout=log, stderr=log)
            processes.append(server)
            wait_http(f"{api}/healthz")
            wait_http(f"{api}/readyz")
            cli_env = env.copy()
            cli_env.update({"SEC_ORGANIZATION_ID":"org-smoke","SEC_ROLES":"owner,security_operator,reviewer","SEC_SUBJECT":"restore-verifier"})
            cli = ROOT / "target/debug/danmo-sec-cli"
            projects = json.loads(run(str(cli), "--server", api, "project", "list", env=cli_env))
            assert any(item["id"] == args.project for item in projects["items"])
            scan = json.loads(run(str(cli), "--server", api, "scan", "get", "--scan", args.scan, env=cli_env))
            assert scan["status"] == "completed"
            advisory = json.loads(run(str(cli), "--server", api, "advisory", "get", "--advisory", args.advisory, env=cli_env))
            assert advisory["primaryId"] == args.advisory
            exposures = json.loads(run(str(cli), "--server", api, "exposure", "list", "--project", args.project, env=cli_env))
            assert any(item["primaryId"] == args.advisory for item in exposures["items"])
            findings = json.loads(run(str(cli), "--server", api, "findings", "list", "--project", args.project, env=cli_env))
            assert any(item["status"] == "resolved" for item in findings["items"])
            audit = json.loads(run(str(cli), "--server", api, "audit", "list", "--limit", "200", env=cli_env))
            assert audit["items"]
            sources = json.loads(run(str(cli), "--server", api, "intelligence", "sources", env=cli_env))
            assert any(item["status"] == "ready" for item in sources["items"])
            print(json.dumps({
                "status": "restore_verified", "projectId": args.project, "scanId": args.scan,
                "advisory": args.advisory, "auditEvents": len(audit["items"]), "ready": True,
            }))
    finally:
        for process in reversed(processes):
            process.terminate()
        for process in reversed(processes):
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
        if container_started:
            subprocess.run(["podman", "rm", "-f", container], capture_output=True)


def check(args) -> None:
    backup = Path(args.backup).resolve()
    manifest = load_manifest(backup, args.public_key)
    if manifest.get("formatVersion") != 1:
        raise RuntimeError("unsupported backup format")
    check_manifest_files(backup, manifest)
    print(json.dumps({
        "status": "backup_verified", "backup": str(backup),
        "files": len(manifest["files"]), "signed": bool(manifest.get("signature")),
    }))


def completed_backups(root: Path) -> list:
    completed = []
    for candidate in root.iterdir():
        if candidate.is_symlink() or not candidate.is_dir() or not BACKUP_NAME.fullmatch(candidate.name):
            continue
        marker = candidate / ".complete"
        if marker.is_symlink() or not marker.is_file():
            continue
        completed.append(candidate)
    return completed


def prune_backups(root: Path, retain: int) -> list:
    completed = completed_backups(root)
    completed.sort(
        key=lambda path: ((path / ".complete").stat().st_mtime_ns, path.name),
        reverse=True,
    )
    removed = []
    for candidate in completed[retain:]:
        shutil.rmtree(candidate)
        removed.append(candidate.name)
    return removed


def positive_int(value: str) -> int:
    parsed = int(value)
    if parsed <= 0:
        raise argparse.ArgumentTypeError("value must be positive")
    return parsed


def schedule(args) -> None:
    root = Path(args.output_root).resolve()
    root.mkdir(parents=True, exist_ok=True)
    root.chmod(0o700)
    while True:
        started = time.monotonic()
        destination = root / f"backup-{time.strftime('%Y%m%dT%H%M%SZ', time.gmtime())}-{uuid.uuid4().hex[:12]}"
        try:
            cycle_args = argparse.Namespace(**vars(args))
            cycle_args.output = str(destination)
            backup(cycle_args)
            removed = prune_backups(root, args.retain)
            print(json.dumps({
                "status": "backup_cycle_completed", "backup": str(destination),
                "retained": len(completed_backups(root)),
                "removed": removed,
            }), flush=True)
        except Exception as error:
            if destination.is_dir() and not destination.is_symlink():
                shutil.rmtree(destination)
            if args.once:
                raise
            print(json.dumps({"status": "backup_cycle_failed", "errorType": type(error).__name__}), flush=True)
        if args.once:
            return
        time.sleep(max(0.0, args.interval_seconds - (time.monotonic() - started)))


def parser() -> argparse.ArgumentParser:
    root = argparse.ArgumentParser()
    commands = root.add_subparsers(dest="command", required=True)
    backup_parser = commands.add_parser("backup")
    backup_parser.add_argument("--output", required=True)
    backup_parser.add_argument("--container")
    backup_parser.add_argument("--database", default="danmo_sec_test")
    backup_parser.add_argument("--user", default="danmo_test")
    backup_parser.add_argument("--data-store", action="append", default=[])
    backup_parser.add_argument("--signing-key", help="OpenSSH Ed25519 private key")
    backup_parser.set_defaults(handler=backup)
    verify_parser = commands.add_parser("verify")
    verify_parser.add_argument("--backup", required=True)
    verify_parser.add_argument("--public-key", help="Required OpenSSH Ed25519 public key")
    verify_parser.add_argument("--restore-store", required=True)
    verify_parser.add_argument("--repository-root", required=True)
    verify_parser.add_argument("--model-base-url", default="http://127.0.0.1:1/v1")
    verify_parser.add_argument("--web-dist")
    verify_parser.add_argument("--project", required=True)
    verify_parser.add_argument("--scan", required=True)
    verify_parser.add_argument("--advisory", required=True)
    verify_parser.add_argument("--container")
    verify_parser.add_argument("--image", default=DEFAULT_IMAGE)
    verify_parser.set_defaults(handler=verify)
    check_parser = commands.add_parser("check")
    check_parser.add_argument("--backup", required=True)
    check_parser.add_argument("--public-key")
    check_parser.set_defaults(handler=check)
    schedule_parser = commands.add_parser("schedule")
    schedule_parser.add_argument("--output-root", required=True)
    schedule_parser.add_argument("--retain", type=positive_int, default=7)
    schedule_parser.add_argument("--interval-seconds", type=positive_int, default=86400)
    schedule_parser.add_argument("--once", action="store_true")
    schedule_parser.add_argument("--container")
    schedule_parser.add_argument("--database", default="danmo_sec_test")
    schedule_parser.add_argument("--user", default="danmo_test")
    schedule_parser.add_argument("--data-store", action="append", default=[])
    schedule_parser.add_argument("--signing-key")
    schedule_parser.set_defaults(handler=schedule)
    return root


if __name__ == "__main__":
    arguments = parser().parse_args()
    arguments.handler(arguments)