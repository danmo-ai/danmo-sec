#!/usr/bin/env python3
"""Run the M0 CLI→API→PostgreSQL→EmbeddedAgent vertical slice and clean up."""

import io
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import tarfile
import tempfile
import time
import urllib.error
import urllib.request
import uuid

ROOT = Path(__file__).resolve().parent.parent
TEMP_PARENT = Path("/private/var/folders/fp/7xf_csb56hvcxrz4rkm0wdn80000gn/T/opencode")
TEMP_PARENT.mkdir(parents=True, exist_ok=True)
CONTAINER = f"danmo-sec-smoke-{os.getpid()}"
IMAGE = os.environ.get("SEC_TEST_POSTGRES_IMAGE", "docker.m.daocloud.io/library/postgres:16-alpine")
PASSWORD = "danmo_test_only"


def run(*args: str, env=None, cwd=ROOT) -> str:
    return subprocess.check_output(args, cwd=cwd, env=env, text=True).strip()


def wait_http(url: str, timeout: float = 90) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=2) as response:
                if response.status == 200:
                    return
        except Exception:
            time.sleep(0.2)
    raise RuntimeError(f"server did not become ready: {url}")


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


class SmokeDirectory(tempfile.TemporaryDirectory):
    def __exit__(self, exc_type, exc, traceback):
        if exc_type is not None:
            root = Path(self.name)
            for name in ("server.log", "model.log", "work.log"):
                path = root / name
                if path.exists():
                    print(f"--- {name} ---")
                    print(path.read_text())
        return super().__exit__(exc_type, exc, traceback)


def main() -> None:
    processes = []
    container_started = False
    try:
        run("cargo", "build", "-q", "-p", "danmo-sec-control", "-p", "danmo-sec-cli")
        with SmokeDirectory(dir=TEMP_PARENT) as raw:
            temp = Path(raw)
            repo = temp / "repo"
            repo.mkdir()
            original = "fn main() { println!(\"authorized fixture\"); }\n"
            (repo / "main.rs").write_text(original)
            lockfile = '[[package]]\nname = "demo"\nversion = "1.1.0"\n'
            (repo / "Cargo.lock").write_text(lockfile)
            run("git", "-C", str(repo), "init", "-q")
            run("git", "-C", str(repo), "config", "user.email", "smoke@example.test")
            run("git", "-C", str(repo), "config", "user.name", "Danmo Smoke")
            run("git", "-C", str(repo), "add", ".")
            run("git", "-C", str(repo), "commit", "-qm", "smoke fixture")
            source_branch = run("git", "-C", str(repo), "symbolic-ref", "--short", "HEAD")
            source_revision = run("git", "-C", str(repo), "rev-parse", "HEAD")
            (temp / "github-branch").write_text(source_branch)
            (temp / "github-revision").write_text(source_revision)
            archive_buffer = io.BytesIO()
            with tarfile.open(fileobj=archive_buffer, mode="w:gz") as archive:
                for name in ("main.rs", "Cargo.lock"):
                    archive.add(repo / name, arcname=f"acme-demo-{source_revision}/{name}")
            (temp / "github-archive.tar.gz").write_bytes(archive_buffer.getvalue())

            model_port_file = temp / "model.port"
            model_log = (temp / "model.log").open("w")
            processes.append(subprocess.Popen(
                ["python3", str(ROOT / "scripts/mock_openai.py"), "--port-file", str(model_port_file), "--control-dir", str(temp)],
                cwd=ROOT, stdout=model_log, stderr=model_log,
            ))
            deadline = time.monotonic() + 10
            while not model_port_file.exists() and time.monotonic() < deadline:
                time.sleep(0.05)
            model_port = model_port_file.read_text().strip()

            subprocess.check_output([
                "podman", "run", "-d", "--name", CONTAINER,
                "-e", "POSTGRES_USER=danmo_test", "-e", f"POSTGRES_PASSWORD={PASSWORD}",
                "-e", "POSTGRES_DB=danmo_sec_test", "-p", "127.0.0.1::5432", IMAGE,
            ], text=True)
            container_started = True
            deadline = time.monotonic() + 60
            while time.monotonic() < deadline:
                ready = subprocess.run([
                    "podman", "exec", CONTAINER, "pg_isready", "-U", "danmo_test", "-d", "danmo_sec_test"
                ], capture_output=True).returncode == 0
                if ready:
                    break
                time.sleep(0.25)
            else:
                raise RuntimeError("PostgreSQL did not become ready")
            address = run("podman", "port", CONTAINER, "5432/tcp").splitlines()[0]

            api_port = free_port()
            api = f"http://127.0.0.1:{api_port}"
            server_log = (temp / "server.log").open("w")
            env = os.environ.copy()
            env.update({
                "DATABASE_URL": f"postgres://danmo_test:{PASSWORD}@{address}/danmo_sec_test",
                "SEC_DEV_AUTH": "true",
                "SEC_LISTEN": f"127.0.0.1:{api_port}",
                "SEC_DATA_DIR": str(temp / "data"),
                "SEC_REPOSITORY_ROOT": str(temp),
                "SEC_MODEL_BASE_URL": f"http://127.0.0.1:{model_port}/v1",
                "SEC_MODEL_ID": "smoke-security-model",
                "SEC_INSTANCE_ID": "smoke-instance-a",
                "SEC_OSV_BASE_URL": f"http://127.0.0.1:{model_port}/feeds",
                "SEC_OSV_API_URL": f"http://127.0.0.1:{model_port}/feeds/vulns",
                "SEC_KEV_URL": f"http://127.0.0.1:{model_port}/feeds/kev",
                "SEC_NVD_URL": f"http://127.0.0.1:{model_port}/feeds/nvd",
                "SEC_EPSS_URL": f"http://127.0.0.1:{model_port}/feeds/epss",
                "SEC_GITHUB_URL": f"http://127.0.0.1:{model_port}/graphql",
                "SEC_GITHUB_TOKEN": "smoke-explicit-token",
                "SEC_GITHUB_API_BASE_URL": f"http://127.0.0.1:{model_port}/github-api",
                "SEC_GITHUB_ARCHIVE_BASE_URL": f"http://127.0.0.1:{model_port}/github-archive",
                "SEC_GITHUB_ALLOW_LOCAL": "true",
                "SEC_WEB_DIST": str(ROOT / "web" / "dist"),
                "SEC_OTEL_EXPORTER_OTLP_ENDPOINT": f"http://127.0.0.1:{model_port}",
                "OTEL_METRIC_EXPORT_INTERVAL": "500",
                "OTEL_BSP_SCHEDULE_DELAY": "500",
                "RUST_LOG": os.environ.get("SEC_SMOKE_RUST_LOG", "danmo_sec=debug,danmo_agent=debug,agent_store=debug,agent_runtime=debug"),
            })
            server_process = subprocess.Popen(
                [str(ROOT / "target/debug/danmo-sec-control")],
                cwd=ROOT, env=env, stdout=server_log, stderr=server_log,
            )
            processes.append(server_process)
            wait_http(f"{api}/healthz")
            with urllib.request.urlopen(f"{api}/", timeout=5) as response:
                html = response.read().decode()
                assert "Danmo Sec" in html and "/assets/" in html

            cli_env = env.copy()
            cli_env.update({
                "SEC_ORGANIZATION_ID": "org-smoke",
                "SEC_ROLES": "owner,security_operator,reviewer",
                "SEC_SUBJECT": "smoke-admin",
            })
            cli = ROOT / "target/debug/danmo-sec-cli"
            project = json.loads(run(
                str(cli), "--server", api, "project", "create", "--name", "smoke",
                "--repository-name", "fixture", "--repository-path", "repo", env=cli_env,
            ))
            engagement = json.loads(run(
                str(cli), "--server", api, "engagement", "create",
                "--project", project["project"]["id"], "--repository", project["repository"]["id"],
                env=cli_env,
            ))
            scan = json.loads(run(
                str(cli), "--server", api, "scan", "run", "--engagement", engagement["id"],
                "--wait", "--timeout-seconds", "60", "--idempotency-key", f"smoke-{uuid.uuid4()}",
                env=cli_env,
            ))
            if scan["status"] != "completed":
                raise RuntimeError(f"scan failed: {scan}")
            sarif_path = temp / "findings.sarif"
            run(
                str(cli), "--server", api, "findings", "sarif", "--project", project["project"]["id"],
                "--output", str(sarif_path), env=cli_env,
            )
            sarif = json.loads(sarif_path.read_text())
            assert sarif["version"] == "2.1.0"
            assert sarif["runs"][0]["results"] == []
            assert (repo / "main.rs").read_text() == original
            assert (repo / "Cargo.lock").read_text() == lockfile
            assert len(scan["repositoryRevision"]) == 40
            assert scan["skillVersion"] == "1.0.0"
            assert len(scan["skillHash"]) == 64
            audit = json.loads(run(
                str(cli), "--server", api, "audit", "list", "--limit", "200", env=cli_env,
            ))
            assert any(event["action"] == "scan.completed" for event in audit["items"])

            github_project = json.loads(run(
                str(cli), "--server", api, "github", "import", "--repository", "acme/demo",
                "--name", "github-import", env=cli_env,
            ))
            github_repository = github_project["repository"]
            assert github_repository["provider"] == "github"
            assert github_repository["externalId"] == "acme/demo"
            assert github_repository["defaultBranch"] == source_branch
            assert github_repository["sourceRevision"] == source_revision
            assert len(github_repository["contentHash"]) == 64
            github_engagement = json.loads(run(
                str(cli), "--server", api, "engagement", "create",
                "--project", github_project["project"]["id"], "--repository", github_repository["id"],
                env=cli_env,
            ))
            github_scan = json.loads(run(
                str(cli), "--server", api, "scan", "run", "--engagement", github_engagement["id"],
                "--wait", "--timeout-seconds", "60", "--idempotency-key", f"github-{uuid.uuid4()}",
                env=cli_env,
            ))
            assert github_scan["status"] == "completed"
            assert github_scan["repositoryRevision"] == github_repository["sourceRevision"]
            imported_main = temp / github_repository["relativePath"] / "main.rs"
            imported_main.write_text("tampered snapshot")
            tampered_import = subprocess.run([
                str(cli), "--server", api, "scan", "run", "--engagement", github_engagement["id"],
                "--idempotency-key", f"github-tamper-{uuid.uuid4()}",
            ], cwd=ROOT, env=cli_env, capture_output=True)
            if tampered_import.returncode == 0:
                raise RuntimeError("modified GitHub snapshot was accepted for scanning")
            imported_main.write_text(original)
            imported_audit = json.loads(run(
                str(cli), "--server", api, "audit", "list", "--limit", "200", env=cli_env,
            ))
            assert any(event["action"] == "github.repository.imported" for event in imported_audit["items"])

            workflow_scan = json.loads(run(
                str(cli), "--server", api, "scan", "run", "--engagement", engagement["id"],
                "--goal", "seed workflow finding", "--wait", "--timeout-seconds", "60",
                "--idempotency-key", f"workflow-{uuid.uuid4()}", env=cli_env,
            ))
            assert workflow_scan["status"] == "completed"
            finding_page = json.loads(run(
                str(cli), "--server", api, "findings", "list", "--project", project["project"]["id"], env=cli_env,
            ))
            finding = finding_page["items"][0]
            triaged = json.loads(run(
                str(cli), "--server", api, "findings", "triage", "--finding", finding["id"],
                "--status", "triaged", "--revision", str(finding["revision"]),
                "--assignee", "security@example.test", "--note", "Workflow fixture is in scope", env=cli_env,
            ))
            assert triaged["status"] == "triaged"
            linked = json.loads(run(
                str(cli), "--server", api, "findings", "link", "--finding", finding["id"],
                "--kind", "work_session", "--reference", "work-session-smoke", "--status", "in_progress", env=cli_env,
            ))
            assert linked["status"] == "in_progress"
            retest_key = f"retest-{uuid.uuid4()}"
            accepted = json.loads(run(
                str(cli), "--server", api, "findings", "retest", "--finding", finding["id"],
                "--idempotency-key", retest_key, env=cli_env,
            ))
            run(
                str(cli), "--server", api, "scan", "follow", "--scan", accepted["scan"]["id"], env=cli_env,
            )
            retests = json.loads(run(
                str(cli), "--server", api, "findings", "retests", "--finding", finding["id"], env=cli_env,
            ))
            current_retest = retests["items"][0]
            assert current_retest["status"] == "not_observed"
            resolved = json.loads(run(
                str(cli), "--server", api, "findings", "resolve", "--retest", current_retest["id"],
                "--revision", str(current_retest["revision"]),
                "--evidence", "Reviewer verified synthetic remediation and regression fixture CI-WORKFLOW-1", env=cli_env,
            ))
            assert resolved["status"] == "resolved"
            for source in ("osv", "cisa_kev", "nvd", "epss", "github_advisory"):
                accepted = json.loads(run(
                    str(cli), "--server", api, "intelligence", "sync", "--source", source, env=cli_env,
                ))
                assert accepted["status"] == "accepted"
                deadline = time.monotonic() + 30
                while time.monotonic() < deadline:
                    sources = json.loads(run(
                        str(cli), "--server", api, "intelligence", "sources", env=cli_env,
                    ))
                    current = next(item for item in sources["items"] if item["source"] == source)
                    if current["status"] == "ready":
                        break
                    if current["status"] == "failed":
                        raise RuntimeError(f"intelligence sync failed for {source}: {current}")
                    time.sleep(0.1)
                else:
                    raise RuntimeError(f"intelligence sync timed out for {source}")
            advisory = json.loads(run(
                str(cli), "--server", api, "advisory", "get", "--advisory", "CVE-2026-9001", env=cli_env,
            ))
            assert advisory["primaryId"] == "CVE-2026-9001"
            assert advisory["knownExploited"] is True
            assert advisory["epssScore"] == 0.75
            assert len(advisory["attributions"]) == 5
            inventory = json.loads(run(
                str(cli), "--server", api, "inventory", "refresh", "--project", project["project"]["id"], env=cli_env,
            ))
            assert inventory["snapshot"]["dependencies"][0]["name"] == "demo"
            assert len(inventory["exposures"]) == 1
            assert inventory["exposures"][0]["status"] == "open"
            assert inventory["exposures"][0]["primaryId"] == "CVE-2026-9001"
            intelligence_telemetry = {
                "intelligence.sync", "danmo_sec.intelligence.sync.finished",
                "danmo_sec.intelligence.sync.duration_ms",
            }
            deadline = time.monotonic() + 20
            while time.monotonic() < deadline:
                with urllib.request.urlopen(f"http://127.0.0.1:{model_port}/otlp/summary", timeout=5) as response:
                    telemetry = json.load(response)["requests"]
                observed = {marker for request in telemetry for marker in request["markers"]}
                if intelligence_telemetry <= observed:
                    break
                time.sleep(0.1)
            else:
                raise RuntimeError(f"intelligence OTLP export incomplete before SIGKILL: {telemetry}")
            (temp / "block-final").touch()
            crash_key = f"crash-{uuid.uuid4()}"
            crashed_scan = json.loads(run(
                str(cli), "--server", api, "scan", "run", "--engagement", github_engagement["id"],
                "--idempotency-key", crash_key, env=cli_env,
            ))
            deadline = time.monotonic() + 30
            while not (temp / "final-started").exists() and time.monotonic() < deadline:
                time.sleep(0.05)
            if not (temp / "final-started").exists():
                raise RuntimeError("model did not reach the blocking final response")
            server_process.kill()
            server_process.wait(timeout=5)
            processes.remove(server_process)
            (temp / "final-release").touch()

            server_process = subprocess.Popen(
                [str(ROOT / "target/debug/danmo-sec-control")],
                cwd=ROOT, env=env, stdout=server_log, stderr=server_log,
            )
            processes.append(server_process)
            wait_http(f"{api}/healthz")
            recovered = json.loads(run(
                str(cli), "--server", api, "scan", "run", "--engagement", github_engagement["id"],
                "--wait", "--timeout-seconds", "60", "--idempotency-key", crash_key,
                env=cli_env,
            ))
            if recovered["status"] != "completed" or recovered["revision"] != 3:
                raise RuntimeError(f"SIGKILL recovery failed: {recovered}")
            assert recovered["id"] == crashed_scan["id"]
            assert recovered["repositoryRevision"] == github_repository["sourceRevision"]
            event_output = run(
                str(cli), "--server", api, "scan", "follow", "--scan", recovered["id"],
                env=cli_env,
            )
            assert "event: scan.completed" in event_output
            assert "event: scan.terminal" in event_output
            for marker in ("block-final", "final-release", "final-started"):
                (temp / marker).unlink(missing_ok=True)
            failover_port = free_port()
            failover_api = f"http://127.0.0.1:{failover_port}"
            failover_env = env.copy()
            failover_env.update({
                "SEC_LISTEN": f"127.0.0.1:{failover_port}",
                "SEC_DATA_DIR": str(temp / "data-b"),
                "SEC_INSTANCE_ID": "smoke-instance-b",
            })
            failover_process = subprocess.Popen(
                [str(ROOT / "target/debug/danmo-sec-control")],
                cwd=ROOT, env=failover_env, stdout=server_log, stderr=server_log,
            )
            processes.append(failover_process)
            wait_http(f"{failover_api}/healthz")

            (temp / "block-final").touch()
            failover_key = f"failover-{uuid.uuid4()}"
            failover_scan = json.loads(run(
                str(cli), "--server", api, "scan", "run", "--engagement", engagement["id"],
                "--idempotency-key", failover_key, env=cli_env,
            ))
            deadline = time.monotonic() + 30
            while not (temp / "final-started").exists() and time.monotonic() < deadline:
                time.sleep(0.05)
            if not (temp / "final-started").exists():
                raise RuntimeError("primary instance did not reach the blocking final response")
            running_on_primary = json.loads(run(
                str(cli), "--server", failover_api, "scan", "get", "--scan", failover_scan["id"],
                env=cli_env,
            ))
            if running_on_primary["status"] != "running":
                raise RuntimeError(f"primary scan was not running before failover: {running_on_primary}")

            server_process.kill()
            server_process.wait(timeout=5)
            processes.remove(server_process)
            (temp / "final-release").touch()
            failover = json.loads(run(
                str(cli), "--server", failover_api, "scan", "run", "--engagement", engagement["id"],
                "--wait", "--timeout-seconds", "90", "--idempotency-key", failover_key,
                env=cli_env,
            ))
            if failover["status"] != "completed" or failover["revision"] != 3:
                raise RuntimeError(f"cross-instance failover failed: {failover}")
            assert failover["id"] == failover_scan["id"]
            assert (repo / "main.rs").read_text() == original
            server_process = failover_process
            api = failover_api
            mcp_env = cli_env.copy()
            mcp_env["SEC_SERVER_URL"] = api
            mcp = subprocess.Popen(
                [str(ROOT / "target/debug/danmo-sec-mcp")],
                cwd=ROOT, env=mcp_env, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                stderr=subprocess.PIPE, text=True,
            )
            requests = [
                {"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}},
                {"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}},
                {"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"scan_list","arguments":{"limit":50}}},
                {"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"exposure_list","arguments":{"projectId":project["project"]["id"]}}},
            ]
            try:
                mcp_stdout, mcp_stderr = mcp.communicate(
                    "".join(json.dumps(request) + "\n" for request in requests), timeout=15,
                )
            finally:
                if mcp.poll() is None:
                    mcp.kill()
            responses = [json.loads(line) for line in mcp_stdout.splitlines() if line.strip()]
            assert len(responses) == 4, mcp_stderr
            assert len(responses[1]["result"]["tools"]) == 21
            assert responses[2]["result"]["isError"] is False
            scan_page = json.loads(responses[2]["result"]["content"][0]["text"])
            assert any(item["id"] == recovered["id"] for item in scan_page["items"])
            exposure_result = json.loads(responses[3]["result"]["content"][0]["text"])
            assert any(item["primaryId"] == "CVE-2026-9001" for item in exposure_result["items"])
            if os.environ.get("SEC_SMOKE_WEB_E2E") == "1":
                print(run(
                    "node", str(ROOT / "web" / "scripts/web_e2e.mjs"), api, "org-smoke",
                    str(ROOT / "out" / "web"), project["project"]["id"], project["project"]["name"], cwd=ROOT / "web",
                ))
            for marker in ("block-final", "final-release", "final-started"):
                (temp / marker).unlink(missing_ok=True)
            (temp / "block-final").touch()
            database_key = f"database-outage-{uuid.uuid4()}"
            database_scan = json.loads(run(
                str(cli), "--server", api, "scan", "run", "--engagement", engagement["id"],
                "--idempotency-key", database_key, env=cli_env,
            ))
            deadline = time.monotonic() + 30
            while not (temp / "final-started").exists() and time.monotonic() < deadline:
                time.sleep(0.05)
            if not (temp / "final-started").exists():
                raise RuntimeError("database-outage scan did not reach the blocking response")
            run("podman", "stop", CONTAINER)
            (temp / "final-release").touch()
            with urllib.request.urlopen(f"{api}/healthz", timeout=5) as response:
                assert response.status == 200
            deadline = time.monotonic() + 30
            while time.monotonic() < deadline:
                try:
                    with urllib.request.urlopen(f"{api}/readyz", timeout=5) as response:
                        ready_status = response.status
                except urllib.error.HTTPError as error:
                    ready_status = error.code
                if ready_status == 503:
                    break
                time.sleep(0.1)
            else:
                raise RuntimeError("readyz did not fail during the PostgreSQL outage")
            run("podman", "start", CONTAINER)
            deadline = time.monotonic() + 60
            while time.monotonic() < deadline:
                ready = subprocess.run([
                    "podman", "exec", CONTAINER, "psql", "-U", "danmo_test", "-d", "danmo_sec_test", "-c", "SELECT 1"
                ], capture_output=True).returncode == 0
                if ready:
                    break
                time.sleep(0.25)
            else:
                raise RuntimeError("PostgreSQL did not restart")
            wait_http(f"{api}/readyz")
            database_recovered = json.loads(run(
                str(cli), "--server", api, "scan", "run", "--engagement", engagement["id"],
                "--wait", "--timeout-seconds", "90", "--idempotency-key", database_key, env=cli_env,
            ))
            if database_recovered["status"] != "completed" or database_recovered["revision"] != 3:
                raise RuntimeError(f"database outage recovery failed: {database_recovered}")
            assert database_recovered["id"] == database_scan["id"]
            telemetry_markers = {
                "http.request", "scan.execute", "scan.recover", "intelligence.sync",
                "danmo_sec.scan.started", "danmo_sec.scan.finished", "danmo_sec.scan.duration_ms",
                "danmo_sec.intelligence.sync.finished", "danmo_sec.intelligence.sync.duration_ms",
            }
            deadline = time.monotonic() + 20
            while time.monotonic() < deadline:
                with urllib.request.urlopen(f"http://127.0.0.1:{model_port}/otlp/summary", timeout=5) as response:
                    telemetry = json.load(response)["requests"]
                observed = {marker for request in telemetry for marker in request["markers"]}
                paths = {request["path"] for request in telemetry if request["bytes"] > 0}
                if telemetry_markers <= observed and paths == {"/v1/traces", "/v1/metrics"}:
                    break
                time.sleep(0.25)
            else:
                raise RuntimeError(f"OTLP export incomplete: paths={paths}, missing={telemetry_markers - observed}")
            server_process.terminate()
            server_process.wait(timeout=5)
            processes.remove(server_process)
            backup_dir = temp / "backup"
            signing_key = temp / "backup-signing-key"
            run("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(signing_key))
            public_key = temp / "backup-signing-key.pub"
            print(run(
                "python3", str(ROOT / "scripts/backup_restore.py"), "backup",
                "--container", CONTAINER, "--output", str(backup_dir),
                "--signing-key", str(signing_key),
                "--data-store", f"data-a={temp / 'data'}",
                "--data-store", f"data-b={temp / 'data-b'}",
            ))
            print(run(
                "python3", str(ROOT / "scripts/backup_restore.py"), "check",
                "--backup", str(backup_dir), "--public-key", str(public_key),
            ))
            tampered_backup = temp / "tampered-backup"
            shutil.copytree(backup_dir, tampered_backup)
            with (tampered_backup / "manifest.json").open("ab") as target:
                target.write(b" ")
            tampered = subprocess.run([
                "python3", str(ROOT / "scripts/backup_restore.py"), "check",
                "--backup", str(tampered_backup), "--public-key", str(public_key),
            ], cwd=ROOT, capture_output=True)
            if tampered.returncode == 0:
                raise RuntimeError("tampered signed backup was accepted")
            print(run(
                "python3", str(ROOT / "scripts/backup_restore.py"), "verify",
                "--backup", str(backup_dir), "--public-key", str(public_key),
                "--restore-store", "data-b",
                "--repository-root", str(temp),
                "--model-base-url", f"http://127.0.0.1:{model_port}/v1",
                "--web-dist", str(ROOT / "web" / "dist"),
                "--project", project["project"]["id"], "--scan", failover["id"],
                "--advisory", "CVE-2026-9001",
            ))
            scheduled_root = temp / "scheduled-backups"
            scheduled_paths = []
            for _ in range(2):
                cycle_output = run(
                    "python3", str(ROOT / "scripts/backup_restore.py"), "schedule", "--once",
                    "--container", CONTAINER, "--output-root", str(scheduled_root), "--retain", "1",
                    "--data-store", f"data-b={temp / 'data-b'}",
                    "--signing-key", str(signing_key),
                )
                print(cycle_output)
                scheduled_paths.append(Path(json.loads(cycle_output.splitlines()[-1])["backup"]))
            scheduled = list(scheduled_root.iterdir())
            if scheduled != [scheduled_paths[-1]]:
                raise RuntimeError(f"backup retention did not keep the latest completed backup: {scheduled}")
            print(run(
                "python3", str(ROOT / "scripts/backup_restore.py"), "check",
                "--backup", str(scheduled[0]), "--public-key", str(public_key),
            ))
            print(json.dumps({
                "status": "passed",
                "scanId": scan["id"],
                "repositoryRevision": scan["repositoryRevision"],
                "findings": 0,
                "auditEvents": len(audit["items"]),
                "sigkillRecovery": "passed",
                "crossInstanceFailover": "passed",
                "intelligence": "passed",
                "findingWorkflow": "passed",
                "githubImport": "local-protocol-passed",
                "databaseRecovery": "passed",
                "openTelemetry": "passed",
                "backupRestore": "passed",
                "backupSignature": "passed",
                "backupScheduling": "passed",
                "mcp": "passed",
                "sse": "passed",
                "chain": "cli>api>postgresql>embedded-agent>sarif",
            }))
    except Exception:
        for name in ("server.log", "model.log"):
            candidate = Path(locals().get("raw", "/")) / name
            if candidate.exists():
                print(f"--- {name} ---")
                print(candidate.read_text())
        raise
    finally:
        for process in reversed(processes):
            process.terminate()
        for process in reversed(processes):
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
        if container_started:
            subprocess.run(["podman", "rm", "-f", CONTAINER], capture_output=True)


if __name__ == "__main__":
    main()