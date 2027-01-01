#!/usr/bin/env python3
"""Explicit live-public-feed verification for Danmo Sec intelligence connectors."""

import json
import os
from pathlib import Path
import subprocess
import tempfile
import time

from smoke_m0 import free_port, run, wait_http

ROOT = Path(__file__).resolve().parent.parent
CONTAINER = f"danmo-sec-intel-live-{os.getpid()}"
IMAGE = os.environ.get("SEC_TEST_POSTGRES_IMAGE", "docker.m.daocloud.io/library/postgres:16-alpine")
PASSWORD = "danmo_test_only"
CVE = "CVE-2021-44228"


def main() -> None:
    processes = []
    container_started = False
    try:
        run("cargo", "build", "-q", "-p", "danmo-sec-control", "-p", "danmo-sec-cli")
        with tempfile.TemporaryDirectory() as raw:
            temp = Path(raw)
            subprocess.check_output([
                "podman", "run", "--rm", "-d", "--name", CONTAINER,
                "-e", "POSTGRES_USER=danmo_test", "-e", f"POSTGRES_PASSWORD={PASSWORD}",
                "-e", "POSTGRES_DB=danmo_sec_test", "-p", "127.0.0.1::5432", IMAGE,
            ], text=True)
            container_started = True
            deadline = time.monotonic() + 60
            while time.monotonic() < deadline:
                if subprocess.run(["podman", "exec", CONTAINER, "pg_isready", "-U", "danmo_test", "-d", "danmo_sec_test"], capture_output=True).returncode == 0:
                    break
                time.sleep(0.25)
            else:
                raise RuntimeError("PostgreSQL did not become ready")
            address = run("podman", "port", CONTAINER, "5432/tcp").splitlines()[0]
            port = free_port()
            api = f"http://127.0.0.1:{port}"
            log = (temp / "server.log").open("w")
            env = os.environ.copy()
            env.update({
                "DATABASE_URL": f"postgres://danmo_test:{PASSWORD}@{address}/danmo_sec_test",
                "SEC_DEV_AUTH": "true", "SEC_LISTEN": f"127.0.0.1:{port}",
                "SEC_DATA_DIR": str(temp / "data"), "SEC_REPOSITORY_ROOT": str(temp),
                "SEC_MODEL_BASE_URL": "http://127.0.0.1:1/v1", "SEC_MODEL_ID": "unused-live-intelligence",
                "SEC_OSV_IDS": CVE, "SEC_NVD_CVE_ID": CVE, "SEC_INTEL_BATCH_SIZE": "2000",
                "SEC_INTEL_AUTO_SYNC": "false", "RUST_LOG": "danmo_sec=info",
            })
            server = subprocess.Popen([str(ROOT / "target/debug/danmo-sec-control")], cwd=ROOT, env=env, stdout=log, stderr=log)
            processes.append(server)
            wait_http(f"{api}/healthz")
            cli_env = env.copy()
            cli_env.update({"SEC_ORGANIZATION_ID":"org-live-intel","SEC_ROLES":"owner,security_operator,reviewer","SEC_SUBJECT":"live-intel"})
            cli = ROOT / "target/debug/danmo-sec-cli"
            statuses = []
            for source in ("osv", "cisa_kev", "nvd", "epss"):
                run(str(cli), "--server", api, "intelligence", "sync", "--source", source, env=cli_env)
                deadline = time.monotonic() + 300
                while time.monotonic() < deadline:
                    sources = json.loads(run(str(cli), "--server", api, "intelligence", "sources", env=cli_env))
                    current = next(item for item in sources["items"] if item["source"] == source)
                    if current["status"] == "ready":
                        statuses.append(current)
                        break
                    if current["status"] == "failed":
                        raise RuntimeError(f"live {source} sync failed: {current}")
                    time.sleep(0.25)
                else:
                    raise RuntimeError(f"live {source} sync timed out")
            advisory = json.loads(run(str(cli), "--server", api, "advisory", "get", "--advisory", CVE, env=cli_env))
            assert advisory["primaryId"] == CVE
            assert advisory["knownExploited"] is True
            assert advisory["epssScore"] is not None
            assert {item["source"] for item in advisory["attributions"]} == {"osv", "cisa_kev", "nvd", "epss"}
            report = {"status":"passed","advisory":CVE,"sources":statuses,"knownExploited":True,"epssScore":advisory["epssScore"]}
            output = ROOT / "out/intelligence-live.json"
            output.parent.mkdir(parents=True, exist_ok=True)
            output.write_text(json.dumps(report, indent=2))
            print(json.dumps(report))
    except Exception:
        candidate = Path(locals().get("raw", "/")) / "server.log"
        if candidate.exists():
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