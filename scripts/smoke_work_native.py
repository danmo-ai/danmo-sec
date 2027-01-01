#!/usr/bin/env python3
"""Real Danmo Work process → expert delegation → Danmo Sec MCP acceptance."""

import json
import os
from pathlib import Path
import re
import subprocess
import time
import urllib.error
import urllib.request

from smoke_m0 import IMAGE, PASSWORD, TEMP_PARENT, SmokeDirectory, free_port, run, wait_http

ROOT = Path(__file__).resolve().parent.parent
WORK = ROOT.parent / "danmo-work"
CONTAINER = f"danmo-sec-work-{os.getpid()}"


def api(url: str, method: str = "GET", payload=None):
    data = None if payload is None else json.dumps(payload).encode()
    request = urllib.request.Request(
        url, data=data, method=method,
        headers={"content-type": "application/json"} if data else {},
    )
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            return json.load(response)
    except urllib.error.HTTPError as error:
        raise RuntimeError(f"{method} {url}: {error.code} {error.read().decode()}") from error


def stop_processes(processes) -> None:
    for process in reversed(processes):
        if process.poll() is None:
            process.terminate()
    for process in reversed(processes):
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=5)
    processes.clear()


def main() -> None:
    if not (WORK / "server-rust/Cargo.toml").is_file():
        raise RuntimeError("sibling danmo-work checkout is required")
    processes = []
    container_started = False
    try:
        run("cargo", "build", "-q", "-p", "danmo-sec-control", "-p", "danmo-sec-cli", cwd=ROOT)
        run(
            "cargo", "+1.100.1", "build", "-q", "--manifest-path",
            str(WORK / "server-rust/Cargo.toml"), cwd=WORK,
        )
        with SmokeDirectory(dir=TEMP_PARENT) as raw:
            try:
                temp = Path(raw)
                repo = temp / "repo"
                repo.mkdir()
                (repo / "main.rs").write_text("fn main() { println!(\"authorized fixture\"); }\n")
                run("git", "-C", str(repo), "init", "-q")
                run("git", "-C", str(repo), "config", "user.email", "native-smoke@example.test")
                run("git", "-C", str(repo), "config", "user.name", "Danmo Native Smoke")
                run("git", "-C", str(repo), "add", ".")
                run("git", "-C", str(repo), "commit", "-qm", "native acceptance fixture")

                model_port_file = temp / "model.port"
                model_log = (temp / "model.log").open("w")
                processes.append(subprocess.Popen([
                    "python3", str(ROOT / "scripts/mock_openai.py"),
                    "--port-file", str(model_port_file), "--control-dir", str(temp),
                ], cwd=ROOT, stdout=model_log, stderr=model_log))
                deadline = time.monotonic() + 10
                while not model_port_file.exists() and time.monotonic() < deadline:
                    time.sleep(0.05)
                model_port = int(model_port_file.read_text().strip())
                model_url = f"http://127.0.0.1:{model_port}"

                subprocess.check_output([
                    "podman", "run", "--rm", "-d", "--name", CONTAINER,
                    "-e", "POSTGRES_USER=danmo_test", "-e", f"POSTGRES_PASSWORD={PASSWORD}",
                    "-e", "POSTGRES_DB=danmo_sec_test", "-p", "127.0.0.1::5432", IMAGE,
                ], text=True)
                container_started = True
                deadline = time.monotonic() + 60
                while time.monotonic() < deadline:
                    if subprocess.run([
                        "podman", "exec", CONTAINER, "pg_isready", "-U", "danmo_test", "-d", "danmo_sec_test",
                    ], capture_output=True).returncode == 0:
                        break
                    time.sleep(0.25)
                else:
                    raise RuntimeError("PostgreSQL did not become ready")
                address = run("podman", "port", CONTAINER, "5432/tcp").splitlines()[0]

                sec_port = free_port()
                sec_api = f"http://127.0.0.1:{sec_port}"
                assert sec_port != 7901
                sec_log = (temp / "server.log").open("w")
                sec_env = os.environ.copy()
                sec_env.update({
                    "DATABASE_URL": f"postgres://danmo_test:{PASSWORD}@{address}/danmo_sec_test",
                    "SEC_DEV_AUTH": "true", "SEC_LISTEN": f"127.0.0.1:{sec_port}",
                    "SEC_DATA_DIR": str(temp / "sec-data"), "SEC_REPOSITORY_ROOT": str(temp),
                    "SEC_MODEL_BASE_URL": f"{model_url}/v1", "SEC_MODEL_ID": "smoke-security-model",
                    "SEC_INTEL_AUTO_SYNC": "false", "RUST_LOG": "danmo_sec=info,tower_http=debug",
                })
                processes.append(subprocess.Popen([
                    str(ROOT / "target/debug/danmo-sec-control"),
                ], cwd=ROOT, env=sec_env, stdout=sec_log, stderr=sec_log))
                wait_http(f"{sec_api}/healthz")
                wait_http(f"{sec_api}/readyz")
                cli_env = sec_env.copy()
                cli_env.update({
                    "SEC_ORGANIZATION_ID": "org-native-smoke", "SEC_SUBJECT": "sec-fixture-owner",
                    "SEC_ROLES": "owner,security_operator,reviewer,auditor",
                })
                project = json.loads(run(
                    str(ROOT / "target/debug/danmo-sec-cli"), "--server", sec_api,
                    "project", "create", "--name", "native-acceptance",
                    "--repository-name", "fixture", "--repository-path", "repo", env=cli_env,
                ))
                project_id = project["project"]["id"]

                work_port = free_port()
                work_api = f"http://127.0.0.1:{work_port}/api/v1"
                work_home = temp / "work-home"
                work_data = work_home / "data"
                work_log = (temp / "work.log").open("w")
                work_env = os.environ.copy()
                work_env.update({
                    "PATH": f"{ROOT / 'target/debug'}:{os.environ.get('PATH', '')}",
                    "HOME": str(temp / "isolated-home"),
                    "WORK_HOME": str(work_home), "WORK_DATA_DIR": str(work_data),
                    "WORK_DB_PATH": str(work_home / "work.db"),
                    "WORK_PRODUCT_DB_PATH": str(work_data / "product.db"),
                    "WORK_STORE_DB_PATH": str(work_home / "store.db"),
                    "WORK_CONFIG": str(work_home / "config.yaml"),
                    "WORK_REST_LISTEN": f"127.0.0.1:{work_port}",
                    "WORK_SECRET_KEY": "explicit-native-smoke-test-key-not-a-user-secret",
                    "WORK_MODELS_DEV_BASE_URL": f"{model_url}/models-dev",
                    "SEC_SERVER_URL": sec_api, "SEC_ORGANIZATION_ID": "org-native-smoke",
                    "SEC_SUBJECT": "work-native-acceptance",
                    "SEC_ROLES": "owner,security_operator,reviewer,auditor",
                    "RUST_LOG": "info,danmo_work_server=debug,agent_runtime=debug,agent_mcp=debug,model_client=debug",
                })
                work_env.pop("SEC_ACCESS_TOKEN", None)
                processes.append(subprocess.Popen([
                    str(WORK / "server-rust/target/debug/danmo-work-server"),
                ], cwd=WORK, env=work_env, stdout=work_log, stderr=work_log))
                wait_http(f"{work_api}/health", timeout=120)

                plugins = api(f"{work_api}/plugins")
                plugin = next(item for item in plugins if item["name"] == "danmo-sec")
                assert plugin["builtin"] is True
                agents = api(f"{work_api}/agents")
                assert any(item["id"] == "danmo-sec" for item in agents)
                skills = api(f"{work_api}/skills")
                assert any(item["id"] == "danmo-sec" or item["name"] == "danmo-sec" for item in skills)
                servers = api(f"{work_api}/mcp/servers")
                connector = next(item for item in servers if item["id"] == "danmo-sec")
                assert connector["marketSource"] == "plugin:danmo-sec"
                assert connector["ambientMount"] is False
                assert "SEC_SERVER_URL" not in connector.get("env", "")
                discovered = api(f"{work_api}/mcp/servers/danmo-sec/refresh-tools", "POST", {})["tools"]
                assert len(discovered) == 21
                assert any(item["name"] == "project_list" for item in discovered)

                provider = api(f"{work_api}/model-providers/sec-native-mock", "PUT", {
                    "catalogProviderId": "deepseek", "name": "Explicit Native Mock",
                    "baseUrl": f"{model_url}/v1", "protocol": "openai", "authMethod": "none",
                    "upstreamModelId": "deepseek-chat",
                    "models": [{"name": "deepseek-chat", "enabled": True, "upstreamModelId": "deepseek-chat"}],
                })
                assert provider["hasApiKey"] is False
                models = api(f"{work_api}/models")
                assert any(item["id"] == "sec-native-mock/deepseek-chat" for item in models)

                session = api(f"{work_api}/sessions", "POST", {
                    "content": "Delegate to danmo-sec and list my authorized projects.",
                    "agentId": "team", "modelId": "sec-native-mock/deepseek-chat",
                    "skipAutoTitle": True,
                })
                deadline = time.monotonic() + 90
                approved = set()
                timeline = {}
                while time.monotonic() < deadline:
                    timeline = api(f"{work_api.replace('/api/v1', '/api/v2')}/sessions/{session['id']}/timeline?limit=500")
                    approval_ids = set(re.findall(r'"approvalId"\s*:\s*"([^"]+)"', json.dumps(timeline)))
                    for approval_id in approval_ids - approved:
                        api(f"{work_api}/approvals/{approval_id}/decide", "POST", {
                            "approved": True, "scope": "once",
                        })
                        approved.add(approval_id)
                    turns = api(f"{work_api}/sessions/{session['id']}/turns")
                    root = next((turn for turn in turns if not turn.get("nested", False)), None)
                    if root and root["status"] in ("done", "completed", "failed", "cancelled"):
                        break
                    time.sleep(0.2)
                else:
                    raise RuntimeError(f"Work delegation timed out: {turns}")
                timeline = api(f"{work_api.replace('/api/v1', '/api/v2')}/sessions/{session['id']}/timeline?limit=500")
                assert approved, "read-only MCP call did not exercise the Native approval boundary"
                if root["status"] not in ("done", "completed"):
                    raise RuntimeError(f"Work delegation failed: {turns}; timeline={timeline}")
                child = next((turn for turn in turns if turn.get("agentId") == "danmo-sec"), None)
                assert child and child.get("nested") is True and child["status"] in ("done", "completed")
                evidence = json.dumps(timeline)
                assert "mcp_danmo_sec_project_list" in evidence
                assert project_id in evidence
                print(json.dumps({
                    "status": "passed", "workSessionId": session["id"], "danmoSecProjectId": project_id,
                    "plugin": "builtin", "mcpTools": len(discovered), "expertDelegation": "passed",
                    "credentialInjection": "explicit-development-identity", "approvals": len(approved),
                    "model": "mock-only",
                    "desktopUi": "not-tested",
                }))
            finally:
                stop_processes(processes)
    except Exception:
        root = Path(locals().get("raw", "/"))
        for name in ("work.log", "server.log", "model.log"):
            path = root / name
            if path.exists():
                print(f"--- {name} ---")
                print(path.read_text()[-30000:])
        raise
    finally:
        stop_processes(processes)
        if container_started:
            subprocess.run(["podman", "rm", "-f", CONTAINER], capture_output=True)


if __name__ == "__main__":
    main()