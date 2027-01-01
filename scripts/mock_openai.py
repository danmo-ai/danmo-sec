#!/usr/bin/env python3
"""Local deterministic OpenAI-compatible server used only by M0 smoke tests."""

import argparse
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import time

import gzip

OTLP_MARKERS = (
    b"http.request", b"scan.execute", b"scan.recover", b"intelligence.sync",
    b"danmo_sec.scan.started", b"danmo_sec.scan.finished", b"danmo_sec.scan.duration_ms",
    b"danmo_sec.intelligence.sync.finished", b"danmo_sec.intelligence.sync.duration_ms",
)


OSV_RECORD = {
    "id": "GHSA-0001",
    "aliases": ["CVE-2026-9001"],
    "summary": "Synthetic smoke advisory",
    "details": "Deterministic local intelligence fixture",
    "published": "2026-12-30T00:00:00Z",
    "modified": "2026-12-31T00:00:00Z",
    "affected": [{
        "package": {"ecosystem": "crates.io", "name": "demo"},
        "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "1.2.0"}]}],
    }],
}


def github_feed() -> dict:
    return {"data": {"securityAdvisories": {
        "nodes": [{
            "ghsaId": "GHSA-0001", "cveId": "CVE-2026-9001",
            "summary": "Synthetic smoke advisory", "description": "Deterministic local fixture",
            "publishedAt": "2026-12-30T00:00:00Z", "updatedAt": "2026-12-31T00:00:00Z", "withdrawnAt": None,
            "vulnerabilities": {
                "nodes": [{"package": {"ecosystem": "RUST", "name": "demo"}, "vulnerableVersionRange": ">= 1.0.0, < 1.2.0", "firstPatchedVersion": {"identifier": "1.2.0"}}],
                "pageInfo": {"hasNextPage": False},
            },
        }],
        "pageInfo": {"hasNextPage": False, "endCursor": "smoke-cursor"},
    }}}


def work_completion(request: dict) -> dict:
    """Deterministic Work team/expert delegation fixture, not a model-quality test."""
    messages = request.get("messages", [])
    completed_tools = {message.get("name") for message in messages if message.get("role") == "tool"}
    available_tools = {
        tool.get("function", {}).get("name") for tool in request.get("tools", [])
    }
    if "delegate_agent" in available_tools:
        if "delegate_agent" in completed_tools:
            choices = [{"message": {"content": "Danmo Sec Native delegation completed."}, "finish_reason": "stop"}]
        else:
            choices = [work_tool_choice(
                "work-delegate", "delegate_agent",
                {"agent_id": "danmo-sec", "goal": "List the authorized Danmo Sec projects and return the structured report."},
            )]
    elif "mcp_danmo_sec_project_list" in available_tools:
        if "read_skill" not in completed_tools:
            choices = [work_tool_choice("work-skill", "read_skill", {"path": "danmo-sec"})]
        elif "mcp_danmo_sec_project_list" not in completed_tools:
            choices = [work_tool_choice("work-projects", "mcp_danmo_sec_project_list", {"limit": 50})]
        else:
            choices = [{"message": {"content": "SUMMARY\nAuthorized projects retrieved.\nSCAN\nNot requested.\nFINDINGS\nNot requested.\nARTIFACTS\nDanmo Sec project_list.\nBLOCKERS\nNone."}, "finish_reason": "stop"}]
    else:
        choices = [{"message": {"content": "Danmo Sec acceptance"}, "finish_reason": "stop"}]
    return {"id": "work-smoke-response", "choices": choices}


def work_tool_choice(call_id: str, name: str, arguments: dict) -> dict:
    return {
        "message": {
            "content": "",
            "tool_calls": [{
                "id": call_id, "type": "function",
                "function": {"name": name, "arguments": json.dumps(arguments)},
            }],
        },
        "finish_reason": "tool_calls",
    }


class Handler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        route = self.path.split("?", 1)[0]
        control_dir = getattr(self.server, "control_dir", None)
        if route == "/github-api/repos/acme/demo":
            self.send_json({"defaultBranch": (control_dir / "github-branch").read_text().strip()})
        elif route.startswith("/github-api/repos/acme/demo/commits/"):
            self.send_json({"sha": (control_dir / "github-revision").read_text().strip()})
        elif route.startswith("/github-archive/acme/demo/tar.gz/"):
            self.send_bytes((control_dir / "github-archive.tar.gz").read_bytes(), "application/gzip")
        elif route == "/feeds/modified_id.csv":
            self.send_bytes(b"2026-12-31T00:00:00Z,crates.io/GHSA-0001\n", "text/csv")
        elif route == "/feeds/vulns/GHSA-0001":
            self.send_json(OSV_RECORD)
        elif route == "/feeds/kev":
            self.send_json({
                "catalogVersion": "2026.12.31", "dateReleased": "2026-12-31T00:00:00Z",
                "vulnerabilities": [{
                    "cveID": "CVE-2026-9001", "vulnerabilityName": "Synthetic smoke advisory",
                    "shortDescription": "Deterministic local fixture", "dateAdded": "2026-12-31",
                    "knownRansomwareCampaignUse": "Unknown",
                }],
            })
        elif route == "/feeds/nvd":
            self.send_json({
                "resultsPerPage": 1, "startIndex": 0, "totalResults": 1,
                "vulnerabilities": [{"cve": {
                    "id": "CVE-2026-9001", "vulnStatus": "Analyzed",
                    "published": "2026-12-30T00:00:00Z", "lastModified": "2026-12-31T00:00:00Z",
                    "descriptions": [{"lang": "en", "value": "NVD deterministic local fixture"}],
                }}],
            })
        elif route == "/feeds/epss":
            content = b"#model_version:v5,score_date:2026-12-31\ncve,epss,percentile\nCVE-2026-9001,0.75,0.9\n"
            self.send_bytes(gzip.compress(content), "application/gzip")
        elif route == "/models-dev/providers/deepseek.json":
            self.send_json({
                "id": "deepseek", "name": "DeepSeek", "env": [],
                "models": {"deepseek-chat": {
                    "id": "deepseek-chat", "name": "DeepSeek Chat", "release_date": "2025-01-01",
                    "modalities": {"input": ["text"], "output": ["text"]},
                    "capabilities": {"tools": {"supported": True}, "reasoning": {"supported": False}},
                    "limit": {"context": 128000, "output": 32768},
                    "api": {"chat-completions": {"base_url": "http://127.0.0.1:1/v1"}},
                    "recommended_api": "chat-completions",
                }},
            })
        elif route == "/otlp/summary":
            self.send_json({"requests": [{
                "path": path,
                "bytes": len(body),
                "markers": [marker.decode() for marker in OTLP_MARKERS if marker in body],
            } for path, body in getattr(self.server, "otlp_requests", [])]})
        else:
            self.send_error(404)

    def do_POST(self) -> None:
        length = int(self.headers.get("content-length", "0"))
        body = self.rfile.read(length)
        if self.path in ("/v1/traces", "/v1/metrics"):
            if self.headers.get("content-type") != "application/x-protobuf" or not body:
                self.send_error(400)
                return
            self.server.otlp_requests.append((self.path, body))
            self.send_bytes(b"", "application/x-protobuf")
            return
        request = json.loads(body or b"{}")
        if request.get("model") == "deepseek-chat":
            control_dir = getattr(self.server, "control_dir", None)
            if control_dir:
                with (control_dir / "work-requests.jsonl").open("a") as target:
                    target.write(json.dumps({
                        "availableTools": [tool.get("function", {}).get("name") for tool in request.get("tools", [])],
                        "completedTools": [message.get("name") for message in request.get("messages", []) if message.get("role") == "tool"],
                    }) + "\n")
            self.send_json(work_completion(request))
            return
        if self.path == "/graphql":
            self.send_json(github_feed())
            return
        tool_names = [message.get("name") for message in request.get("messages", []) if message.get("role") == "tool"]
        if "read_file" in tool_names:
            control_dir = getattr(self.server, "control_dir", None)
            if control_dir and (control_dir / "block-final").exists():
                (control_dir / "final-started").write_text("started")
                while not (control_dir / "final-release").exists():
                    time.sleep(0.05)
            seed_workflow = "seed workflow finding" in json.dumps(request.get("messages", []))
            review = {
                "summary": "Reviewed the committed fixture; no confirmed findings within scope.",
                "findings": [{
                    "ruleId": "CWE-862", "title": "Missing authorization",
                    "severity": "high", "confidence": "high", "evidenceLevel": "code_confirmed",
                    "path": "main.rs", "line": 1,
                    "evidence": "Synthetic workflow-only evidence; not a real detection benchmark",
                    "prerequisites": "test fixture only", "impact": "workflow validation",
                    "remediation": "synthetic remediation", "regressionTest": "synthetic regression evidence",
                }] if seed_workflow else [],
                "open_questions": [],
                "limitations": ["Deterministic smoke fixture only"],
            }
            choices = [{"message": {"content": json.dumps(review)}, "finish_reason": "stop"}]
        else:
            tool_name = "read_file" if tool_names else "read_skill"
            tool_path = "main.rs" if tool_names else "security-review"
            choices = [{
                "message": {
                    "content": "",
                    "tool_calls": [{
                        "id": "smoke-read",
                        "type": "function",
                        "function": {"name": tool_name, "arguments": json.dumps({"path": tool_path})},
                    }],
                },
                "finish_reason": "tool_calls",
            }]
        self.send_json({"id": "smoke-response", "choices": choices})

    def send_json(self, value: dict) -> None:
        self.send_bytes(json.dumps(value).encode(), "application/json")

    def send_bytes(self, body: bytes, content_type: str) -> None:
        self.send_response(200)
        self.send_header("content-type", content_type)
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_args) -> None:
        pass


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, default=0)
    parser.add_argument("--port-file", type=Path, required=True)
    parser.add_argument("--control-dir", type=Path)
    args = parser.parse_args()
    server = ThreadingHTTPServer(("127.0.0.1", args.port), Handler)
    server.control_dir = args.control_dir
    server.otlp_requests = []
    args.port_file.write_text(str(server.server_address[1]))
    server.serve_forever()


if __name__ == "__main__":
    main()