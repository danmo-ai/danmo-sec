import { afterEach, describe, expect, it, vi } from "vitest";
import { ApiClient, type AuthConfig } from "./client";

const config: AuthConfig = {
  serverUrl: "http://sec.test",
  accessToken: "",
  organizationId: "org-test",
  subject: "tester",
  roles: "owner",
};

afterEach(() => vi.unstubAllGlobals());

describe("ApiClient", () => {
  it("uses loopback development headers only without a bearer token", async () => {
    const fetcher = vi.fn().mockResolvedValue(new Response(JSON.stringify({ items: [], nextCursor: null }), { status: 200 }));
    vi.stubGlobal("fetch", fetcher);
    const client = new ApiClient(config);
    expect(await client.listProjects({ limit: 1, cursor: "next cursor" })).toEqual({ items: [], nextCursor: null });
    const [, request] = fetcher.mock.calls[0]! as [string, RequestInit];
    const headers = request.headers as Headers;
    expect(headers.get("x-organization-id")).toBe("org-test");
    expect(headers.get("authorization")).toBeNull();
    expect(String(fetcher.mock.calls[0]![0])).toContain("cursor=next+cursor");
  });

  it("uses bearer auth and propagates Problem Details", async () => {
    const fetcher = vi.fn().mockResolvedValue(new Response(JSON.stringify({
      detail: "The requested resource does not exist in this organization", code: "not_found",
    }), { status: 404 }));
    vi.stubGlobal("fetch", fetcher);
    const client = new ApiClient({ ...config, accessToken: "token" });
    await expect(client.listScans()).rejects.toMatchObject({ status: 404, code: "not_found" });
    const [, request] = fetcher.mock.calls[0]! as [string, RequestInit];
    const headers = request.headers as Headers;
    expect(headers.get("authorization")).toBe("Bearer token");
    expect(headers.get("x-organization-id")).toBeNull();
  });

  it("sends the idempotency key for scan creation", async () => {
    const fetcher = vi.fn().mockResolvedValue(new Response("{}", { status: 202 }));
    vi.stubGlobal("fetch", fetcher);
    await new ApiClient(config).createScan({ engagementId: "eng-1", goal: "review", idempotencyKey: "idem-1" });
    const [, request] = fetcher.mock.calls[0]! as [string, RequestInit];
    expect((request.headers as Headers).get("idempotency-key")).toBe("idem-1");
  });

  it("uses finding workflow routes, revision bodies and retest idempotency", async () => {
    const fetcher = vi.fn().mockImplementation(() => Promise.resolve(new Response("{}", { status: 200 })));
    vi.stubGlobal("fetch", fetcher);
    const client = new ApiClient(config);
    await client.triageFinding("fnd/1", {
      status: "accepted_risk", assignee: "owner", note: "time-limited exception",
      riskExpiresAt: "2027-01-01T00:00:00Z", revision: 4,
    });
    await client.listFindingRemediations("fnd/1");
    await client.createFindingRemediation("fnd/1", {
      kind: "pull_request", externalRef: "pr-1", url: null, status: "ready",
    });
    await client.listFindingRetests("fnd/1");
    await client.createFindingRetest("fnd/1", { occurrenceId: null, idempotencyKey: "retest-key" });
    await client.resolveFindingRetest("retest/1", { revision: 2, evidence: "CI passed" });

    expect(fetcher.mock.calls.map(call => call[0])).toEqual([
      "http://sec.test/v1/findings/fnd%2F1/triage",
      "http://sec.test/v1/findings/fnd%2F1/remediations",
      "http://sec.test/v1/findings/fnd%2F1/remediations",
      "http://sec.test/v1/findings/fnd%2F1/retests?limit=50",
      "http://sec.test/v1/findings/fnd%2F1/retests",
      "http://sec.test/v1/retests/retest%2F1/resolve",
    ]);
    const triageRequest = fetcher.mock.calls[0]![1] as RequestInit;
    expect(JSON.parse(String(triageRequest.body))).toMatchObject({ status: "accepted_risk", revision: 4 });
    const retestRequest = fetcher.mock.calls[4]![1] as RequestInit;
    expect(JSON.parse(String(retestRequest.body))).toEqual({ occurrenceId: null });
    expect((retestRequest.headers as Headers).get("idempotency-key")).toBe("retest-key");
    const resolutionRequest = fetcher.mock.calls[5]![1] as RequestInit;
    expect(JSON.parse(String(resolutionRequest.body))).toEqual({ revision: 2, evidence: "CI passed" });
  });

  it("uses the vulnerability intelligence routes and cursor encoding", async () => {
    const fetcher = vi.fn().mockImplementation(() => Promise.resolve(new Response("{}", { status: 200 })));
    vi.stubGlobal("fetch", fetcher);
    const client = new ApiClient(config);
    await client.syncIntelligenceSource("cisa_kev", "full");
    await client.listAdvisories({ limit: 25, cursor: "next cursor" });
    await client.getAdvisory("CVE-2026-0001/alias");
    await client.refreshInventory("prj/one");
    await client.listExposures("prj/one", { limit: 10, cursor: "next cursor" });
    expect(fetcher.mock.calls.map(call => call[0])).toEqual([
      "http://sec.test/v1/intelligence/sources/cisa_kev/sync?mode=full",
      "http://sec.test/v1/advisories?limit=25&cursor=next+cursor",
      "http://sec.test/v1/advisories/CVE-2026-0001%2Falias",
      "http://sec.test/v1/projects/prj%2Fone/inventory",
      "http://sec.test/v1/projects/prj%2Fone/exposures?limit=10&cursor=next+cursor",
    ]);
    expect((fetcher.mock.calls[0]![1] as RequestInit).method).toBe("POST");
    expect((fetcher.mock.calls[3]![1] as RequestInit).method).toBe("POST");
  });
});
