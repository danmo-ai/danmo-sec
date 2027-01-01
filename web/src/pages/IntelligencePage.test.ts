import { flushPromises, mount } from "@vue/test-utils";
import { describe, expect, it, vi } from "vitest";
import type { AdvisoryDetail, AdvisorySummary, ApiClient, InventoryResult, SourceStatus } from "../api/client";
import IntelligencePage from "./IntelligencePage.vue";

const source: SourceStatus = {
  source: "osv", status: "failed", cursor: "cursor-123", lastAttemptAt: "2026-12-31T10:00:00Z",
  lastSuccessAt: "2026-12-31T09:00:00Z", sourceModifiedAt: "2026-12-31T08:00:00Z",
  recordsSynced: 42, lastError: "upstream unavailable",
};
const advisory: AdvisorySummary = {
  id: "adv-1", primaryId: "CVE-2026-0001", aliases: ["GHSA-xxxx-yyyy-zzzz"], summary: "Example advisory",
  publishedAt: "2026-12-30T00:00:00Z", modifiedAt: "2026-12-31T00:00:00Z", withdrawnAt: null,
  updatedAt: "2026-12-31T01:00:00Z", sources: ["osv"], knownExploited: true, epssScore: 0.125,
};
const detail: AdvisoryDetail = {
  ...advisory, details: "Detailed advisory text",
  attributions: [{ source: "osv", sourceId: "OSV-1", sourceModifiedAt: null, payloadHash: "abc123", license: "CC-BY-4.0", syncedAt: "2026-12-31T01:00:00Z" }],
  affected: [{ ecosystem: "npm", packageName: "example", purl: "pkg:npm/example", ranges: [{ kind: "semver", events: [{ introduced: "0" }, { fixed: "1.2.3" }], expression: null }], versions: ["1.2.2"] }],
  signals: [{ kind: "cisa_kev", active: true, score: null, percentile: null, observedAt: null, modelVersion: null, data: {} }],
};
const exposure = {
  id: "exp-1", organizationId: "org-1", projectId: "prj-1", advisoryId: "adv-1", primaryId: "CVE-2026-0001",
  ecosystem: "npm", packageName: "example", version: "1.2.2", sourceFile: "package-lock.json", status: "open" as const,
  snapshotId: "snap-1", knownExploited: true, epssScore: 0.125,
  firstSeenAt: "2026-12-31T01:00:00Z", lastSeenAt: "2026-12-31T02:00:00Z", resolvedAt: null,
};
const inventory: InventoryResult = {
  snapshot: { id: "snap-1", organizationId: "org-1", projectId: "prj-1", repositoryRevision: "abc123", dependencies: [], createdAt: "2026-12-31T02:00:00Z" },
  exposures: [exposure], unknownMatches: 0,
};

function setup() {
  const mocks = {
    listIntelligenceSources: vi.fn().mockResolvedValue({ items: [source] }),
    syncIntelligenceSource: vi.fn().mockResolvedValue({ runId: "run-1", source: "osv", status: "running" }),
    listAdvisories: vi.fn().mockResolvedValue({ items: [advisory], nextCursor: null }),
    getAdvisory: vi.fn().mockResolvedValue(detail),
    refreshInventory: vi.fn().mockResolvedValue(inventory),
    listExposures: vi.fn().mockResolvedValue({ items: [exposure], nextCursor: null }),
  };
  const wrapper = mount(IntelligencePage, { props: { client: mocks as unknown as ApiClient, refreshKey: 0 } });
  return { wrapper, mocks };
}

describe("IntelligencePage", () => {
  it("shows source health, opens advisory provenance and requests an incremental sync", async () => {
    const { wrapper, mocks } = setup();
    await flushPromises();
    expect(wrapper.text()).toContain("cursor-123");
    expect(wrapper.text()).toContain("upstream unavailable");
    expect(wrapper.text()).toContain("Exposure 是依赖匹配，不是代码确认的 Finding");

    await wrapper.find("button.advisory-select").trigger("click");
    await flushPromises();
    expect(mocks.getAdvisory).toHaveBeenCalledWith("adv-1");
    expect(wrapper.text()).toContain("Detailed advisory text");
    expect(wrapper.text()).toContain("introduced 0；fixed 1.2.3");
    expect(wrapper.text()).toContain("CC-BY-4.0");

    const sync = wrapper.findAll("button").find(button => button.text().includes("增量同步"));
    expect(sync).toBeDefined();
    await sync!.trigger("click");
    await flushPromises();
    expect(mocks.syncIntelligenceSource).toHaveBeenCalledWith("osv", "incremental");
    expect(wrapper.text()).toContain("run-1");
  });

  it("loads exposures only for the submitted project and refreshes its dependency inventory", async () => {
    const { wrapper, mocks } = setup();
    await flushPromises();
    expect(mocks.listExposures).not.toHaveBeenCalled();
    expect(wrapper.text()).toContain("尚未选择项目");

    await wrapper.find("input").setValue("prj-1");
    const query = wrapper.findAll("button").find(button => button.text().includes("查询 Exposure"));
    expect(query).toBeDefined();
    await query!.trigger("click");
    await flushPromises();
    expect(mocks.listExposures).toHaveBeenCalledWith("prj-1", { limit: 100 });
    expect(wrapper.text()).toContain("package-lock.json");

    const refresh = wrapper.findAll("button").find(button => button.text().includes("刷新依赖清单"));
    expect(refresh).toBeDefined();
    await refresh!.trigger("click");
    await flushPromises();
    expect(mocks.refreshInventory).toHaveBeenCalledWith("prj-1");
    expect(wrapper.text()).toContain("abc123");
    expect(wrapper.text()).toContain("本次 Exposure");
  });
});
