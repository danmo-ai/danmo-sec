import { flushPromises, mount } from "@vue/test-utils";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { ApiClient, Finding, FindingRemediation, FindingRetest } from "../api/client";
import FindingWorkflowPanel from "./FindingWorkflowPanel.vue";

const finding: Finding = {
  id: "fnd-1", organizationId: "org-1", projectId: "prj-1", fingerprint: "fp-1", ruleId: "rule-1",
  title: "Example finding", severity: "high", confidence: "high", evidenceLevel: "code_confirmed", status: "open",
  path: "src/example.ts", line: 10, evidence: "Evidence", prerequisites: "None", impact: "Impact",
  remediation: "Fix", regressionTest: "Regression", firstSeenAt: "2026-12-30T00:00:00Z",
  lastSeenAt: "2026-12-31T00:00:00Z", revision: 7, assignee: null, resolutionNote: null,
  riskExpiresAt: null, updatedAt: "2026-12-31T00:00:00Z", occurrences: [{ id: "occ-1" }, { id: "occ-2" }],
};
const notObserved: FindingRetest = {
  id: "retest-1", organizationId: "org-1", projectId: "prj-1", findingId: "fnd-1", occurrenceId: "occ-2",
  scanId: "scan-1", status: "not_observed", revision: 3, evidence: "CI regression passed",
  createdAt: "2026-12-31T02:00:00Z", updatedAt: "2026-12-31T02:05:00Z", completedAt: "2026-12-31T02:05:00Z",
};
const existingReference: FindingRemediation = {
  id: "rem-1", organizationId: "org-1", projectId: "prj-1", findingId: "fnd-1", kind: "branch",
  externalRef: "fix/example", url: "https://git.example.test/fix/example", status: "ready",
  createdAt: "2026-12-31T01:00:00Z", updatedAt: "2026-12-31T01:00:00Z",
};
const selectStub = {
  props: { modelValue: { type: [String, Number], default: "" } },
  emits: ["update:modelValue"],
  template: `<select :value="modelValue" @change="$emit('update:modelValue', $event.target.value)"><slot /></select>`,
};
const optionStub = {
  props: { value: { type: [String, Number], required: true }, label: { type: String, default: "" } },
  template: `<option :value="value">{{ label }}</option>`,
};

function setup(options: { finding?: Finding; retests?: FindingRetest[] } = {}) {
  const currentFinding = options.finding ?? finding;
  const mocks = {
    listFindingRemediations: vi.fn().mockResolvedValue([existingReference]),
    createFindingRemediation: vi.fn().mockResolvedValue(existingReference),
    listFindingRetests: vi.fn().mockResolvedValue({ items: options.retests ?? [notObserved], nextCursor: null }),
    triageFinding: vi.fn().mockResolvedValue({ ...currentFinding, status: "accepted_risk", revision: 8 }),
    createFindingRetest: vi.fn().mockResolvedValue({ scan: { id: "scan-retest" }, retest: notObserved }),
    resolveFindingRetest: vi.fn().mockResolvedValue({ ...currentFinding, status: "resolved", revision: 9 }),
  };
  const wrapper = mount(FindingWorkflowPanel, {
    props: { client: mocks as unknown as ApiClient, finding: currentFinding },
    global: { stubs: { DqSelect: selectStub, DqOption: optionStub } },
  });
  return { wrapper, mocks };
}
function action(wrapper: ReturnType<typeof mount>, selector: string, text: string) {
  const button = wrapper.findAll(`${selector} button`).find(candidate => candidate.text().includes(text));
  expect(button, `${text} button`).toBeDefined();
  return button!;
}

afterEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

describe("FindingWorkflowPanel", () => {
  it("requires rationale and a future expiry for accepted risk and sends the finding revision", async () => {
    const { wrapper, mocks } = setup();
    await flushPromises();
    const statuses = wrapper.findAll(".triage-form option");
    expect(statuses.map(option => option.attributes("value"))).toEqual(["open", "triaged", "fix_ready", "false_positive", "accepted_risk"]);
    expect(statuses.map(option => option.attributes("value"))).not.toContain("resolved");

    await wrapper.find(".triage-form select").setValue("accepted_risk");
    await action(wrapper, ".triage-form", "保存分诊").trigger("click");
    expect(mocks.triageFinding).not.toHaveBeenCalled();
    expect(wrapper.text()).toContain("接受风险必须填写理由和有效的未来过期时间");

    await wrapper.find(".triage-form textarea").setValue("Accepted for a limited migration window");
    await wrapper.find(".triage-form input[type=datetime-local]").setValue("2099-06-01T12:00");
    await action(wrapper, ".triage-form", "保存分诊").trigger("click");
    await flushPromises();
    expect(mocks.triageFinding).toHaveBeenCalledWith("fnd-1", {
      status: "accepted_risk", assignee: "", note: "Accepted for a limited migration window",
      riskExpiresAt: new Date("2099-06-01T12:00").toISOString(), revision: 7,
    });
    expect(wrapper.emitted("finding-updated")?.[0]?.[0]).toMatchObject({ status: "accepted_risk", revision: 8 });
    expect(wrapper.text()).toContain("分诊已保存");
  });

  it("lists remediation references and rejects non-HTTPS URLs before creating one", async () => {
    const { wrapper, mocks } = setup();
    await flushPromises();
    expect(wrapper.text()).toContain("fix/example");
    const selects = wrapper.findAll(".remediation-form select");
    await selects[0]!.setValue("pull_request");
    await selects[1]!.setValue("in_progress");
    await wrapper.find(".remediation-form input[placeholder^='分支']").setValue("pr-42");
    await wrapper.find(".remediation-form input[type=url]").setValue("http://git.example.test/pr/42");
    await action(wrapper, ".remediation-form", "添加修复关联").trigger("click");
    expect(mocks.createFindingRemediation).not.toHaveBeenCalled();
    expect(wrapper.text()).toContain("必须使用 HTTPS");

    await wrapper.find(".remediation-form input[type=url]").setValue("https://git.example.test/pr/42");
    await action(wrapper, ".remediation-form", "添加修复关联").trigger("click");
    await flushPromises();
    expect(mocks.createFindingRemediation).toHaveBeenCalledWith("fnd-1", {
      kind: "pull_request", externalRef: "pr-42", url: "https://git.example.test/pr/42", status: "in_progress",
    });
    expect(mocks.listFindingRemediations).toHaveBeenCalledTimes(2);
    expect(wrapper.text()).toContain("修复关联已创建");
  });

  it("starts an independent retest with a client UUID and resolves only with reviewer evidence", async () => {
    const randomUUID = vi.fn().mockReturnValue("retest-uuid");
    vi.stubGlobal("crypto", { randomUUID });
    const { wrapper, mocks } = setup();
    await flushPromises();
    expect(wrapper.find(".resolution-form").exists()).toBe(true);

    await wrapper.find(".retest-form select").setValue("occ-2");
    await action(wrapper, ".retest-form", "启动独立复测扫描").trigger("click");
    await flushPromises();
    expect(randomUUID).toHaveBeenCalledOnce();
    expect(mocks.createFindingRetest).toHaveBeenCalledWith("fnd-1", { occurrenceId: "occ-2", idempotencyKey: "retest-uuid" });
    expect(wrapper.text()).toContain("独立复测扫描 scan-retest 已受理");

    await action(wrapper, ".resolution-form", "确认证据并解决").trigger("click");
    expect(mocks.resolveFindingRetest).not.toHaveBeenCalled();
    expect(wrapper.text()).toContain("必须提供回归测试或 CI 证据");
    await wrapper.find(".resolution-form textarea").setValue("CI run 123: regression suite passed on the fixed revision");
    await action(wrapper, ".resolution-form", "确认证据并解决").trigger("click");
    await flushPromises();
    expect(mocks.resolveFindingRetest).toHaveBeenCalledWith("retest-1", {
      revision: 3, evidence: "CI run 123: regression suite passed on the fixed revision",
    });
    expect(wrapper.emitted("finding-updated")?.at(-1)?.[0]).toMatchObject({ status: "resolved", revision: 9 });
    expect(mocks.listFindingRetests).toHaveBeenCalledTimes(3);
  });

  it("sends explicit null for the latest occurrence and hides resolution when the latest retest is running", async () => {
    vi.stubGlobal("crypto", { randomUUID: vi.fn().mockReturnValue("null-occurrence-uuid") });
    const running: FindingRetest = { ...notObserved, id: "retest-new", status: "running", completedAt: null };
    const { wrapper, mocks } = setup({ finding: { ...finding, occurrences: [] }, retests: [running, notObserved] });
    await flushPromises();
    expect(wrapper.find(".resolution-form").exists()).toBe(false);
    await action(wrapper, ".retest-form", "启动独立复测扫描").trigger("click");
    await flushPromises();
    expect(mocks.createFindingRetest).toHaveBeenCalledWith("fnd-1", { occurrenceId: null, idempotencyKey: "null-occurrence-uuid" });
  });
});