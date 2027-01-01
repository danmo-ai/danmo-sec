import { chromium, expect } from "@playwright/test";
import AxeBuilder from "@axe-core/playwright";
import { mkdir, writeFile } from "node:fs/promises";

const baseUrl = process.argv[2];
const organization = process.argv[3] ?? "org-smoke";
const output = process.argv[4] ?? "out/web";
const workflowProjectId = process.argv[5];
const workflowProjectName = process.argv[6] ?? "smoke";
if (!baseUrl) throw new Error("usage: node scripts/web_e2e.mjs <base-url> [organization] [output-dir]");

await mkdir(output, { recursive: true });
const browser = await chromium.launch({ channel: "chrome", headless: true });
const context = await browser.newContext({ viewport: { width: 1440, height: 1000 } });
const page = await context.newPage();
const pageErrors = [];
const responses = [];
const accessibility = { pages: [], violations: [] };
page.on("pageerror", error => pageErrors.push(error.message));
page.on("console", message => { if (message.type() === "error") pageErrors.push(message.text()); });
page.on("requestfailed", request => pageErrors.push(`request failed: ${request.url()} ${request.failure()?.errorText}`));
page.on("response", response => {
  responses.push(`${response.status()} ${response.url()}`);
  if (response.status() >= 400) pageErrors.push(`HTTP ${response.status()}: ${response.url()}`);
});

async function activateWithKeyboard(locator) {
  await locator.waitFor({ state: "visible" });
  for (let index = 0; index < 60; index += 1) {
    if (await locator.evaluate(element => element === document.activeElement)) {
      await page.keyboard.press("Enter");
      return;
    }
    await page.keyboard.press("Tab");
  }
  throw new Error("keyboard focus did not reach the requested control");
}

async function checkAccessibility(name) {
  const result = await new AxeBuilder({ page })
    .withTags(["wcag2a", "wcag2aa", "wcag21aa"])
    .analyze();
  accessibility.pages.push(name);
  for (const violation of result.violations) {
    accessibility.violations.push({
      page: name,
      id: violation.id,
      impact: violation.impact,
      description: violation.description,
      nodes: violation.nodes.map(node => ({ target: node.target, failureSummary: node.failureSummary })),
    });
  }
}

try {
  await page.goto(baseUrl);
  await checkAccessibility("login");
  await activateWithKeyboard(page.getByRole("tab", { name: "本地开发" }));
  await page.getByLabel("Organization ID").fill(organization);
  await page.getByLabel("Subject").fill("browser-smoke");
  await activateWithKeyboard(page.getByRole("button", { name: "验证并进入控制台" }));
  await expect(page.getByRole("heading", { name: "应用安全，清晰可见" })).toBeVisible();
  await expect(page.getByText("当前项目", { exact: true })).toBeVisible();
  await expect(page.getByText("正在读取安全数据")).toHaveCount(0);
  await checkAccessibility("overview");
  await page.screenshot({ path: `${output}/overview.png`, fullPage: true });

  await activateWithKeyboard(page.getByRole("button", { name: "项目与授权" }));
  await activateWithKeyboard(page.getByRole("button", { name: "新建项目" }));
  const suffix = Date.now().toString(36);
  await page.getByLabel("项目名称", { exact: true }).fill(`browser-${suffix}`);
  await page.getByLabel("仓库名称", { exact: true }).fill(`browser-${suffix}`);
  await page.getByLabel("仓库相对路径").fill("repo");
  const projectResponse = page.waitForResponse(response =>
    response.url().endsWith("/v1/projects") && response.request().method() === "POST",
  );
  await page.getByRole("button", { name: "创建项目", exact: true }).click();
  const createdProject = await (await projectResponse).json();
  expect(createdProject.project.name).toBe(`browser-${suffix}`);
  await expect(page.getByText(createdProject.repository.id)).toBeVisible();
  await checkAccessibility("projects");
  await page.screenshot({ path: `${output}/projects.png`, fullPage: true });

  await page.getByLabel("项目 ID").fill(createdProject.project.id);
  await page.getByRole("textbox", { name: "仓库 ID", exact: true }).fill(createdProject.repository.id);
  const engagementResponse = page.waitForResponse(response =>
    response.url().includes("/engagements") && response.request().method() === "POST",
  );
  await page.getByRole("button", { name: "确认授权范围" }).click();
  const engagement = await (await engagementResponse).json();
  await expect(page.getByText("Engagement 已创建")).toBeVisible();

  await page.getByRole("button", { name: "安全扫描", exact: true }).click();
  await page.getByRole("button", { name: "发起审查" }).click();
  await page.getByLabel("Engagement ID").fill(engagement.id);
  const scanResponse = page.waitForResponse(response =>
    response.url().includes(`/engagements/${engagement.id}/scans`) && response.request().method() === "POST",
  );
  await page.getByRole("button", { name: "开始扫描" }).click();
  const scan = await (await scanResponse).json();
  const row = page.locator(".scan-item").filter({ hasText: scan.id });
  await expect(row).toContainText("已完成", { timeout: 30_000 });
  await row.getByRole("button", { name: "展开扫描详情" }).click();
  await expect(row).toContainText("No confirmed findings", { timeout: 10_000 }).catch(async () => {
    await expect(row).toContainText("no confirmed findings");
  });
  await checkAccessibility("scans");
  await page.screenshot({ path: `${output}/scans.png`, fullPage: true });

  await page.getByRole("button", { name: "漏洞 Finding" }).click();
    if (workflowProjectId) {
    await page.getByLabel("当前项目").click();
    await page.getByRole("option", { name: workflowProjectName, exact: true }).click();
  }
  await expect(page.getByText("Missing authorization", { exact: true })).toBeVisible();
  await page.getByText("Missing authorization", { exact: true }).click();
  await expect(page.locator(".finding-detail")).toContainText("synthetic regression evidence", { ignoreCase: true });
  await expect(page.locator(".finding-workflow")).toContainText("处置工作流");
  await expect(page.locator(".retest-list")).toContainText("CI-WORKFLOW-1");
  await checkAccessibility("findings");
  await page.getByRole("button", { name: "审计事件" }).click();
  await expect(page.locator(".audit-event").filter({ hasText: "scan.completed" }).first()).toBeVisible();
  await checkAccessibility("audit");
  await page.screenshot({ path: `${output}/audit.png`, fullPage: true });

  await page.getByRole("button", { name: "漏洞情报", exact: true }).click();
  await expect(page.getByRole("heading", { name: "漏洞情报", exact: true })).toBeVisible();
  await expect(page.getByRole("button", { name: /CVE-2026-9001/ })).toBeVisible();
  await page.getByRole("button", { name: /CVE-2026-9001/ }).click();
  await expect(page.getByRole("complementary", { name: "Advisory 详情", exact: true })).toContainText("OSV / GHSA-0001");
  await page.getByLabel("项目 ID").fill(createdProject.project.id);
  const inventoryResponse = page.waitForResponse(response =>
    response.url().endsWith(`/v1/projects/${createdProject.project.id}/inventory`) && response.request().method() === "POST",
  );
  await page.getByRole("button", { name: "刷新依赖清单" }).click();
  await (await inventoryResponse).json();
  await expect(page.getByLabel("最新依赖快照")).toBeVisible();
  await expect(page.locator(".exposure-table")).toContainText("CVE-2026-9001");
  await checkAccessibility("intelligence");
  await page.screenshot({ path: `${output}/intelligence.png`, fullPage: true });

  await page.getByRole("button", { name: "总览" }).click();
  await page.setViewportSize({ width: 390, height: 844 });
  await page.screenshot({ path: `${output}/mobile.png`, fullPage: true });
  const overflow = await page.evaluate(() => document.documentElement.scrollWidth > window.innerWidth);
  expect(overflow).toBe(false);
  await writeFile(output + "/accessibility.json", JSON.stringify(accessibility, null, 2));
  expect(accessibility.violations).toEqual([]);
  expect(pageErrors).toEqual([]);
  console.log(JSON.stringify({
    status: "passed",
    projectId: createdProject.project.id,
    engagementId: engagement.id,
    scanId: scan.id,
    screenshots: ["overview.png", "projects.png", "scans.png", "audit.png", "intelligence.png", "mobile.png"],
    keyboard: "passed",
    accessibility: { pages: accessibility.pages, violations: 0 },
    pageErrors,
  }));
} catch (error) {
  await page.screenshot({ path: `${output}/failure.png`, fullPage: true }).catch(() => {});
  console.error("page errors:", pageErrors);
  console.error("responses:", responses);
  console.error((await page.locator("body").textContent().catch(() => ""))?.slice(0, 3000));
  console.error(await page.locator("html").evaluate(node => node.outerHTML.slice(0, 5000)).catch(() => ""));
  throw error;
} finally {
  await browser.close();
}