<template>
  <PageHeader eyebrow="VULNERABILITY INTELLIGENCE" title="漏洞情报" description="汇集多来源 Advisory、利用信号和依赖快照，追踪项目 Exposure 与来源新鲜度。">
    <template #action><DqButton :disabled="syncingKey !== ''" @click="reloadVisible"><Refresh :size="14" />刷新情报</DqButton></template>
  </PageHeader>

  <DqAlert v-if="notice" type="success" :title="notice" />
  <DqAlert v-if="operationError" type="error" :title="operationError" />

  <section class="panel">
    <div class="panel-heading"><div><h2>情报来源</h2><p>查看同步游标、最近成功时间与错误；同步受理后按需刷新，不自动轮询</p></div><ListOrdered :size="19" /></div>
    <StatePanel v-if="sources.loading.value" kind="loading" title="正在读取情报来源" />
    <StatePanel v-else-if="sources.error.value" kind="error" title="来源状态加载失败" :description="sources.error.value" @retry="sources.reload" />
    <StatePanel v-else-if="!sources.data.value || sources.data.value.items.length === 0" kind="empty" title="暂无情报来源" description="请检查服务端情报连接器配置。" />
    <div v-else class="table-wrap"><table class="source-table"><thead><tr><th>来源</th><th>状态与最近错误</th><th>同步游标</th><th>最近成功</th><th>记录数</th><th>同步操作</th></tr></thead><tbody>
      <tr v-for="source in sources.data.value.items" :key="source.source">
        <td><strong>{{ sourceLabel(source.source) }}</strong><span class="sub mono">{{ source.source }}</span></td>
        <td><StatusTag :status="source.status" /><span v-if="source.lastError" class="sub source-error">{{ source.lastError }}</span><span v-else-if="source.lastAttemptAt" class="sub">最近尝试 {{ formatDate(source.lastAttemptAt) }}</span></td>
        <td><code class="cursor-value" :title="source.cursor ?? undefined">{{ source.cursor || "—" }}</code><span class="sub">来源更新 {{ formatDate(source.sourceModifiedAt) }}</span></td>
        <td>{{ formatDate(source.lastSuccessAt) }}</td>
        <td class="mono">{{ source.recordsSynced }}</td>
        <td><div class="sync-actions"><DqButton size="sm" :loading="syncingKey === source.source + ':incremental'" :disabled="syncingKey !== '' || source.status === 'running'" @click="syncSource(source.source, 'incremental')"><Play :size="13" />增量同步</DqButton><DqButton size="sm" :loading="syncingKey === source.source + ':full'" :disabled="syncingKey !== '' || source.status === 'running'" @click="syncSource(source.source, 'full')">全量对账</DqButton></div></td>
      </tr>
    </tbody></table></div>
  </section>

  <div class="intelligence-grid">
    <section class="panel">
      <div class="panel-heading"><div><h2>Advisory 目录</h2><p>规范化行业漏洞情报；选择一条记录查看来源与受影响范围</p></div><FileText :size="19" /></div>
      <StatePanel v-if="advisories.loading.value" kind="loading" title="正在读取 Advisory" />
      <StatePanel v-else-if="advisories.error.value" kind="error" title="Advisory 加载失败" :description="advisories.error.value" @retry="advisories.reload" />
      <StatePanel v-else-if="!advisories.data.value || advisories.data.value.items.length === 0" kind="empty" title="暂无 Advisory" description="运行来源同步并刷新后，规范化漏洞记录会显示在这里。" />
      <div v-else class="table-wrap"><table class="advisory-table"><thead><tr><th>Advisory</th><th>摘要</th><th>来源</th><th>利用信号</th><th>更新时间</th></tr></thead><tbody>
        <tr v-for="advisory in advisories.data.value.items" :key="advisory.id" :class="{ 'selected-row': selectedAdvisoryId === advisory.id }">
          <td><button class="advisory-select mono" type="button" :aria-pressed="selectedAdvisoryId === advisory.id" @click="selectedAdvisoryId = advisory.id"><strong>{{ advisory.primaryId }}</strong><span v-if="advisory.aliases.length" class="sub">{{ advisory.aliases.join(" · ") }}</span></button></td>
          <td class="advisory-summary">{{ advisory.summary }}</td>
          <td>{{ advisory.sources.map(sourceLabel).join("、") }}</td>
          <td><div class="signal-tags"><DqTag v-if="advisory.knownExploited" type="danger" size="sm">已知利用</DqTag><span v-if="advisory.epssScore !== null" class="mono">EPSS {{ formatScore(advisory.epssScore) }}</span><DqTag v-if="advisory.withdrawnAt" type="neutral" size="sm">已撤回</DqTag><span v-if="!advisory.knownExploited && advisory.epssScore === null && !advisory.withdrawnAt">—</span></div></td>
          <td>{{ formatDate(advisory.updatedAt) }}</td>
        </tr>
      </tbody></table></div>
    </section>

    <aside v-if="selectedAdvisoryId" class="panel intelligence-detail" aria-label="Advisory 详情">
      <div class="detail-heading"><span class="eyebrow">ADVISORY DETAIL</span><DqIconButton label="关闭 Advisory 详情" size="sm" @click="selectedAdvisoryId = ''"><Close :size="15" /></DqIconButton></div>
      <StatePanel v-if="detail.loading.value" kind="loading" title="正在读取 Advisory 详情" />
      <StatePanel v-else-if="detail.error.value" kind="error" title="详情加载失败" :description="detail.error.value" @retry="detail.reload" />
      <StatePanel v-else-if="!detail.data.value" kind="empty" title="详情不可用" />
      <template v-else>
        <h2>{{ detail.data.value.primaryId }}</h2>
        <p v-if="detail.data.value.aliases.length" class="detail-aliases mono">{{ detail.data.value.aliases.join(" · ") }}</p>
        <p class="detail-summary">{{ detail.data.value.summary }}</p>
        <dl class="detail-metadata"><div><dt>发布</dt><dd>{{ formatDate(detail.data.value.publishedAt) }}</dd></div><div><dt>修改</dt><dd>{{ formatDate(detail.data.value.modifiedAt) }}</dd></div><div><dt>撤回</dt><dd>{{ formatDate(detail.data.value.withdrawnAt) }}</dd></div><div><dt>收录更新</dt><dd>{{ formatDate(detail.data.value.updatedAt) }}</dd></div></dl>
        <section><h3>详细说明</h3><p class="detail-copy">{{ detail.data.value.details || "—" }}</p></section>
        <section><h3>受影响包</h3><StatePanel v-if="detail.data.value.affected.length === 0" kind="empty" title="未提供受影响包范围" /><template v-else><article v-for="(item, index) in detail.data.value.affected" :key="item.purl || item.ecosystem + ':' + item.packageName + ':' + index" class="affected-item"><strong>{{ item.ecosystem }} / {{ item.packageName }}</strong><code v-if="item.purl">{{ item.purl }}</code><p v-if="item.versions.length">版本：{{ item.versions.join("、") }}</p><p v-for="(range, rangeIndex) in item.ranges" :key="rangeIndex">{{ range.kind }}<template v-if="range.expression"> · {{ range.expression }}</template><template v-if="range.events?.length"> · {{ formatRangeEvents(range.events) }}</template></p></article></template></section>
        <section><h3>利用与风险信号</h3><StatePanel v-if="detail.data.value.signals.length === 0" kind="empty" title="暂无额外信号" /><template v-else><article v-for="(signal, index) in detail.data.value.signals" :key="signal.kind + index" class="signal-item"><div><strong class="mono">{{ signal.kind }}</strong><DqTag :type="signal.active ? 'danger' : 'neutral'" size="sm">{{ signal.active ? "active" : "inactive" }}</DqTag></div><p>Score {{ formatScore(signal.score) }} · Percentile {{ formatScore(signal.percentile) }}</p><p>观测 {{ formatDate(signal.observedAt) }}<template v-if="signal.modelVersion"> · 模型 {{ signal.modelVersion }}</template></p></article></template></section>
        <section><h3>来源归属</h3><article v-for="attribution in detail.data.value.attributions" :key="attribution.source + ':' + attribution.sourceId" class="attribution-item"><strong>{{ sourceLabel(attribution.source) }} / {{ attribution.sourceId }}</strong><dl><div><dt>来源修改</dt><dd>{{ formatDate(attribution.sourceModifiedAt) }}</dd></div><div><dt>同步时间</dt><dd>{{ formatDate(attribution.syncedAt) }}</dd></div><div><dt>License</dt><dd>{{ attribution.license || "—" }}</dd></div><div><dt>Payload Hash</dt><dd class="mono hash-value" :title="attribution.payloadHash">{{ attribution.payloadHash }}</dd></div></dl></article></section>
      </template>
    </aside>
  </div>

  <DqAlert class="exposure-caveat" type="warning" title="Exposure 是依赖匹配，不是代码确认的 Finding">依赖快照与 Advisory 范围匹配只表示潜在暴露；可达性、实际利用条件和代码证据仍需另行验证。</DqAlert>
  <section class="panel exposure-panel">
    <div class="panel-heading"><div><h2>项目依赖 Exposure</h2><p>从项目仓库刷新依赖快照，或读取已有快照的匹配结果</p></div><Box :size="19" /></div>
    <form class="inventory-form" @submit.prevent="loadExposures">
      <label>项目 ID<DqInput v-model="projectId" required placeholder="prj_…" /></label>
      <div class="inventory-actions"><DqButton type="primary" :disabled="inventoryBusy || !projectId.trim()" @click="loadExposures">查询 Exposure</DqButton><DqButton :loading="inventoryBusy" :disabled="inventoryBusy || !projectId.trim()" @click="refreshInventory"><Refresh :size="14" />刷新依赖清单</DqButton></div>
    </form>
    <div v-if="inventory" class="inventory-summary" aria-label="最新依赖快照"><dl><div><dt>快照 ID</dt><dd class="mono">{{ inventory.snapshot.id }}</dd></div><div><dt>仓库 Revision</dt><dd class="mono">{{ inventory.snapshot.repositoryRevision }}</dd></div><div><dt>依赖数</dt><dd>{{ inventory.snapshot.dependencies.length }}</dd></div><div><dt>本次 Exposure</dt><dd>{{ inventory.exposures.length }}</dd></div><div><dt>未知匹配</dt><dd>{{ inventory.unknownMatches }}</dd></div><div><dt>创建时间</dt><dd>{{ formatDate(inventory.snapshot.createdAt) }}</dd></div></dl></div>
    <StatePanel v-if="!loadedProjectId" kind="empty" title="尚未选择项目" description="输入项目 ID 后查询 Exposure；刷新依赖清单会读取服务端仓库并创建新快照。" />
    <StatePanel v-else-if="exposures.loading.value" kind="loading" title="正在读取项目 Exposure" />
    <StatePanel v-else-if="exposures.error.value" kind="error" title="Exposure 加载失败" :description="exposures.error.value" @retry="exposures.reload" />
    <StatePanel v-else-if="!exposures.data.value || exposures.data.value.items.length === 0" kind="empty" title="当前项目没有依赖匹配" description="这不代表项目不存在漏洞；请确认依赖解析覆盖范围，并结合代码审查 Finding 判断。" />
    <div v-else class="table-wrap"><table class="exposure-table"><thead><tr><th>Advisory</th><th>依赖与版本</th><th>来源文件</th><th>状态</th><th>利用信号</th><th>最近匹配</th></tr></thead><tbody>
      <tr v-for="exposure in exposures.data.value.items" :key="exposure.id"><td><strong class="mono">{{ exposure.primaryId }}</strong><span class="sub mono">{{ exposure.advisoryId }}</span></td><td><strong>{{ exposure.ecosystem }} / {{ exposure.packageName }}</strong><span class="sub mono">{{ exposure.version }}</span></td><td class="mono">{{ exposure.sourceFile }}</td><td><StatusTag :status="exposure.status" /><span class="sub mono">{{ exposure.snapshotId }}</span></td><td><div class="signal-tags"><DqTag v-if="exposure.knownExploited" type="danger" size="sm">已知利用</DqTag><span v-if="exposure.epssScore !== null" class="mono">EPSS {{ formatScore(exposure.epssScore) }}</span><span v-if="!exposure.knownExploited && exposure.epssScore === null">—</span></div></td><td>{{ formatDate(exposure.lastSeenAt) }}<span class="sub">首次 {{ formatDate(exposure.firstSeenAt) }}</span><span v-if="exposure.resolvedAt" class="sub">解决 {{ formatDate(exposure.resolvedAt) }}</span></td></tr>
    </tbody></table></div>
  </section>
</template>

<script setup lang="ts">
import { ref } from "vue";
import { Box, Close, Document as FileText, ListOrdered, Play, Refresh } from "@danqing/dq-ui";
import { DqAlert, DqButton, DqIconButton, DqInput, DqTag } from "@danqing/dq-ui";
import type { AdvisoryDetail, ApiClient, IntelligenceSource, InventoryResult, RangeEvent, SyncMode } from "../api/client";
import PageHeader from "../components/PageHeader.vue";
import StatePanel from "../components/StatePanel.vue";
import StatusTag from "../components/StatusTag.vue";
import { formatDate } from "../components/format";
import { useApi } from "../composables/useApi";

const props = defineProps<{ client: ApiClient; refreshKey: number }>();
const emptyPage = { items: [], nextCursor: null };
const sources = useApi(() => props.client.listIntelligenceSources(), [() => props.refreshKey]);
const advisories = useApi(() => props.client.listAdvisories({ limit: 50 }), [() => props.refreshKey]);
const selectedAdvisoryId = ref("");
const detail = useApi<AdvisoryDetail | null>(
  () => selectedAdvisoryId.value ? props.client.getAdvisory(selectedAdvisoryId.value) : Promise.resolve(null),
  [() => props.refreshKey, () => selectedAdvisoryId.value],
);
const projectId = ref("");
const loadedProjectId = ref("");
const exposures = useApi(
  () => loadedProjectId.value ? props.client.listExposures(loadedProjectId.value, { limit: 100 }) : Promise.resolve(emptyPage),
  [() => props.refreshKey, () => loadedProjectId.value],
);
const syncingKey = ref("");
const inventoryBusy = ref(false);
const inventory = ref<InventoryResult | null>(null);
const notice = ref("");
const operationError = ref("");
const sourceLabels: Record<IntelligenceSource, string> = {
  osv: "OSV", cve_list: "CVE List", cisa_kev: "CISA KEV", nvd: "NVD", epss: "EPSS", github_advisory: "GitHub Advisory",
};

function sourceLabel(source: IntelligenceSource): string { return sourceLabels[source]; }
function formatScore(score?: number | null): string { return score === null || score === undefined ? "—" : score.toFixed(4); }
function formatRangeEvents(events: RangeEvent[]): string {
  return events.map(event => Object.entries(event).map(([kind, version]) => `${kind} ${version}`).join(" ")).join("；");
}
function errorMessage(cause: unknown, fallback: string): string { return cause instanceof Error ? cause.message : fallback; }

async function reloadVisible() {
  operationError.value = "";
  await Promise.all([
    sources.reload(), advisories.reload(), detail.reload(),
    loadedProjectId.value ? exposures.reload() : Promise.resolve(),
  ]);
}

async function syncSource(source: IntelligenceSource, mode: SyncMode) {
  syncingKey.value = `${source}:${mode}`;
  notice.value = "";
  operationError.value = "";
  try {
    const accepted = await props.client.syncIntelligenceSource(source, mode);
    notice.value = `${sourceLabel(source)} ${mode === "full" ? "全量对账" : "增量同步"}已受理（${accepted.runId}）；请按需刷新状态。`;
    await sources.reload();
  } catch (cause) {
    operationError.value = errorMessage(cause, "同步请求失败");
  } finally {
    syncingKey.value = "";
  }
}

async function loadExposures() {
  const id = projectId.value.trim();
  operationError.value = "";
  notice.value = "";
  if (!id) { operationError.value = "请输入项目 ID"; return; }
  if (loadedProjectId.value === id) await exposures.reload();
  else {
    inventory.value = null;
    loadedProjectId.value = id;
  }
}

async function refreshInventory() {
  const id = projectId.value.trim();
  if (!id) { operationError.value = "请输入项目 ID"; return; }
  inventoryBusy.value = true;
  operationError.value = "";
  notice.value = "";
  try {
    inventory.value = await props.client.refreshInventory(id);
    notice.value = `依赖快照 ${inventory.value.snapshot.id} 已创建；Exposure 仅为依赖匹配结果。`;
    if (loadedProjectId.value === id) await exposures.reload();
    else loadedProjectId.value = id;
  } catch (cause) {
    operationError.value = errorMessage(cause, "依赖清单刷新失败");
  } finally {
    inventoryBusy.value = false;
  }
}
</script>

<style scoped>
.source-table { min-width: 1040px; }
.advisory-table { min-width: 760px; }
.exposure-table { min-width: 960px; }
.source-error { color: #a32323 !important; max-width: 260px; white-space: normal; line-height: 1.55; }
.cursor-value { display: block; max-width: 210px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; color: var(--sec-muted); font-size: 10px; }
.sync-actions { display: flex; justify-content: flex-end; gap: 6px; }
.intelligence-grid { display: grid; grid-template-columns: minmax(0, 1fr) minmax(340px, 440px); gap: 18px; align-items: start; margin-top: 18px; }
.intelligence-grid > .panel { margin-top: 0; }
.intelligence-grid > .panel:only-child { grid-column: 1 / -1; }
.advisory-select { display: block; width: 100%; padding: 0; border: 0; background: transparent; color: var(--sec-accent); text-align: left; }
.advisory-select strong { color: var(--sec-accent); }
.advisory-select .sub { color: var(--sec-faint); overflow-wrap: anywhere; }
.advisory-summary { min-width: 220px; max-width: 420px; line-height: 1.6; }
.signal-tags { display: flex; flex-wrap: wrap; justify-content: flex-end; align-items: center; gap: 6px; font-size: 9px; }
.intelligence-detail { padding: 20px; max-height: calc(100vh - 90px); overflow-y: auto; }
.detail-heading { display: flex; justify-content: space-between; align-items: center; gap: 12px; }
.detail-heading .eyebrow { margin: 0; }
.intelligence-detail h2 { margin-top: 15px; font-size: 19px; overflow-wrap: anywhere; }
.detail-aliases { margin-top: 8px; color: var(--sec-muted); font-size: 10px; overflow-wrap: anywhere; }
.detail-summary { margin-top: 14px; color: var(--sec-ink); font-size: 12px; line-height: 1.7; }
.detail-metadata { display: grid; grid-template-columns: 1fr 1fr; gap: 13px; padding: 16px 0; margin: 0; border-bottom: 1px solid var(--sec-line); }
.intelligence-detail section { margin-top: 18px; }
.intelligence-detail section > h3 { margin-bottom: 9px; font-size: 11px; }
.detail-copy { color: var(--sec-muted); font-size: 11px; line-height: 1.75; white-space: pre-wrap; overflow-wrap: anywhere; }
.intelligence-detail .state { min-height: 100px; padding: 18px 8px; }
.affected-item, .signal-item, .attribution-item { padding: 12px; border: 1px solid var(--dq-border-subtle); border-radius: var(--dq-radius-control); background: var(--dq-fill-dimmer); }
.affected-item + .affected-item, .signal-item + .signal-item, .attribution-item + .attribution-item { margin-top: 8px; }
.affected-item strong, .attribution-item strong { display: block; color: var(--sec-ink); font-size: 11px; overflow-wrap: anywhere; }
.affected-item code { display: block; margin-top: 7px; color: var(--sec-accent); font-size: 9px; overflow-wrap: anywhere; }
.affected-item p, .signal-item p { margin-top: 7px; color: var(--sec-muted); font-size: 10px; line-height: 1.6; overflow-wrap: anywhere; }
.signal-item > div { display: flex; justify-content: space-between; align-items: center; gap: 10px; }
.attribution-item dl { display: grid; grid-template-columns: 1fr 1fr; gap: 11px; margin: 12px 0 0; }
.hash-value { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.exposure-caveat { margin-top: 18px; }
.exposure-panel { margin-top: 18px; }
.inventory-form { display: grid; grid-template-columns: minmax(240px, 1fr) auto; align-items: end; gap: 14px; padding: 18px 20px; border-bottom: 1px solid var(--dq-border-subtle); }
.inventory-form label { display: grid; gap: 7px; color: var(--dq-label-secondary); font-size: 12px; font-weight: 650; }
.inventory-actions { display: flex; gap: 8px; }
.inventory-summary { padding: 16px 20px; background: var(--dq-fill-dimmer); border-bottom: 1px solid var(--sec-line); }
.inventory-summary dl { display: grid; grid-template-columns: repeat(3, 1fr); gap: 14px; margin: 0; }
@media (max-width: 1180px) {
  .intelligence-grid { grid-template-columns: 1fr; }
  .intelligence-detail { max-height: none; }
}
@media (max-width: 650px) {
  .inventory-form { grid-template-columns: 1fr; }
  .inventory-actions { flex-wrap: wrap; }
  .inventory-summary dl { grid-template-columns: 1fr 1fr; }
}
</style>
