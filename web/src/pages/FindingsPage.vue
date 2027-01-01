<template>
  <PageHeader eyebrow="FINDINGS & EVIDENCE" title="漏洞 Finding" description="只展示符合证据契约的安全问题；审查源码位置、影响、修复建议和回归测试。"><template #action><DqButton :disabled="!projectId" @click="exportSarif"><Download :size="14" />导出 SARIF</DqButton></template></PageHeader>
  <section class="toolbar"><label>当前项目<DqSelect v-model="projectId" placeholder="选择项目"><DqOption v-for="project in projects.data.value?.items" :key="project.id" :value="project.id" :label="project.name" /></DqSelect></label><span>证据等级与模型置信度独立展示</span></section>
  <DqAlert v-if="notice" type="success" :title="notice" />
  <StatePanel v-if="findings.loading.value" kind="loading" title="正在读取 Finding" /><StatePanel v-else-if="findings.error.value" kind="error" title="加载失败" :description="findings.error.value" @retry="findings.reload" />
  <StatePanel v-else-if="!findings.data.value || findings.data.value.items.length === 0" kind="empty" title="当前范围内没有正式 Finding" description="这不代表项目整体安全；请结合扫描范围和 LIMITATIONS 判断覆盖情况。" />
  <div v-else class="finding-layout"><section class="panel finding-list"><div class="table-wrap"><table><thead><tr><th>严重度</th><th>问题</th><th>位置</th><th>证据</th><th>状态</th></tr></thead><tbody><tr v-for="finding in findings.data.value.items" :key="finding.id" class="clickable-row" :class="{ 'selected-row': selected?.id === finding.id }" @click="selected = finding"><td><SeverityTag :severity="finding.severity" /></td><td><strong>{{ finding.title }}</strong><span class="sub mono">{{ finding.ruleId }} · {{ finding.confidence }} confidence</span></td><td class="mono">{{ finding.path }}:{{ finding.line }}</td><td>{{ finding.evidenceLevel }}</td><td><StatusTag :status="finding.status" /></td></tr></tbody></table></div></section>
    <aside v-if="selected" class="finding-detail panel"><div class="finding-detail-heading"><SeverityTag :severity="selected.severity" /><DqIconButton label="关闭详情" size="sm" @click="selected = null"><Close :size="15" /></DqIconButton></div><h2>{{ selected.title }}</h2><p class="mono detail-path">{{ selected.path }}:{{ selected.line }}</p><dl><div><dt>规则</dt><dd>{{ selected.ruleId }}</dd></div><div><dt>证据等级</dt><dd>{{ selected.evidenceLevel }}</dd></div><div><dt>最近发现</dt><dd>{{ formatDate(selected.lastSeenAt) }}</dd></div><div><dt>Occurrence</dt><dd>{{ selected.occurrences.length }}</dd></div></dl><section><h3>证据与可达路径</h3><p>{{ selected.evidence }}</p></section><section><h3>利用前提</h3><p>{{ selected.prerequisites }}</p></section><section><h3>安全影响</h3><p>{{ selected.impact }}</p></section><section><h3>最小修复</h3><p>{{ selected.remediation }}</p></section><section><h3>回归测试</h3><p>{{ selected.regressionTest }}</p></section><FindingWorkflowPanel :client="props.client" :finding="selected" @finding-updated="updateSelectedFinding" /></aside>
  </div>
  <div class="evidence-note"><FileText :size="16" />“未发现问题”仅适用于本次审查范围，不代表代码整体安全。</div>
</template>
<script setup lang="ts">
import { ref, watch } from "vue";
import { Close, Download, Document as FileText } from "@danqing/dq-ui";
import { DqAlert, DqButton, DqIconButton, DqOption, DqSelect } from "@danqing/dq-ui";
import { downloadJson, type ApiClient, type Finding } from "../api/client";
import FindingWorkflowPanel from "../components/FindingWorkflowPanel.vue";
import PageHeader from "../components/PageHeader.vue";
import SeverityTag from "../components/SeverityTag.vue";
import StatePanel from "../components/StatePanel.vue";
import StatusTag from "../components/StatusTag.vue";
import { formatDate } from "../components/format";
import { useApi } from "../composables/useApi";
const props = defineProps<{ client: ApiClient; refreshKey: number }>();
const projects = useApi(() => props.client.listProjects(), [() => props.refreshKey]);
const projectId = ref("");
const selected = ref<Finding | null>(null);
const notice = ref("");
watch(projects.data, current => {
  if (!projectId.value && current?.items[0]) projectId.value = current.items[0].id;
});
const findings = useApi(
  () => projectId.value ? props.client.listFindings(projectId.value) : Promise.resolve({ items: [], nextCursor: null }),
  [() => props.refreshKey, () => projectId.value],
);
async function updateSelectedFinding(finding: Finding) {
  selected.value = finding;
  await findings.reload({ silent: true });
}
async function exportSarif() {
  if (!projectId.value) return;
  notice.value = "";
  try {
    downloadJson(`danmo-sec-${projectId.value}.sarif`, await props.client.sarif(projectId.value));
    notice.value = "SARIF 2.1.0 已导出";
  } catch (cause) { notice.value = cause instanceof Error ? cause.message : "导出失败"; }
}
</script>
