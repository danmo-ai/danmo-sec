<template>
  <PageHeader eyebrow="SCAN OPERATIONS" title="安全扫描" description="每次扫描绑定真实 Git HEAD、Engagement Scope 和幂等命令，可随时取消并恢复。"><template #action><DqButton type="primary" @click="creating = !creating"><Play :size="14" />发起审查</DqButton></template></PageHeader>
  <DqAlert v-if="formError" type="error" :title="formError" />
  <section v-if="creating" class="panel form-panel"><div class="panel-heading"><div><h2>创建只读安全扫描</h2><p>需要有效的被动 Engagement；仓库工作区必须干净</p></div><Search :size="19" /></div><form class="form-stack" @submit.prevent="createScan">
    <label>Engagement ID<DqInput v-model="form.engagementId" required placeholder="eng_…" /></label><label>审查目标<DqInput v-model="form.goal" type="textarea" required /></label>
    <div class="form-note">系统自动生成 Idempotency-Key。相同命令安全重试，不会创建重复扫描。</div><div class="form-actions"><DqButton @click="creating = false">取消</DqButton><DqButton type="primary" :loading="busy" @click="createScan"><Play :size="14" />开始扫描</DqButton></div>
  </form></section>
  <section class="panel"><div class="panel-heading"><div><h2>扫描任务</h2><p>活动任务每 2 秒自动刷新</p></div></div>
    <StatePanel v-if="loading" kind="loading" title="正在读取扫描" /><StatePanel v-else-if="error" kind="error" title="加载失败" :description="error" @retry="reload" /><StatePanel v-else-if="!data || data.items.length === 0" kind="empty" title="暂无扫描" description="创建 Engagement 后，发起第一次只读安全审查。" />
    <div v-else class="scan-list"><article v-for="scan in data.items" :key="scan.id" class="scan-item"><div class="scan-row">
      <div class="scan-primary"><div><span class="mono strong">{{ scan.id }}</span><CopyButton :value="scan.id" label="复制扫描 ID" /></div><p>{{ scan.goal }}</p></div><StatusTag :status="scan.status" /><div class="scan-revision"><span>REVISION</span><code>{{ scan.repositoryRevision.slice(0, 10) }}</code></div><div class="scan-time">{{ formatDate(scan.createdAt) }}</div><div class="row-actions"><DqButton v-if="activeStates.includes(scan.status)" type="danger" size="sm" :disabled="busy" @click="cancel(scan.id)"><StopCircle :size="14" />取消</DqButton><DqIconButton label="展开扫描详情" size="sm" @click="expanded = expanded === scan.id ? '' : scan.id"><ChevronDown :size="16" /></DqIconButton></div>
    </div><div v-if="expanded === scan.id" class="scan-detail"><dl><div><dt>模型</dt><dd>{{ scan.modelId }}</dd></div><div><dt>领域 Revision</dt><dd>{{ scan.revision }}</dd></div><div><dt>Engagement</dt><dd class="mono">{{ scan.engagementId }}</dd></div><div><dt>完成时间</dt><dd>{{ formatDate(scan.completedAt) }}</dd></div></dl><div class="result-box" :class="{ error: scan.error }"><strong>{{ scan.error ? "失败原因" : "审查结果" }}</strong><p>{{ scan.error || scan.summary || "等待审查结果" }}</p></div></div></article></div>
  </section>
</template>
<script setup lang="ts">
import { reactive, ref, watch } from "vue";
import { ChevronDown, Play, Search, StopCircle } from "@danqing/dq-ui";
import { DqAlert, DqButton, DqIconButton, DqInput } from "@danqing/dq-ui";
import type { ApiClient, ScanRun } from "../api/client";
import CopyButton from "../components/CopyButton.vue";
import PageHeader from "../components/PageHeader.vue";
import StatePanel from "../components/StatePanel.vue";
import StatusTag from "../components/StatusTag.vue";
import { formatDate } from "../components/format";
import { useApi } from "../composables/useApi";
const props = defineProps<{ client: ApiClient; refreshKey: number }>();
const { data, error, loading, reload } = useApi(() => props.client.listScans(), [() => props.refreshKey]);
const creating = ref(false);
const busy = ref(false);
const expanded = ref("");
const formError = ref("");
const form = reactive({ engagementId: "", goal: "审查当前提交中的应用安全漏洞，重点关注认证授权、注入和数据边界。" });
const activeStates = ["queued", "running", "cancelling", "waiting_approval"];
watch(data, current => {
  if (!current?.items.some((scan: ScanRun) => activeStates.includes(scan.status))) return;
  window.setTimeout(() => void reload(), 2000);
});
async function createScan() {
  busy.value = true; formError.value = "";
  try {
    await props.client.createScan({ ...form, idempotencyKey: crypto.randomUUID() });
    creating.value = false;
    await reload();
  } catch (cause) { formError.value = cause instanceof Error ? cause.message : "创建失败"; }
  finally { busy.value = false; }
}
async function cancel(scanId: string) {
  busy.value = true; formError.value = "";
  try { await props.client.cancelScan(scanId); await reload(); }
  catch (cause) { formError.value = cause instanceof Error ? cause.message : "取消失败"; }
  finally { busy.value = false; }
}
</script>
