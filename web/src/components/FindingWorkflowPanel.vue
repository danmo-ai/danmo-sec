<template>
  <section class="finding-workflow" aria-labelledby="finding-workflow-title">
    <div class="workflow-heading">
      <div><h3 id="finding-workflow-title">处置工作流</h3><p>Finding revision {{ finding.revision }} · 按需刷新，不自动轮询</p></div>
      <DqIconButton label="刷新修复关联与复测" size="sm" @click="reloadWorkflow"><Refresh :size="14" /></DqIconButton>
    </div>
    <DqAlert v-if="operationError" type="error" :title="operationError" />
    <DqAlert v-if="notice" type="success" :title="notice" />

    <form class="workflow-form triage-form" @submit.prevent="submitTriage">
      <h4>分诊</h4>
      <div class="workflow-fields">
        <label>状态
          <DqSelect v-model="triage.status">
            <DqOption v-for="option in triageStatuses" :key="option.value" :value="option.value" :label="option.label" />
          </DqSelect>
        </label>
        <label>负责人（可选）<DqInput v-model="triage.assignee" autocomplete="off" placeholder="用户或团队" /></label>
        <label v-if="triage.status === 'accepted_risk'" class="workflow-field-full">风险过期时间（必须晚于当前时间）
          <DqInput v-model="triage.riskExpiresAt" type="datetime-local" :min="minimumRiskExpiry" required aria-describedby="accepted-risk-requirement" />
        </label>
        <label class="workflow-field-full">{{ triage.status === "accepted_risk" ? "接受风险理由（必填）" : "备注（可选）" }}
          <DqInput v-model="triage.note" type="textarea" rows="2" :required="triage.status === 'accepted_risk'" :aria-describedby="triage.status === 'accepted_risk' ? 'accepted-risk-requirement' : undefined" />
        </label>
      </div>
      <p v-if="triage.status === 'accepted_risk'" id="accepted-risk-requirement" class="workflow-hint warning">接受风险属于敏感处置：必须说明业务理由，并设置未来的到期时间；不会直接标记为已解决。</p>
      <div class="workflow-actions"><DqButton type="primary" size="sm" :loading="triageBusy" :disabled="mutationBusy" @click="submitTriage">保存分诊</DqButton></div>
    </form>

    <section class="workflow-block" aria-labelledby="remediation-title">
      <h4 id="remediation-title">修复关联</h4>
      <div class="workflow-data" aria-live="polite">
        <p v-if="remediations.loading.value" class="workflow-hint">正在读取修复关联…</p>
        <div v-else-if="remediations.error.value" class="workflow-load-error"><p>{{ remediations.error.value }}</p><DqButton size="sm" @click="remediations.reload">重试</DqButton></div>
        <ul v-else-if="remediations.data.value?.length" class="reference-list">
          <li v-for="reference in remediations.data.value" :key="reference.id">
            <div><strong class="mono">{{ reference.externalRef }}</strong><StatusTag :status="reference.status" /></div>
            <span>{{ remediationKindLabel(reference.kind) }}</span>
            <a v-if="reference.url && isHttpsUrl(reference.url)" :href="reference.url" target="_blank" rel="noopener noreferrer">打开 HTTPS 链接</a>
            <span v-else-if="reference.url" class="mono">{{ reference.url }}</span>
          </li>
        </ul>
        <p v-else class="workflow-hint">尚无修复关联。</p>
      </div>
      <form class="workflow-form remediation-form" @submit.prevent="submitRemediation">
        <div class="workflow-fields">
          <label>类型
            <DqSelect v-model="remediation.kind">
              <DqOption v-for="option in remediationKinds" :key="option.value" :value="option.value" :label="option.label" />
            </DqSelect>
          </label>
          <label>状态
            <DqSelect v-model="remediation.status">
              <DqOption value="ready" label="就绪" /><DqOption value="in_progress" label="修复中" /><DqOption value="merged" label="已合并" />
            </DqSelect>
          </label>
          <label class="workflow-field-full">外部引用<DqInput v-model="remediation.externalRef" required placeholder="分支、PR、Commit 或工作会话 ID" /></label>
          <label class="workflow-field-full">HTTPS URL（可选）<DqInput v-model="remediation.url" type="url" inputmode="url" placeholder="https://…" /></label>
        </div>
        <div class="workflow-actions"><DqButton size="sm" :loading="remediationBusy" :disabled="mutationBusy" @click="submitRemediation">添加修复关联</DqButton></div>
      </form>
    </section>

    <section class="workflow-block" aria-labelledby="retest-title">
      <h4 id="retest-title">复测</h4>
      <p class="workflow-hint">启动会创建一个新的独立安全扫描，并生成客户端 Idempotency-Key；不会自动持续轮询。</p>
      <form class="workflow-form retest-form" @submit.prevent="submitRetest">
        <label>Occurrence
          <DqSelect v-model="retestOccurrenceId" placeholder="最新 Occurrence（occurrenceId: null）">
            <DqOption value="" label="由服务端使用最新 Occurrence（occurrenceId: null）" />
            <DqOption v-for="(occurrence, index) in finding.occurrences" :key="occurrence.id" :value="occurrence.id" :label="`#${index + 1} · ${occurrence.id}`" />
          </DqSelect>
        </label>
        <div class="workflow-actions"><DqButton type="primary" size="sm" :loading="retestBusy" :disabled="mutationBusy" @click="submitRetest">启动独立复测扫描</DqButton></div>
      </form>
      <div class="workflow-data" aria-live="polite">
        <p v-if="retests.loading.value" class="workflow-hint">正在读取复测记录…</p>
        <div v-else-if="retests.error.value" class="workflow-load-error"><p>{{ retests.error.value }}</p><DqButton size="sm" @click="retests.reload">重试</DqButton></div>
        <div v-else-if="retests.data.value?.items.length" class="retest-list">
          <article v-for="retest in retests.data.value.items" :key="retest.id" class="retest-item">
            <div class="retest-heading"><strong class="mono">{{ retest.id }}</strong><StatusTag :status="retest.status" /></div>
            <dl><div><dt>Revision</dt><dd>{{ retest.revision }}</dd></div><div><dt>创建</dt><dd>{{ formatDate(retest.createdAt) }}</dd></div><div><dt>完成</dt><dd>{{ formatDate(retest.completedAt) }}</dd></div></dl>
            <p class="retest-evidence"><strong>证据：</strong>{{ retest.evidence || "—" }}</p>
          </article>
        </div>
        <p v-else class="workflow-hint">尚无复测记录。</p>
      </div>
      <form v-if="latestRetest?.status === 'not_observed'" class="workflow-form resolution-form" @submit.prevent="submitResolution">
        <h4>审阅者确认解决</h4>
        <p class="workflow-hint warning">not_observed 本身不会解决 Finding。审阅者正在确认下方提供的回归测试或 CI 证据，并以该 Retest revision 提交解决。</p>
        <label>回归测试 / CI 证据（必填）
          <DqInput v-model="resolutionEvidence" type="textarea" rows="3" required placeholder="测试运行、CI 链接与结果、覆盖范围等" />
        </label>
        <div class="workflow-actions"><DqButton type="danger" size="sm" :loading="resolutionBusy" :disabled="mutationBusy" @click="submitResolution">确认证据并解决 Finding</DqButton></div>
      </form>
    </section>
  </section>
</template>

<script setup lang="ts">
import { computed, reactive, ref, watch } from "vue";
import { Refresh } from "@danqing/dq-ui";
import { DqAlert, DqButton, DqIconButton, DqInput, DqOption, DqSelect } from "@danqing/dq-ui";
import {
  type ApiClient,
  type Finding,
  type FindingRemediationKind,
  type FindingTriageStatus,
} from "../api/client";
import StatusTag from "./StatusTag.vue";
import { formatDate } from "./format";
import { useApi } from "../composables/useApi";

const props = defineProps<{ client: ApiClient; finding: Finding }>();
const emit = defineEmits<{ "finding-updated": [finding: Finding] }>();

const triageStatuses: Array<{ value: FindingTriageStatus; label: string }> = [
  { value: "open", label: "待处理" }, { value: "triaged", label: "已分诊" },
  { value: "fix_ready", label: "待修复" }, { value: "false_positive", label: "误报" },
  { value: "accepted_risk", label: "接受风险" },
];
const remediationKinds: Array<{ value: FindingRemediationKind; label: string }> = [
  { value: "work_session", label: "工作会话" }, { value: "branch", label: "分支" },
  { value: "pull_request", label: "Pull Request" }, { value: "commit", label: "Commit" },
];
const triage = reactive<{ status: FindingTriageStatus; assignee: string; note: string; riskExpiresAt: string }>({
  status: "open", assignee: "", note: "", riskExpiresAt: "",
});
const remediation = reactive<{ kind: FindingRemediationKind; externalRef: string; url: string; status: "ready" | "in_progress" | "merged" }>({
  kind: "work_session", externalRef: "", url: "", status: "ready",
});
const retestOccurrenceId = ref("");
const resolutionEvidence = ref("");
const triageBusy = ref(false);
const remediationBusy = ref(false);
const retestBusy = ref(false);
const resolutionBusy = ref(false);
const operationError = ref("");
const notice = ref("");
const mutationBusy = computed(() => triageBusy.value || remediationBusy.value || retestBusy.value || resolutionBusy.value);
const minimumRiskExpiry = localDateTimeInput(new Date(Date.now() + 60_000));

const remediations = useApi(() => props.client.listFindingRemediations(props.finding.id), [() => props.finding.id]);
const retests = useApi(
  () => props.client.listFindingRetests(props.finding.id, { limit: 50 }),
  [() => props.finding.id],
);
const latestRetest = computed(() => retests.data.value?.items[0] ?? null);

watch(() => props.finding.id, () => {
  triage.status = editableStatus(props.finding.status);
  triage.assignee = props.finding.assignee ?? "";
  triage.note = "";
  triage.riskExpiresAt = "";
  Object.assign(remediation, { kind: "work_session", externalRef: "", url: "", status: "ready" });
  retestOccurrenceId.value = "";
  resolutionEvidence.value = "";
  operationError.value = "";
  notice.value = "";
}, { immediate: true });
watch(() => triage.status, status => {
  if (status !== "accepted_risk") triage.riskExpiresAt = "";
});

function editableStatus(status: Finding["status"]): FindingTriageStatus {
  return status === "resolved" ? "open" : status;
}
function beginOperation() {
  operationError.value = "";
  notice.value = "";
}
function failOperation(cause: unknown, fallback: string) {
  operationError.value = cause instanceof Error ? cause.message : fallback;
}
async function reloadWorkflow() {
  await Promise.all([remediations.reload(), retests.reload()]);
}
async function submitTriage() {
  if (triageBusy.value) return;
  beginOperation();
  let riskExpiresAt: string | null = null;
  const note = triage.note.trim();
  if (triage.status === "accepted_risk") {
    const expiry = new Date(triage.riskExpiresAt);
    if (!note || !triage.riskExpiresAt || Number.isNaN(expiry.getTime()) || expiry.getTime() <= Date.now()) {
      operationError.value = "接受风险必须填写理由和有效的未来过期时间。";
      return;
    }
    riskExpiresAt = expiry.toISOString();
  }
  triageBusy.value = true;
  try {
    const updated = await props.client.triageFinding(props.finding.id, {
      status: triage.status, assignee: triage.assignee.trim(), note, riskExpiresAt, revision: props.finding.revision,
    });
    triage.status = editableStatus(updated.status);
    triage.assignee = updated.assignee ?? triage.assignee;
    triage.note = "";
    triage.riskExpiresAt = "";
    emit("finding-updated", updated);
    notice.value = "分诊已保存，Finding 与列表正在刷新。";
  } catch (cause) { failOperation(cause, "分诊保存失败"); }
  finally { triageBusy.value = false; }
}
async function submitRemediation() {
  if (remediationBusy.value) return;
  beginOperation();
  const externalRef = remediation.externalRef.trim();
  if (!externalRef) {
    operationError.value = "请填写修复关联的外部引用。";
    return;
  }
  let url: string | null = null;
  try { url = normalizeHttpsUrl(remediation.url); }
  catch (cause) { failOperation(cause, "URL 校验失败"); return; }
  remediationBusy.value = true;
  try {
    await props.client.createFindingRemediation(props.finding.id, {
      kind: remediation.kind, externalRef, url, status: remediation.status,
    });
    Object.assign(remediation, { kind: "work_session", externalRef: "", url: "", status: "ready" });
    await remediations.reload();
    notice.value = "修复关联已创建。";
  } catch (cause) { failOperation(cause, "修复关联创建失败"); }
  finally { remediationBusy.value = false; }
}
async function submitRetest() {
  if (retestBusy.value) return;
  beginOperation();
  retestBusy.value = true;
  try {
    const accepted = await props.client.createFindingRetest(props.finding.id, {
      occurrenceId: retestOccurrenceId.value || null,
      idempotencyKey: crypto.randomUUID(),
    });
    await retests.reload();
    notice.value = `独立复测扫描 ${accepted.scan.id} 已受理；请按需刷新状态。`;
  } catch (cause) { failOperation(cause, "复测启动失败"); }
  finally { retestBusy.value = false; }
}
async function submitResolution() {
  const retest = latestRetest.value;
  if (resolutionBusy.value || !retest || retest.status !== "not_observed") return;
  beginOperation();
  const evidence = resolutionEvidence.value.trim();
  if (!evidence) {
    operationError.value = "确认解决前必须提供回归测试或 CI 证据。";
    return;
  }
  resolutionBusy.value = true;
  try {
    const updated = await props.client.resolveFindingRetest(retest.id, { revision: retest.revision, evidence });
    resolutionEvidence.value = "";
    emit("finding-updated", updated);
    await retests.reload();
    notice.value = "审阅者证据已确认，Finding 已解决并刷新。";
  } catch (cause) { failOperation(cause, "确认解决失败"); }
  finally { resolutionBusy.value = false; }
}
function normalizeHttpsUrl(value: string): string | null {
  const trimmed = value.trim();
  if (!trimmed) return null;
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol !== "https:") throw new Error("修复关联 URL 必须使用 HTTPS。");
    return parsed.toString();
  } catch (cause) {
    if (cause instanceof Error && cause.message === "修复关联 URL 必须使用 HTTPS。") throw cause;
    throw new Error("修复关联 URL 必须是有效的 HTTPS 地址。");
  }
}
function isHttpsUrl(value: string): boolean {
  try { return new URL(value).protocol === "https:"; }
  catch { return false; }
}
function remediationKindLabel(kind: FindingRemediationKind): string {
  return remediationKinds.find(option => option.value === kind)?.label ?? kind;
}
function localDateTimeInput(value: Date): string {
  const local = new Date(value.getTime() - value.getTimezoneOffset() * 60_000);
  return local.toISOString().slice(0, 16);
}
</script>