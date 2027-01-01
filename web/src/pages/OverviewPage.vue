<template>
  <PageHeader eyebrow="SECURITY OPERATIONS" title="应用安全，清晰可见" description="从授权代码审查到可复现 Finding，所有动作都保留状态与审计证据。"><template #action><DqButton type="primary" @click="$emit('navigate', 'scans')"><Search :size="15" />发起安全审查</DqButton></template></PageHeader>
  <StatePanel v-if="loading" kind="loading" title="正在读取安全数据" />
  <StatePanel v-else-if="error" kind="error" title="加载失败" :description="error" @retry="reload" />
  <template v-else-if="data">
    <section class="metric-grid">
      <article class="metric"><span class="metric-icon"><Box :size="19" /></span><div><span>当前项目</span><strong>{{ data[0].items.length }}</strong><small>{{ data[0].nextCursor ? "更多项目可翻页" : "组织项目目录" }}</small></div></article>
      <article class="metric"><span class="metric-icon"><ActivityIcon :size="19" /></span><div><span>活动扫描</span><strong>{{ activeScans }}</strong><small>排队或运行中的任务</small></div></article>
      <article class="metric"><span class="metric-icon"><Check :size="19" /></span><div><span>最近审计事件</span><strong>{{ data[2].items.length }}</strong><small>业务与审计同事务提交</small></div></article>
    </section>
    <section class="panel"><div class="panel-heading"><div><h2>最近扫描</h2><p>仓库版本、状态和结果概览</p></div><DqButton size="sm" @click="$emit('navigate', 'scans')">查看全部<ArrowRight :size="14" /></DqButton></div>
      <StatePanel v-if="data[1].items.length === 0" kind="empty" title="还没有安全扫描" description="先创建项目与被动 Engagement，再启动代码安全审查。" />
      <div v-else class="table-wrap"><table><thead><tr><th>扫描</th><th>目标</th><th>状态</th><th>模型</th><th>创建时间</th></tr></thead><tbody><tr v-for="scan in data[1].items.slice(0, 5)" :key="scan.id"><td class="mono">{{ scan.id.slice(0, 16) }}…</td><td>{{ scan.goal }}</td><td><StatusTag :status="scan.status" /></td><td>{{ scan.modelId }}</td><td>{{ formatDate(scan.createdAt) }}</td></tr></tbody></table></div>
    </section>
    <section class="principles"><article><span>01</span><h3>授权先于执行</h3><p>Engagement 的 Scope、有效期和环境由确定性策略校验，不依赖模型自律。</p></article><article><span>02</span><h3>证据先于结论</h3><p>区分代码确认与动态验证，低置信度猜测不会进入正式 Finding。</p></article><article><span>03</span><h3>修复必须复测</h3><p>Finding 保留 Occurrence、处置历史和复测状态，而不是一次性聊天结果。</p></article></section>
  </template>
</template>
<script setup lang="ts">
import { computed } from "vue";
import { ArrowRight, Box, Check, ListOrdered as ActivityIcon, Search } from "@danqing/dq-ui";
import { DqButton } from "@danqing/dq-ui";
import type { ApiClient, ScanRun } from "../api/client";
import type { PageId } from "../types";
import PageHeader from "../components/PageHeader.vue";
import StatePanel from "../components/StatePanel.vue";
import StatusTag from "../components/StatusTag.vue";
import { formatDate } from "../components/format";
import { useApi } from "../composables/useApi";
const props = defineProps<{ client: ApiClient; refreshKey: number }>();
defineEmits<{ navigate: [page: PageId] }>();
const { data, error, loading, reload } = useApi(
  () => Promise.all([props.client.listProjects(), props.client.listScans(), props.client.listAudit({ limit: 50 })]),
  [() => props.refreshKey],
);
const activeScans = computed(() => data.value?.[1].items.filter((scan: ScanRun) => ["queued", "running", "cancelling"].includes(scan.status)).length ?? 0);
</script>
