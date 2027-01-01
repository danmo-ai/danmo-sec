<template>
  <PageHeader eyebrow="AUDIT TRAIL" title="审计事件" description="业务写入与审计事件在同一事务中提交；每条记录关联组织、操作者、资源和状态。" />
  <section class="panel"><div class="panel-heading"><div><h2>追加事件</h2><p>最新事件优先，最多展示当前 100 条</p></div><ListOrdered :size="19" /></div>
    <StatePanel v-if="loading" kind="loading" title="正在读取审计事件" /><StatePanel v-else-if="error" kind="error" title="加载失败" :description="error" @retry="reload" /><StatePanel v-else-if="!data || data.items.length === 0" kind="empty" title="暂无审计事件" description="创建项目、Engagement 或扫描后，事件会出现在这里。" />
    <div v-else class="audit-list"><article v-for="event in data.items" :key="event.id" class="audit-event"><div class="audit-marker"><span /></div><div class="audit-body"><div class="audit-heading"><strong class="mono">{{ event.action }}</strong><time>{{ formatDate(event.createdAt) }}</time></div><p><span>{{ event.actor }}</span><span>·</span><span>{{ event.resourceType }} / {{ event.resourceId }}</span></p><details><summary>查看事件数据</summary><pre>{{ JSON.stringify(event.data, null, 2) }}</pre></details></div></article></div>
  </section>
</template>
<script setup lang="ts">
import { ListOrdered } from "@danqing/dq-ui";
import type { ApiClient } from "../api/client";
import PageHeader from "../components/PageHeader.vue";
import StatePanel from "../components/StatePanel.vue";
import { formatDate } from "../components/format";
import { useApi } from "../composables/useApi";
const props = defineProps<{ client: ApiClient; refreshKey: number }>();
const { data, error, loading, reload } = useApi(() => props.client.listAudit({ limit: 100 }), [() => props.refreshKey]);
</script>
