<template><DqTag size="sm" :type="type" :dot="true">{{ label }}</DqTag></template>
<script setup lang="ts">
import { computed } from "vue";
import { DqTag } from "@danqing/dq-ui";
const props = defineProps<{ status: string }>();
const labels: Record<string, string> = {
  completed: "已完成", running: "运行中", queued: "排队中", failed: "失败", cancelled: "已取消",
  cancelling: "取消中", waiting_approval: "待审批", open: "待处理", triaged: "已分诊",
  resolved: "已解决", accepted_risk: "已接受风险", false_positive: "误报", fix_ready: "待修复",
  idle: "空闲", ready: "就绪", stale: "待更新", unknown: "未知", pending: "待处理",
  in_progress: "进行中", merged: "已合并", not_observed: "未观察到", still_present: "仍存在",
  confirmed_resolved: "复测确认解决",
};
const label = computed(() => labels[props.status] ?? props.status);
const type = computed(() => {
  if (["completed", "resolved", "ready", "merged", "confirmed_resolved"].includes(props.status)) return "success" as const;
  if (["failed", "false_positive", "still_present"].includes(props.status)) return "danger" as const;
  if (["queued", "waiting_approval", "accepted_risk", "stale"].includes(props.status)) return "warning" as const;
  if (["running", "cancelling"].includes(props.status)) return "primary" as const;
  return "neutral" as const;
});
</script>
