<template>
  <div class="app-shell">
    <aside class="sidebar">
      <div class="brand"><span class="brand-mark"><Aim :size="21" /></span><div><strong>Danmo Sec</strong><span>Agentic AppSec</span></div></div>
      <div class="milestone"><span />M0 · 授权只读审查</div>
      <nav class="navigation" aria-label="主导航"><button v-for="item in navigation" :key="item.id" class="nav-item" :class="{ active: active === item.id }" @click="$emit('navigate', item.id)"><component :is="item.icon" :size="18" /><span>{{ item.label }}</span></button></nav>
      <div class="sidebar-note"><Aim :size="16" /><p>仅在明确授权范围内进行安全测试。</p></div>
      <div class="identity"><span class="avatar">{{ subject.slice(0, 1).toUpperCase() }}</span><div><strong>{{ subject }}</strong><span>{{ organization }}</span></div><DqIconButton label="退出" size="sm" @click="$emit('logout')"><Close :size="15" /></DqIconButton></div>
    </aside>
    <main class="main"><div class="topbar"><div class="environment"><span />授权测试环境</div><DqButton size="sm" @click="$emit('refresh')"><Refresh :size="14" />刷新数据</DqButton></div><div class="content"><slot /></div></main>
  </div>
</template>
<script setup lang="ts">
import { Aim, Box, Close, Document as FileText, Grid, ListOrdered, Refresh, Search } from "@danqing/dq-ui";
import { DqButton, DqIconButton } from "@danqing/dq-ui";
import type { PageId } from "../types";
defineProps<{ active: PageId; organization: string; subject: string }>();
defineEmits<{ navigate: [page: PageId]; refresh: []; logout: [] }>();
const navigation = [
  { id: "overview" as const, label: "总览", icon: Grid },
  { id: "projects" as const, label: "项目与授权", icon: Box },
  { id: "scans" as const, label: "安全扫描", icon: Search },
  { id: "findings" as const, label: "漏洞 Finding", icon: FileText },
  { id: "intelligence" as const, label: "漏洞情报", icon: Aim },
  { id: "audit" as const, label: "审计事件", icon: ListOrdered },
];
</script>
