<template>
  <main class="login-page">
    <section class="login-brand"><div class="brand login-logo"><span class="brand-mark"><Aim :size="24" /></span><div><strong>Danmo Sec</strong><span>Agentic AppSec</span></div></div><div class="login-statement"><span class="eyebrow">AUTHORIZED SECURITY OPERATIONS</span><h1>让每一次安全动作，<br />都有边界与证据。</h1><p>企业级代码审查、授权验证、漏洞闭环和审计追踪。</p></div><div class="login-principles"><span><Key :size="15" />最小权限</span><span><Aim :size="15" />显式授权</span><span><Key :size="15" />私有凭证</span></div></section>
    <section class="login-card"><div><span class="eyebrow">WELCOME</span><h2>连接安全控制面</h2><p>使用企业 OIDC Token，或连接本机开发环境。</p></div>
      <DqSegmented v-model="mode" :options="modeOptions" size="sm" class="login-mode" />
      <form class="form-stack" @submit.prevent="submit"><label>Server URL<DqInput v-model="form.serverUrl" required type="url" /></label>
        <template v-if="mode === 'oidc'"><label>OIDC Access Token<DqInput v-model="form.accessToken" type="textarea" required placeholder="粘贴具有 Danmo Sec audience 的 Bearer Token" /></label></template>
        <template v-else><label>Organization ID<DqInput v-model="form.organizationId" required /></label><label>Subject<DqInput v-model="form.subject" required /></label><label>Roles<DqInput v-model="form.roles" required /></label><div class="form-note warning">后端必须设置 SEC_DEV_AUTH=true，且仅允许 Loopback。请勿用于生产。</div></template>
        <DqAlert v-if="error" type="error" :title="error" /><DqButton type="primary" class="login-submit" :loading="busy" @click="submit">验证并进入控制台</DqButton>
      </form><p class="session-note">身份配置仅保存于当前浏览器 sessionStorage，关闭会话后清除。</p>
    </section>
  </main>
</template>
<script setup lang="ts">
import { reactive, ref } from "vue";
import { Aim, Key } from "@danqing/dq-ui";
import { DqAlert, DqButton, DqInput, DqSegmented } from "@danqing/dq-ui";
import { ApiClient, type AuthConfig } from "../api/client";
const emit = defineEmits<{ login: [config: AuthConfig] }>();
const mode = ref<"oidc" | "development">("oidc");
const modeOptions = [{ label: "OIDC Token", value: "oidc" }, { label: "本地开发", value: "development" }];
const busy = ref(false);
const error = ref("");
const form = reactive<AuthConfig>({
  serverUrl: window.location.origin,
  accessToken: "",
  organizationId: "org-demo",
  subject: "local-admin",
  roles: "owner,security_operator,reviewer,auditor",
});
async function submit() {
  busy.value = true; error.value = "";
  const config = { ...form, serverUrl: form.serverUrl.replace(/\/$/, ""), accessToken: mode.value === "oidc" ? form.accessToken.trim() : "" };
  try {
    await new ApiClient(config).listProjects();
    emit("login", config);
  } catch (cause) { error.value = cause instanceof Error ? cause.message : "连接失败"; }
  finally { busy.value = false; }
}
</script>
