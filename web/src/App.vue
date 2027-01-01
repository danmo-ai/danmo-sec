<template>
  <LoginPage v-if="!auth || !client" @login="login" />
  <AppShell v-else :active="active" :organization="organization" :subject="subject" @navigate="active = $event" @refresh="refreshKey += 1" @logout="logout">
    <OverviewPage v-if="active === 'overview'" :client="client" :refresh-key="refreshKey" @navigate="active = $event" />
    <ProjectsPage v-else-if="active === 'projects'" :client="client" :refresh-key="refreshKey" />
    <ScansPage v-else-if="active === 'scans'" :client="client" :refresh-key="refreshKey" />
    <FindingsPage v-else-if="active === 'findings'" :client="client" :refresh-key="refreshKey" />
    <IntelligencePage v-else-if="active === 'intelligence'" :client="client" :refresh-key="refreshKey" />
    <AuditPage v-else :client="client" :refresh-key="refreshKey" />
  </AppShell>
</template>
<script setup lang="ts">
import { computed, ref } from "vue";
import { ApiClient, type AuthConfig } from "./api/client";
import { clearSession, loadSession, saveSession } from "./auth/session";
import AppShell from "./components/AppShell.vue";
import AuditPage from "./pages/AuditPage.vue";
import FindingsPage from "./pages/FindingsPage.vue";
import IntelligencePage from "./pages/IntelligencePage.vue";
import LoginPage from "./pages/LoginPage.vue";
import OverviewPage from "./pages/OverviewPage.vue";
import ProjectsPage from "./pages/ProjectsPage.vue";
import ScansPage from "./pages/ScansPage.vue";
import type { PageId } from "./types";
const auth = ref<AuthConfig | null>(loadSession());
const active = ref<PageId>("overview");
const refreshKey = ref(0);
const client = computed(() => auth.value ? new ApiClient(auth.value) : null);
const organization = computed(() => auth.value?.accessToken ? "OIDC 企业身份" : auth.value?.organizationId ?? "");
const subject = computed(() => auth.value?.accessToken ? "OIDC 用户" : auth.value?.subject ?? "");
function login(config: AuthConfig) { saveSession(config); auth.value = config; }
function logout() { clearSession(); auth.value = null; active.value = "overview"; }
</script>
