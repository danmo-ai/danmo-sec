<template>
  <PageHeader eyebrow="ASSETS & AUTHORIZATION" title="项目与授权" description="登记本地仓库，并为每次安全审查建立独立、有限期的被动 Engagement。"><template #action><DqButton type="primary" @click="creating = !creating"><Plus :size="15" />新建项目</DqButton></template></PageHeader>
  <DqAlert v-if="formError" type="error" :title="formError" />
  <DqAlert v-if="createdEngagement" type="success" title="Engagement 已创建"><div class="id-cell"><span class="mono">{{ createdEngagement.id }}</span><CopyButton :value="createdEngagement.id" label="复制 Engagement ID" /></div></DqAlert>
  <section v-if="creating" class="panel form-panel"><div class="panel-heading"><div><h2>登记项目与仓库</h2><p>仓库路径必须位于服务端配置的 SEC_REPOSITORY_ROOT 内</p></div></div><form class="form-grid" @submit.prevent="createProject">
    <label>项目名称<DqInput v-model="project.name" required placeholder="customer-api" /></label><label>仓库名称<DqInput v-model="project.repositoryName" required placeholder="customer-api" /></label><label>仓库相对路径<DqInput v-model="project.repositoryPath" required placeholder="customer-api" /></label>
    <div class="form-actions"><DqButton @click="creating = false">取消</DqButton><DqButton type="primary" :loading="projectBusy" @click="createProject"><Plus :size="14" />创建项目</DqButton></div>
  </form></section>
  <section class="panel"><div class="panel-heading"><div><h2>项目目录</h2><p>当前组织的代码安全审查范围</p></div></div>
    <StatePanel v-if="loading" kind="loading" title="正在读取项目" /><StatePanel v-else-if="error" kind="error" title="加载失败" :description="error" @retry="reload" />
    <StatePanel v-else-if="!data || data.items.length === 0" kind="empty" title="项目目录为空" description="创建第一个项目和本地代码仓库。" />
    <div v-else class="table-wrap"><table><thead><tr><th>项目</th><th>仓库</th><th>相对路径</th><th>创建时间</th><th>仓库 ID</th></tr></thead><tbody><tr v-for="item in data.items" :key="item.id"><td><strong>{{ item.name }}</strong><span class="sub mono">{{ item.id }}</span></td><td>{{ item.repositoryName }}</td><td class="mono">{{ item.repositoryPath }}</td><td>{{ formatDate(item.createdAt) }}</td><td><span class="id-cell mono">{{ item.repositoryId }}<CopyButton :value="item.repositoryId" label="复制仓库 ID" /></span></td></tr></tbody></table></div>
  </section>
  <section class="panel form-panel"><div class="panel-heading"><div><h2>创建被动 Engagement</h2><p>仅允许 code_read / static_scan；不包含主动网络验证</p></div><Box :size="19" /></div><form class="form-grid" @submit.prevent="createEngagement">
    <label>项目 ID<DqInput v-model="engagement.projectId" required placeholder="prj_…" /></label><label>仓库 ID<DqInput v-model="engagement.repositoryId" required placeholder="repo_…" /></label><label>有效期（秒）<DqInput v-model="engagement.expiresInSeconds" type="number" required /></label>
    <div class="form-actions"><DqButton type="primary" :loading="engagementBusy" @click="createEngagement">确认授权范围</DqButton></div>
  </form></section>
</template>
<script setup lang="ts">
import { reactive, ref } from "vue";
import { Box, Plus } from "@danqing/dq-ui";
import { DqAlert, DqButton, DqInput } from "@danqing/dq-ui";
import type { ApiClient, Engagement } from "../api/client";
import CopyButton from "../components/CopyButton.vue";
import PageHeader from "../components/PageHeader.vue";
import StatePanel from "../components/StatePanel.vue";
import { formatDate } from "../components/format";
import { useApi } from "../composables/useApi";
const props = defineProps<{ client: ApiClient; refreshKey: number }>();
const { data, error, loading, reload } = useApi(() => props.client.listProjects(), [() => props.refreshKey]);
const creating = ref(false);
const projectBusy = ref(false);
const engagementBusy = ref(false);
const formError = ref("");
const createdEngagement = ref<Engagement | null>(null);
const project = reactive({ name: "", repositoryName: "", repositoryPath: "" });
const engagement = reactive({ projectId: "", repositoryId: "", expiresInSeconds: "3600" });
async function createProject() {
  projectBusy.value = true; formError.value = "";
  try {
    await props.client.createProject({ ...project });
    Object.assign(project, { name: "", repositoryName: "", repositoryPath: "" });
    creating.value = false;
    await reload();
  } catch (cause) { formError.value = cause instanceof Error ? cause.message : "创建失败"; }
  finally { projectBusy.value = false; }
}
async function createEngagement() {
  engagementBusy.value = true; formError.value = "";
  try {
    createdEngagement.value = await props.client.createEngagement(engagement.projectId, {
      repositoryId: engagement.repositoryId,
      expiresInSeconds: Number(engagement.expiresInSeconds),
    });
  } catch (cause) { formError.value = cause instanceof Error ? cause.message : "创建失败"; }
  finally { engagementBusy.value = false; }
}
</script>
