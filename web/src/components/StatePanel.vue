<template>
  <div class="state" :class="kind === 'error' ? 'state-error' : ''" role="status">
    <Loading v-if="kind === 'loading'" class="spin" :size="22" />
    <Aim v-else-if="kind === 'empty'" :size="23" />
    <Close v-else :size="22" />
    <strong>{{ title }}</strong><p v-if="description">{{ description }}</p>
    <DqButton v-if="kind === 'error'" size="sm" @click="$emit('retry')">重试</DqButton>
  </div>
</template>
<script setup lang="ts">
import { Close, Loading } from "@danqing/dq-ui";
import { DqButton } from "@danqing/dq-ui";
import { Aim } from "@danqing/dq-ui";
withDefaults(defineProps<{ kind: "loading" | "error" | "empty"; title: string; description?: string }>(), { description: "" });
defineEmits<{ retry: [] }>();
</script>
