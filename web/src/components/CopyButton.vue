<template><DqIconButton size="sm" :label="label" @click="copy"><Check v-if="copied" :size="14" /><Copy v-else :size="14" /></DqIconButton></template>
<script setup lang="ts">
import { ref } from "vue";
import { Check, Copy, DqIconButton } from "@danqing/dq-ui";
const props = defineProps<{ value: string; label: string }>();
const copied = ref(false);
async function copy() {
  await navigator.clipboard.writeText(props.value);
  copied.value = true;
  window.setTimeout(() => { copied.value = false; }, 1200);
}
</script>
