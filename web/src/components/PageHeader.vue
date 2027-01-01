<template>
  <header class="page-header">
    <div><span class="eyebrow">{{ eyebrow }}</span><h1>{{ title }}</h1><p>{{ description }}</p></div>
    <div v-if="$slots.action" class="page-action"><slot name="action" /></div>
  </header>
</template>
<script setup lang="ts">
defineProps<{ eyebrow: string; title: string; description: string }>();
</script>
