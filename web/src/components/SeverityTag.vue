<template><span class="severity" :class="'severity-' + severity">{{ severity.toUpperCase() }}</span></template>
<script setup lang="ts">
defineProps<{ severity: string }>();
</script>
