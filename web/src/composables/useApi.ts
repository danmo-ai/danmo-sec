import { ref, watch, type WatchSource } from "vue";

export function useApi<T>(loader: () => Promise<T>, sources: WatchSource[] = []) {
  const data = ref<T | null>(null);
  const error = ref("");
  const loading = ref(true);
  async function reload(options: { silent?: boolean } = {}) {
    if (!options.silent) loading.value = true;
    error.value = "";
    try { data.value = await loader(); }
    catch (cause) { error.value = cause instanceof Error ? cause.message : "请求失败"; }
    finally { if (!options.silent) loading.value = false; }
  }
  watch(sources, () => void reload(), { immediate: true });
  return { data, error, loading, reload };
}
