import vue from "@vitejs/plugin-vue";
import { defineConfig } from "vitest/config";

export default defineConfig({
  plugins: [vue()],
  server: {
    host: "127.0.0.1",
    port: 5173,
    proxy: {
      "/v1": { target: "http://127.0.0.1:7901", changeOrigin: true },
      "/healthz": { target: "http://127.0.0.1:7901", changeOrigin: true },
    },
  },
  test: { environment: "jsdom" },
});
