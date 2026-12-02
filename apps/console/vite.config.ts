import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// Dev server proxies the service so the browser talks to one origin (cookies, SSE).
export default defineConfig({
  plugins: [react()],
  server: {
    port: 5173,
    proxy: {
      "/api": "http://localhost:8787",
      "/v1": "http://localhost:8787",
      "/healthz": "http://localhost:8787",
    },
  },
  preview: {
    port: 4173,
    proxy: {
      "/api": "http://localhost:8787",
      "/v1": "http://localhost:8787",
      "/healthz": "http://localhost:8787",
    },
  },
  build: { target: "es2022", sourcemap: false, chunkSizeWarningLimit: 700 },
  worker: { format: "es" },
});
