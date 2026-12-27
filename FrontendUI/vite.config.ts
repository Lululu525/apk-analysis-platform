import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// The browser only talks to this server; /v1 and /health are forwarded to the
// FastAPI backend, so the site also works through a public tunnel URL.
const api = { target: "http://127.0.0.1:8000", changeOrigin: true };
const proxy = { "/v1": api, "/health": api };

export default defineConfig({
  plugins: [react()],
  server: { host: "127.0.0.1", port: 5173, allowedHosts: true, proxy },
  preview: { host: "127.0.0.1", port: 5173, allowedHosts: true, proxy },
});
