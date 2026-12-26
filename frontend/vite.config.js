import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";

// "hosted" builds the read-only dashboard for GitHub Pages: relative asset
// paths, the exported data from hosted/, and its own output folder so the
// normal build in dist/ is left alone.
export default defineConfig(({ mode }) => ({
  plugins: [react(), tailwindcss()],
  ...(mode === "hosted" && { base: "./", publicDir: "hosted", build: { outDir: "dist-hosted" } }),
  server: {
    port: 5173,
    proxy: { "/api": "http://127.0.0.1:8000", "/health": "http://127.0.0.1:8000" },
  },
}));
