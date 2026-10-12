import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// The production build goes straight into the Python package so `pip install` users get it
// without Node. In development, `npm run dev` proxies /api to a running `cdexp gui`.
const backend = process.env.CDEXP_GUI_URL ?? "http://127.0.0.1:8799";

export default defineConfig({
  plugins: [react()],
  base: "/",
  build: {
    outDir: "../cdexp/gui/static",
    emptyOutDir: true,
    chunkSizeWarningLimit: 2000,
    sourcemap: false,
  },
  server: {
    port: 5173,
    proxy: {
      "/api": {
        target: backend,
        changeOrigin: true, // the backend only accepts Host: 127.0.0.1:PORT / localhost:PORT
      },
    },
  },
});
