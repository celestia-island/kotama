import { defineConfig } from "vite";
import vue from "@vitejs/plugin-vue";

// Builds into `crates/desktop/ui-dist/` (gitignored). The committed
// `crates/desktop/dist/` placeholder keeps the cargo gate independent of
// pnpm; `tauri dev` / `tauri build` merge `tauri.ui.conf.json` on top to
// point the webview here instead.
export default defineConfig({
  plugins: [vue()],
  build: {
    outDir: "../ui-dist",
    emptyOutDir: true,
    target: "es2022",
  },
  test: {
    include: ["src/**/*.test.ts"],
  },
});
