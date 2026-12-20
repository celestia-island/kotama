import { defineConfig } from "vite";
import vue from "@vitejs/plugin-vue";
import vueJsx from "@vitejs/plugin-vue-jsx";

// Builds into `crates/desktop/ui-dist/` (gitignored). The committed
// `crates/desktop/dist/` placeholder keeps the cargo gate independent of
// pnpm; a build that should carry the view merges `tauri.ui.conf.json` via
// TAURI_CONFIG (see AGENTS.md) to point the webview here instead.
export default defineConfig({
  // hikari ships TSX components; without the Vue JSX transform esbuild emits
  // React runtime calls ("React is not defined" at test time, a bundle that
  // throws at run time).
  plugins: [vue(), vueJsx()],
  build: {
    outDir: "../ui-dist",
    emptyOutDir: true,
    target: "es2022",
  },
  test: {
    include: ["src/**/*.test.ts"],
  },
});
