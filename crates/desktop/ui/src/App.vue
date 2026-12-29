<script setup lang="ts">
import { defineComponent, h, onMounted, onUnmounted, ref } from "vue";
import {
  HTabs,
  HTitleBar,
  provideActionBar,
  resolveWindowApi,
  watchMaximizedState,
} from "@celestia-island/hikari";
import type { TabItem } from "@celestia-island/hikari";
import CfgPage from "./CfgPage.vue";
import FunctionsPage from "./FunctionsPage.vue";
import PseudoPage from "./PseudoPage.vue";
import HexPage from "./HexPage.vue";
import ScanPage from "./ScanPage.vue";

// The shell. `provideActionBar` and the page's `useActionBar` MUST live in
// different components: Vue's `inject` only walks the parent chain, so a
// component that provides and then injects in the same setup gets hikari's
// no-op stub and every `setActions` call vanishes (the first cut did exactly
// that, and the Open button never existed). Here the shell provides, renders
// the title bar and the cluster the registrations flow into; the page, one
// level down, registers.
const bar = provideActionBar();

// Five views in one shell: CFG, the function table, pseudo-C, hex and the live
// scan. `HTabs` is hikari's strip; switching unmounts the other page, and a page's action-bar
// registration dies with its scope.
const view = ref("cfg");
const tabs: TabItem[] = [
  { key: "cfg", label: "CFG" },
  { key: "functions", label: "Functions" },
  { key: "pseudo", label: "Pseudo-C" },
  { key: "hex", label: "Hex" },
  { key: "scan", label: "Scan" },
];

// The cluster: every registration's renderer, in slot order. A tiny render
// component is the honest minimum — chest has whole layouts for this; the
// point is that *something* owned by the provider draws the VNodes.
const ActionBarCluster = defineComponent({
  setup() {
    return () => h("div", { class: "kotama-bar" }, [
      h("div", { class: "kotama-bar-center" }, bar.center.value ? bar.center.value() : []),
      h("div", { class: "kotama-bar-actions" }, bar.actions.value.flatMap((render) => render())),
    ]);
  },
});

// The caption buttons' state comes from hikari's one read path, which
// re-reads on resize — so a double-click on the drag region, not just our
// own button, keeps the glyph honest.
const api = resolveWindowApi();
const maximized = ref(false);
let stop: (() => void) | undefined;
onMounted(() => {
  stop = watchMaximizedState(api, (value) => {
    maximized.value = value;
  });
});
onUnmounted(() => stop?.());
</script>

<template>
  <HTitleBar
    title="kotama"
    :maximized="maximized"
    @minimize="api?.minimize()"
    @toggle-maximize="api?.toggleMaximize()"
    @close="api?.close()"
  />
  <ActionBarCluster />
  <HTabs v-model="view" :tabs="tabs" class="kotama-views" />
  <CfgPage v-if="view === 'cfg'" />
  <FunctionsPage v-else-if="view === 'functions'" />
  <PseudoPage v-else-if="view === 'pseudo'" />
  <HexPage v-else-if="view === 'hex'" />
  <ScanPage v-else />
</template>

<style>
/* The title bar is a fixed band; everything below it must make room (the
 * host offsets — hikari's reset does not). */
html,
body,
#app {
  margin: 0;
  min-height: 100%;
}
#app {
  /* 32px is hikari's title-bar band; its own `--hk-tb-height` is declared on
   * the bar, not on an ancestor, so it never inherits down to here. */
  padding-top: 32px;
  box-sizing: border-box;
}
.kotama-views {
  padding: 8px 16px 0;
}
.kotama-bar {
  display: flex;
  align-items: center;
  justify-content: flex-end;
  gap: 8px;
  padding: 8px 16px 0;
}
.kotama-bar-center {
  margin-right: auto;
  font-variant-numeric: tabular-nums;
}
.kotama-bar-actions {
  display: flex;
  gap: 8px;
}
</style>
