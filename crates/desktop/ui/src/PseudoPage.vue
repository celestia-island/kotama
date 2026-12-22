<script setup lang="ts">
import { computed, h, ref } from "vue";
import { useActionBar, usePagePrimaryAction } from "@celestia-island/hikari";
import type { PseudoJson } from "../../../contract/bindings/PseudoJson";
import { parseAddress } from "./paging";
import { pseudo } from "./pseudo";

const bar = useActionBar();

const path = ref("");
const address = ref("");
const doc = ref<PseudoJson | null>(null);
const error = ref("");
const busy = ref(false);
const summary = computed(() =>
  doc.value
    ? `${doc.value.function.name ?? doc.value.function.rva} · ${doc.value.function.rva}`
    : null,
);

async function load(): Promise<void> {
  if (busy.value || path.value === "") return;
  const fn = address.value.trim() ? parseAddress(address.value) : undefined;
  if (address.value.trim() && fn === null) {
    error.value = "Not an address (0x1040 or 4160).";
    return;
  }
  busy.value = true;
  error.value = "";
  try {
    doc.value = await pseudo({ path: path.value, function: fn ?? undefined });
  } catch (err) {
    doc.value = null;
    error.value = String(err);
  } finally {
    busy.value = false;
  }
}

// The page's main entry is an *open*, the same grammar as the other two views.
usePagePrimaryAction({
  label: () => (busy.value ? "Opening…" : "Open"),
  icon: "FolderOpen",
  onRun: () => load(),
  disabled: () => busy.value || path.value === "",
  loading: () => busy.value,
});

bar.setCenter(() => (summary.value ? [h("span", { class: "kotama-subject" }, summary.value)] : []));
</script>

<template>
  <main class="kotama-page">
    <form class="kotama-form" @submit.prevent="load()">
      <label>Binary <input v-model="path" placeholder="/bin/ls" /></label>
      <label>Function <input v-model="address" placeholder="0x1040 (optional)" /></label>
      <button type="submit" class="kotama-submit" tabindex="-1" aria-hidden="true"></button>
    </form>
    <p v-if="error" class="kotama-error" role="alert">{{ error }}</p>
    <section v-if="doc" class="kotama-pseudo">
      <header>
        <strong>{{ doc.function.name ?? doc.function.rva }}</strong>
        <span>{{ doc.uri }}</span>
      </header>
      <pre class="kotama-pseudo-text">{{ doc.text }}</pre>
    </section>
  </main>
</template>

<style scoped>
.kotama-page { padding: 16px; display: grid; gap: 12px; }
.kotama-form { display: flex; gap: 12px; }
.kotama-form label { display: grid; gap: 4px; }
.kotama-submit { position: absolute; width: 1px; height: 1px; overflow: hidden; clip: rect(0 0 0 0); }
.kotama-error { color: light-dark(#b42318, #f97066); }
.kotama-pseudo header { display: flex; align-items: baseline; gap: 12px; }
.kotama-pseudo-text { margin: 0; padding: 12px; overflow-x: auto; font-variant-numeric: tabular-nums; border: 1px solid light-dark(#e4e7ec, #344054); }
</style>
