<script setup lang="ts">
import { computed, h, ref } from "vue";
import { useActionBar, usePagePrimaryAction } from "@celestia-island/hikari";
import type { HexJson } from "../../../contract/bindings/HexJson";
import { hex, rowsOf } from "./hex";
import { parseAddress } from "./paging";

const bar = useActionBar();

const path = ref("");
const rva = ref("");
const len = ref("");
const doc = ref<HexJson | null>(null);
const error = ref("");
const busy = ref(false);
const rows = computed(() => (doc.value ? rowsOf(doc.value) : []));
const summary = computed(() =>
  doc.value ? `${doc.value.rva} · ${doc.value.len} bytes` : null,
);

async function load(): Promise<void> {
  if (busy.value || path.value === "") return;
  const start = rva.value.trim() ? parseAddress(rva.value) : null;
  if (start === null) {
    error.value = "A start address is required (0x1040 or 4160).";
    return;
  }
  const length = len.value.trim() === "" ? undefined : Number.parseInt(len.value, 10);
  if (length !== undefined && (!Number.isInteger(length) || length <= 0)) {
    error.value = "Length must be a positive number of bytes.";
    return;
  }
  busy.value = true;
  error.value = "";
  try {
    doc.value = await hex({ path: path.value, rva: rva.value.trim(), len: length });
  } catch (err) {
    doc.value = null;
    error.value = String(err);
  } finally {
    busy.value = false;
  }
}

// The page's main entry is an *open*, the same grammar as the other views.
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
      <label>Start <input v-model="rva" placeholder="0x1040" /></label>
      <label>Bytes <input v-model="len" placeholder="256 (optional)" /></label>
      <button type="submit" class="kotama-submit" tabindex="-1" aria-hidden="true"></button>
    </form>
    <p v-if="error" class="kotama-error" role="alert">{{ error }}</p>
    <section v-if="doc" class="kotama-hex">
      <header>
        <strong>{{ doc.rva }}</strong>
        <span>{{ doc.len }} bytes<template v-if="doc.segment"> · {{ doc.segment.rva }}+{{ doc.segment.size }} {{ doc.segment.execute ? "x" : "" }}{{ doc.segment.write ? "w" : "" }}{{ doc.segment.read ? "r" : "" }}</template><template v-else> · no section</template></span>
      </header>
      <p v-if="doc.len === 0" class="kotama-hex-empty">Nothing to read at this address: it lies in no section with file bytes behind it.</p>
      <table v-else class="kotama-hex-table">
        <tbody>
          <tr v-for="row in rows" :key="row.offset">
            <td class="kotama-hex-offset">{{ row.offset }}</td>
            <td class="kotama-hex-cells"><code v-for="(cell, i) in row.cells" :key="i" :class="{ 'kotama-hex-gap': i === 7 }">{{ cell }}</code></td>
            <td class="kotama-hex-ascii">{{ row.ascii }}</td>
          </tr>
        </tbody>
      </table>
    </section>
  </main>
</template>

<style scoped>
.kotama-page { padding: 16px; display: grid; gap: 12px; }
.kotama-form { display: flex; gap: 12px; }
.kotama-form label { display: grid; gap: 4px; }
.kotama-submit { position: absolute; width: 1px; height: 1px; overflow: hidden; clip: rect(0 0 0 0); }
.kotama-error { color: light-dark(#b42318, #f97066); }
.kotama-hex header { display: flex; align-items: baseline; gap: 12px; }
.kotama-hex-empty { color: light-dark(#475467, #98a2b3); }
.kotama-hex-table { border-collapse: collapse; font-variant-numeric: tabular-nums; }
.kotama-hex-table td { padding: 1px 8px; white-space: pre; }
.kotama-hex-offset { color: light-dark(#475467, #98a2b3); }
.kotama-hex-cells code { margin-right: 4px; }
.kotama-hex-gap { margin-left: 8px; }
.kotama-hex-ascii { color: light-dark(#475467, #98a2b3); }
</style>
