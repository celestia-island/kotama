<script setup lang="ts">
import { computed, h, ref } from "vue";
import { useActionBar, usePagePrimaryAction } from "@celestia-island/hikari";
import type { FunctionsJson } from "../../../contract/bindings/FunctionsJson";
import { functions } from "./functions";

const bar = useActionBar();

const path = ref("");
const doc = ref<FunctionsJson | null>(null);
const error = ref("");
const busy = ref(false);
const summary = computed(() =>
  doc.value ? `${doc.value.count} functions · ${doc.value.module.container} ${doc.value.module.arch}` : null,
);

async function load(): Promise<void> {
  if (busy.value || path.value === "") return;
  busy.value = true;
  error.value = "";
  try {
    doc.value = await functions({ path: path.value });
  } catch (err) {
    doc.value = null;
    error.value = String(err);
  } finally {
    busy.value = false;
  }
}

// The page's main entry is an *open*, the same grammar as the CFG page: the
// Primary slot through hikari's reference implementation.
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
      <!-- HTML forbids implicit submission of a form whose only buttons are
           not submit buttons; this hidden one keeps Enter working. -->
      <button type="submit" class="kotama-submit" tabindex="-1" aria-hidden="true"></button>
    </form>
    <p v-if="error" class="kotama-error" role="alert">{{ error }}</p>
    <section v-if="doc" class="kotama-functions">
      <header>
        <strong>{{ doc.module.container }} · {{ doc.module.arch }}</strong>
        <span>{{ doc.count }} functions</span>
      </header>
      <table class="kotama-table">
        <thead>
          <tr><th>RVA</th><th>Name</th><th>Size</th><th>Evidence</th></tr>
        </thead>
        <tbody>
          <tr v-for="row in doc.functions" :key="row.rva">
            <td><code>{{ row.rva }}</code></td>
            <td>{{ row.name ?? "—" }}</td>
            <td>{{ row.size }}{{ row.size_inferred ? " (inferred)" : "" }}</td>
            <td>{{ row.evidence.join(", ") }}</td>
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
.kotama-functions header { display: flex; align-items: baseline; gap: 12px; }
.kotama-table { border-collapse: collapse; width: 100%; font-variant-numeric: tabular-nums; }
.kotama-table th, .kotama-table td { text-align: left; padding: 4px 8px; border-bottom: 1px solid light-dark(#e4e7ec, #344054); }
</style>
