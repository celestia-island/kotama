<script setup lang="ts">
import { computed, h, ref } from "vue";
import { HkButton, useActionBar, usePagePrimaryAction } from "@celestia-island/hikari";
import type { CfgJson } from "../../../contract/bindings/CfgJson";
import { cfg } from "./cfg";
import { nextCursor, parseAddress, summarize } from "./paging";

const bar = useActionBar();

const path = ref("");
const address = ref("");
const cursor = ref<string | null>(null);
const doc = ref<CfgJson | null>(null);
const error = ref("");
const busy = ref(false);
const summary = computed(() => (doc.value ? summarize(doc.value) : null));

async function load(next: string | null = null): Promise<void> {
  if (busy.value || path.value === "") return;
  const fn = address.value.trim() ? parseAddress(address.value) : undefined;
  if (address.value.trim() && fn === null) {
    error.value = "Not an address (0x1040 or 4160).";
    return;
  }
  busy.value = true;
  error.value = "";
  try {
    doc.value = await cfg({ path: path.value, function: fn ?? undefined, cursor: next ?? undefined });
    cursor.value = nextCursor(doc.value);
  } catch (err) {
    doc.value = null;
    error.value = String(err);
  } finally {
    busy.value = false;
  }
}

// The page's main entry is an *open*, not a create: hikari's Primary slot is
// that grammar, and `usePagePrimaryAction` is its reference implementation
// (size, glyph, collapse, chrome height) — not a hand-rolled button.
usePagePrimaryAction({
  label: () => (busy.value ? "Opening…" : "Open"),
  icon: "FolderOpen",
  onRun: () => load(),
  disabled: () => busy.value || path.value === "",
  loading: () => busy.value,
});

// The function's name (or address) rides the cluster's centre slot — the
// channel hikari gives a page for its current subject.
bar.center.value = () => (summary.value ? [h("span", { class: "kotama-subject" }, summary.value.title)] : []);
</script>

<template>
  <main class="kotama-page">
    <form class="kotama-form" @submit.prevent="load()">
      <label>Binary <input v-model="path" placeholder="/bin/ls" /></label>
      <label>Function <input v-model="address" placeholder="0x1040 (optional)" /></label>
      <!-- HTML forbids implicit submission of a form whose only buttons are
           not submit buttons; this hidden one keeps Enter working. The
           visible Open lives in the action bar. -->
      <button type="submit" class="kotama-submit" tabindex="-1" aria-hidden="true"></button>
    </form>
    <p v-if="error" class="kotama-error" role="alert">{{ error }}</p>
    <section v-if="doc && summary" class="kotama-cfg">
      <header>
        <strong>{{ summary.title }}</strong>
        <span>{{ summary.range }} ({{ summary.trust }}) · {{ summary.blocks }} · {{ summary.covered }}</span>
      </header>
      <ol class="kotama-nodes">
        <li v-for="node in doc.nodes" :key="node.id">
          <code>{{ node.start }}–{{ node.end }}</code> · {{ node.insn_count }} insns →
          {{ node.terminator.kind }}
        </li>
      </ol>
      <footer>
        <HkButton :disabled="cursor === null || busy" @click="load(cursor)">Next page</HkButton>
      </footer>
    </section>
  </main>
</template>

<style scoped>
.kotama-page { padding: 16px; display: grid; gap: 12px; }
.kotama-form { display: flex; gap: 12px; }
.kotama-form label { display: grid; gap: 4px; }
.kotama-submit { position: absolute; width: 1px; height: 1px; overflow: hidden; clip: rect(0 0 0 0); }
.kotama-error { color: light-dark(#b42318, #f97066); }
.kotama-nodes { margin: 0; padding-left: 20px; font-variant-numeric: tabular-nums; }
.kotama-cfg footer { display: flex; justify-content: flex-end; }
</style>
