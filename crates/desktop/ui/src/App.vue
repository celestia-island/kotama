<script setup lang="ts">
import { computed, h, onMounted, ref } from "vue";
import { getCurrentWindow } from "@tauri-apps/api/window";
import {
  HkButton,
  HTitleBar,
  PageActionSlot,
  provideActionBar,
  useActionBar,
} from "@celestia-island/hikari";
import type { CfgJson } from "../../../contract/bindings/CfgJson";
import { cfg } from "./cfg";
import { nextCursor, parseAddress, summarize } from "./paging";

// The chrome: hikari's title bar reads its actions from this context, and the
// page registers its own into it with `useActionBar`. Nothing here is hand-
// drawn — the ruling is HkTitleBar / useActionBar, not a custom bar.
provideActionBar();
const bar = useActionBar();
const maximized = ref(false);
const win = getCurrentWindow();
onMounted(async () => {
  maximized.value = await win.isMaximized();
});

const path = ref("");
const address = ref("");
const cursor = ref<string | null>(null);
const doc = ref<CfgJson | null>(null);
const error = ref("");
const busy = ref(false);
const summary = computed(() => (doc.value ? summarize(doc.value) : null));

async function load(next: string | null = null): Promise<void> {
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

// The page's primary action sits in the create seat of the action bar, per
// the page-chrome rule: a page whose main entry is not a create still rides
// the cluster's left edge in the plus's shape.
bar.setActions(
  () => [
    h(
      HkButton,
      {
        variant: "primary",
        disabled: busy.value || path.value === "",
        onClick: () => void load(),
      },
      () => (busy.value ? "Opening…" : "Open"),
    ),
  ],
  PageActionSlot.Create,
);

async function toggleMaximize(): Promise<void> {
  await win.toggleMaximize();
  maximized.value = await win.isMaximized();
}
</script>

<template>
  <HTitleBar
    title="kotama"
    :subtitle="summary ? summary.title : ''"
    :maximized="maximized"
    @minimize="win.minimize()"
    @toggle-maximize="toggleMaximize"
    @close="win.close()"
  />
  <main class="kotama-page">
    <form class="kotama-form" @submit.prevent="load()">
      <label>Binary <input v-model="path" placeholder="/bin/ls" /></label>
      <label>Function <input v-model="address" placeholder="0x1040 (optional)" /></label>
    </form>
    <p v-if="error" class="kotama-error">{{ error }}</p>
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
        <button type="button" :disabled="cursor === null" @click="load(cursor)">
          Next page
        </button>
      </footer>
    </section>
  </main>
</template>

<style scoped>
.kotama-page { padding: 16px; display: grid; gap: 12px; }
.kotama-form { display: flex; gap: 12px; }
.kotama-form label { display: grid; gap: 4px; }
.kotama-error { color: light-dark(#b42318, #f97066); }
.kotama-nodes { margin: 0; padding-left: 20px; font-variant-numeric: tabular-nums; }
.kotama-cfg footer { display: flex; justify-content: flex-end; }
</style>
