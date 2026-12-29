<script setup lang="ts">
import { computed, h, ref } from "vue";
import { HkButton, useActionBar, usePagePrimaryAction } from "@celestia-island/hikari";
import type { ScanJson } from "../../../contract/bindings/ScanJson";
import {
  NARROW_KINDS,
  SCAN_KINDS,
  scanNext,
  scanStart,
  type NarrowKind,
  type ScanKind,
} from "./scan";

const bar = useActionBar();

const VALUE_HINTS: Record<ScanKind, string> = {
  u32: "42 or 0x2a",
  i32: "-7",
  u64: "0x100000000",
  f32: "1.5",
  bytes: "0a0b",
};

const pid = ref("");
const kind = ref<ScanKind>("u32");
const value = ref("");
const scan = ref<ScanJson | null>(null);
const narrowKind = ref<NarrowKind>("unchanged");
const times = ref("1");
const error = ref("");
const busy = ref(false);

const valueHint = computed(() => VALUE_HINTS[kind.value]);
const summary = computed(() => {
  if (!scan.value) return null;
  const flags = [
    scan.value.truncated ? "truncated" : null,
    scan.value.unreadable_pages > 0 ? `${scan.value.unreadable_pages} unreadable pages` : null,
  ].filter((flag): flag is string => flag !== null);
  const base = `${scan.value.count} hits · scan ${scan.value.scan_id}`;
  return flags.length > 0 ? `${base} · ${flags.join(" · ")}` : base;
});

async function start(): Promise<void> {
  if (busy.value || pid.value.trim() === "" || value.value.trim() === "") return;
  busy.value = true;
  error.value = "";
  try {
    scan.value = await scanStart({
      pid: pid.value.trim(),
      kind: kind.value,
      value: value.value.trim(),
    });
  } catch (err) {
    scan.value = null;
    error.value = String(err);
  } finally {
    busy.value = false;
  }
}

async function narrow(): Promise<void> {
  if (busy.value || scan.value === null) return;
  const raw = times.value.trim();
  const count = raw === "" ? undefined : Number(raw);
  if (count !== undefined && (!Number.isInteger(count) || count < 1 || count > 16)) {
    error.value = "Times must be 1..=16.";
    return;
  }
  busy.value = true;
  error.value = "";
  try {
    scan.value = await scanNext({
      scan_id: scan.value.scan_id,
      kind: narrowKind.value,
      times: count,
    });
  } catch (err) {
    error.value = String(err);
  } finally {
    busy.value = false;
  }
}

// The page's main entry is a new scan: hikari's Primary slot is that grammar,
// and `usePagePrimaryAction` is its reference implementation.
usePagePrimaryAction({
  label: () => (busy.value ? "Scanning…" : "Scan"),
  icon: "Search",
  onRun: () => start(),
  disabled: () => busy.value || pid.value.trim() === "" || value.value.trim() === "",
  loading: () => busy.value,
});

bar.setCenter(() => (summary.value ? [h("span", { class: "kotama-subject" }, summary.value)] : []));
</script>

<template>
  <main class="kotama-page">
    <form class="kotama-form" @submit.prevent="start()">
      <label>PID <input v-model="pid" aria-label="PID" placeholder="1234" inputmode="numeric" /></label>
      <label>
        Kind
        <select v-model="kind" aria-label="Scan kind">
          <option v-for="k in SCAN_KINDS" :key="k" :value="k">{{ k }}</option>
        </select>
      </label>
      <label>Value <input v-model="value" aria-label="Value" :placeholder="valueHint" /></label>
      <!-- HTML forbids implicit submission of a form whose only buttons are
           not submit buttons; this hidden one keeps Enter working. The
           visible Scan lives in the action bar. -->
      <button type="submit" class="kotama-submit" tabindex="-1" aria-hidden="true"></button>
    </form>
    <p v-if="error" class="kotama-error" role="alert">{{ error }}</p>
    <section v-if="scan" class="kotama-scan">
      <header>
        <strong>{{ scan.count }} hits</strong>
        <span>scan <code>{{ scan.scan_id }}</code></span>
        <span v-if="scan.truncated" class="kotama-warn" data-flag="truncated">truncated at the hit cap</span>
        <span v-if="scan.unreadable_pages > 0" class="kotama-warn" data-flag="unreadable">
          {{ scan.unreadable_pages }} unreadable pages
        </span>
      </header>
      <form class="kotama-form kotama-narrow" @submit.prevent="narrow()">
        <label>
          Narrow
          <select v-model="narrowKind" aria-label="Narrow kind">
            <option v-for="n in NARROW_KINDS" :key="n" :value="n">{{ n }}</option>
          </select>
        </label>
        <label>Times <input v-model="times" aria-label="Times" placeholder="1" inputmode="numeric" /></label>
        <button type="submit" class="kotama-submit" tabindex="-1" aria-hidden="true"></button>
      </form>
      <p v-if="scan.hits.length === 0" class="kotama-empty">No hits.</p>
      <ol v-else class="kotama-hits">
        <li v-for="hit in scan.hits" :key="hit"><code>{{ hit }}</code></li>
      </ol>
      <footer>
        <HkButton :disabled="busy" @click="narrow()">Narrow</HkButton>
      </footer>
    </section>
  </main>
</template>

<style scoped>
.kotama-page { padding: 16px; display: grid; gap: 12px; }
.kotama-form { display: flex; gap: 12px; flex-wrap: wrap; }
.kotama-form label { display: grid; gap: 4px; }
.kotama-form input, .kotama-form select { min-width: 96px; }
.kotama-submit { position: absolute; width: 1px; height: 1px; overflow: hidden; clip: rect(0 0 0 0); }
.kotama-error { color: light-dark(#b42318, #f97066); }
.kotama-warn { color: light-dark(#b54708, #f7b27a); }
.kotama-scan header { display: flex; align-items: baseline; gap: 12px; flex-wrap: wrap; }
.kotama-empty { color: light-dark(#475467, #98a2b3); }
.kotama-hits { margin: 0; padding-left: 20px; font-variant-numeric: tabular-nums; }
.kotama-scan footer { display: flex; justify-content: flex-end; }
</style>
