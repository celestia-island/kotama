// @vitest-environment happy-dom
// The guard the first cut lacked: mount the whole shell in a DOM and assert the
// page's primary action actually reached the cluster. `provideActionBar` and
// `useActionBar` in one component silently drop every registration (Vue's
// `inject` never sees the component's own `provide`) — no type error, no unit
// test. The mount below is the line of defence:
//
// mutate: provide-and-use-in-one-component (the page reads the no-op stub;
//   "renders the Open action" fails)
// mutate: open-unreachable (the `usePagePrimaryAction` call removed;
//   two of the four tests fail)
// mutate: cluster-not-rendered (App.vue stops rendering ActionBarCluster;
//   "renders the Open action" fails)
//
// It has to be a mount, not an SSR string: the cluster renders before the page
// registers, and only the reactive re-render (which SSR never does) shows it.
import { describe, expect, it, vi } from "vitest";
import { mount } from "@vue/test-utils";
import { nextTick } from "vue";

const invoke = vi.fn();
vi.mock("@tauri-apps/api/core", () => ({ invoke: (...args: unknown[]) => invoke(...args) }));

import App from "./App.vue";

function mountShell() {
  return mount(App);
}

describe("the shell", () => {
  it("renders hikari's title bar with its three caption buttons", () => {
    const wrapper = mountShell();
    expect(wrapper.find(".hk-titlebar").exists()).toBe(true);
    expect(wrapper.findAll(".hk-titlebar-btn")).toHaveLength(3);
  });
  it("renders the Open action in the cluster — the page's main entry must be reachable", async () => {
    const wrapper = mountShell();
    await nextTick(); // the cluster registers its first button one tick after mount
    const open = wrapper.find(".kotama-bar-actions [aria-label=Open]");
    expect(open.exists()).toBe(true);
    expect(open.attributes("disabled")).toBeDefined(); // no path yet
  });
  it("enables Open once a binary is named and invokes cfg on click", async () => {
    invoke.mockResolvedValue({ schema: "kotama.cfg/1" });
    const wrapper = mountShell();
    await wrapper.find("input[placeholder=\"/bin/ls\"]").setValue("/bin/ls");
    const open = wrapper.find(".kotama-bar-actions [aria-label=Open]");
    expect(open.attributes("disabled")).toBeUndefined();
    await open.trigger("click");
    await new Promise((r) => setTimeout(r, 0));
    expect(invoke).toHaveBeenCalledWith("cfg", { path: "/bin/ls" });
  });
  it("keeps a submit control so Enter in the form opens too", () => {
    expect(mountShell().find("button[type=submit]").exists()).toBe(true);
  });
  it("switches to the functions view and invokes functions on Open", async () => {
    invoke.mockResolvedValue({
      schema: "kotama.functions/1",
      module: { id: "0".repeat(64), container: "elf64", arch: "x86_64", bitness: 64, base: "0x0" },
      count: 0,
      functions: [],
    });
    const wrapper = mountShell();
    await nextTick();
    const tab = wrapper.findAll(".hk-tabs-trigger").find((b) => b.text().includes("Functions"));
    expect(tab, "the Functions tab exists").toBeTruthy();
    await tab!.trigger("click");
    await nextTick();
    await wrapper.find("input[placeholder=\"/bin/ls\"]").setValue("/bin/ls");
    const open = wrapper.find(".kotama-bar-actions [aria-label=Open]");
    expect(open.attributes("disabled")).toBeUndefined();
    await open.trigger("click");
    await new Promise((r) => setTimeout(r, 0));
    expect(invoke).toHaveBeenCalledWith("functions", { path: "/bin/ls" });
  });
  it("renders the function table rows the shell answered", async () => {
    invoke.mockResolvedValue({
      schema: "kotama.functions/1",
      module: { id: "0".repeat(64), container: "elf64", arch: "x86_64", bitness: 64, base: "0x0" },
      count: 2,
      functions: [
        { rva: "0x1000", name: null, size: 16, size_inferred: true, evidence: ["sym"] },
        { rva: "0x1130", name: "main", size: 8, size_inferred: false, evidence: ["sym", "eh_frame"] },
      ],
    });
    const wrapper = mountShell();
    await nextTick();
    const tab = wrapper.findAll(".hk-tabs-trigger").find((b) => b.text().includes("Functions"));
    await tab!.trigger("click");
    await nextTick();
    await wrapper.find("input[placeholder=\"/bin/ls\"]").setValue("/bin/ls");
    await wrapper.find(".kotama-bar-actions [aria-label=Open]").trigger("click");
    await new Promise((r) => setTimeout(r, 0));
    await nextTick();
    const rows = wrapper.findAll(".kotama-table tbody tr");
    expect(rows).toHaveLength(2);
    expect(rows[0].text()).toContain("0x1000");
    expect(rows[0].text()).toContain("16 (inferred)");
    expect(rows[1].text()).toContain("main");
    expect(rows[1].text()).toContain("sym, eh_frame");
  });
  it("switches to the pseudo-C view and invokes pseudo with the function address", async () => {
    invoke.mockResolvedValue({
      schema: "kotama.pseudo/1",
      module: { id: "0".repeat(64), container: "elf64", arch: "x86_64", bitness: 64, base: "0x0" },
      function: { rva: "0x1130", name: "main", size: 16, size_inferred: false, evidence: ["sym"] },
      uri: "kotama://00/1130",
      text: "int main() { }",
    });
    const wrapper = mountShell();
    await nextTick();
    const tab = wrapper.findAll(".hk-tabs-trigger").find((b) => b.text().includes("Pseudo-C"));
    expect(tab, "the Pseudo-C tab exists").toBeTruthy();
    await tab!.trigger("click");
    await nextTick();
    await wrapper.find("input[placeholder=\"/bin/ls\"]").setValue("/bin/ls");
    await wrapper.find("input[placeholder=\"0x1040 (optional)\"]").setValue("0x1040");
    const open = wrapper.find(".kotama-bar-actions [aria-label=Open]");
    await open.trigger("click");
    await new Promise((r) => setTimeout(r, 0));
    expect(invoke).toHaveBeenCalledWith("pseudo", { path: "/bin/ls", function: "0x1040" });
  });
  it("refuses a bad function address in the pseudo-C view before invoking", async () => {
    const wrapper = mountShell();
    await nextTick();
    const tab = wrapper.findAll(".hk-tabs-trigger").find((b) => b.text().includes("Pseudo-C"));
    await tab!.trigger("click");
    await nextTick();
    await wrapper.find("input[placeholder=\"/bin/ls\"]").setValue("/bin/ls");
    await wrapper.find("input[placeholder=\"0x1040 (optional)\"]").setValue("nonsense");
    invoke.mockClear();
    await wrapper.find(".kotama-bar-actions [aria-label=Open]").trigger("click");
    await nextTick();
    expect(invoke).not.toHaveBeenCalled();
    expect(wrapper.find(".kotama-error").text()).toContain("Not an address");
  });
  it("renders the pseudo-C text the shell answered", async () => {
    invoke.mockResolvedValue({
      schema: "kotama.pseudo/1",
      module: { id: "0".repeat(64), container: "elf64", arch: "x86_64", bitness: 64, base: "0x0" },
      function: { rva: "0x1130", name: "main", size: 16, size_inferred: false, evidence: ["sym"] },
      uri: "kotama://00/1130",
      text: "int main() { return 0; }",
    });
    const wrapper = mountShell();
    await nextTick();
    const tab = wrapper.findAll(".hk-tabs-trigger").find((b) => b.text().includes("Pseudo-C"));
    await tab!.trigger("click");
    await nextTick();
    await wrapper.find("input[placeholder=\"/bin/ls\"]").setValue("/bin/ls");
    await wrapper.find(".kotama-bar-actions [aria-label=Open]").trigger("click");
    await new Promise((r) => setTimeout(r, 0));
    await nextTick();
    expect(wrapper.find(".kotama-pseudo-text").text()).toContain("int main()");
  });
  it("switches to the hex view and invokes hex with the start and length", async () => {
    invoke.mockResolvedValue({
      schema: "kotama.hex/1",
      module: { id: "0".repeat(64), container: "elf64", arch: "x86_64", bitness: 64, base: "0x0" },
      rva: "0x1000",
      len: 4,
      bytes: "48690021",
      segment: { rva: "0x1000", size: 23, read: true, write: false, execute: true },
    });
    const wrapper = mountShell();
    await nextTick();
    const tab = wrapper.findAll(".hk-tabs-trigger").find((b) => b.text() === "Hex");
    expect(tab, "the Hex tab exists").toBeTruthy();
    await tab!.trigger("click");
    await nextTick();
    await wrapper.find("input[placeholder=\"/bin/ls\"]").setValue("/bin/ls");
    await wrapper.find("input[placeholder=\"0x1040\"]").setValue("0x1000");
    await wrapper.find("input[placeholder=\"256 (optional)\"]").setValue("4");
    await wrapper.find(".kotama-bar-actions [aria-label=Open]").trigger("click");
    await new Promise((r) => setTimeout(r, 0));
    expect(invoke).toHaveBeenCalledWith("hex", { path: "/bin/ls", rva: "0x1000", len: 4 });
    await nextTick();
    const cells = wrapper.findAll(".kotama-hex-cells code");
    expect(cells).toHaveLength(4);
    expect(wrapper.find(".kotama-hex-ascii").text()).toBe("Hi.!");
    expect(wrapper.find(".kotama-hex-offset").text()).toBe("0x1000");
  });
  it("refuses a hex view without a start or with a bad length before invoking", async () => {
    const wrapper = mountShell();
    await nextTick();
    const tab = wrapper.findAll(".hk-tabs-trigger").find((b) => b.text() === "Hex");
    await tab!.trigger("click");
    await nextTick();
    await wrapper.find("input[placeholder=\"/bin/ls\"]").setValue("/bin/ls");
    invoke.mockClear();
    await wrapper.find(".kotama-bar-actions [aria-label=Open]").trigger("click");
    await nextTick();
    expect(invoke).not.toHaveBeenCalled();
    expect(wrapper.find(".kotama-error").text()).toContain("A start address is required");
    await wrapper.find("input[placeholder=\"0x1040\"]").setValue("0x1000");
    await wrapper.find("input[placeholder=\"256 (optional)\"]").setValue("nonsense");
    await wrapper.find(".kotama-bar-actions [aria-label=Open]").trigger("click");
    await nextTick();
    expect(invoke).not.toHaveBeenCalled();
    expect(wrapper.find(".kotama-error").text()).toContain("Length must be a positive number");
  });
  it("says so when the hex window lies in no section", async () => {
    invoke.mockResolvedValue({
      schema: "kotama.hex/1",
      module: { id: "0".repeat(64), container: "elf64", arch: "x86_64", bitness: 64, base: "0x0" },
      rva: "0x0",
      len: 0,
      bytes: "",
      segment: null,
    });
    const wrapper = mountShell();
    await nextTick();
    const tab = wrapper.findAll(".hk-tabs-trigger").find((b) => b.text() === "Hex");
    await tab!.trigger("click");
    await nextTick();
    await wrapper.find("input[placeholder=\"/bin/ls\"]").setValue("/bin/ls");
    await wrapper.find("input[placeholder=\"0x1040\"]").setValue("0x0");
    await wrapper.find(".kotama-bar-actions [aria-label=Open]").trigger("click");
    await new Promise((r) => setTimeout(r, 0));
    await nextTick();
    expect(wrapper.find(".kotama-hex-empty").text()).toContain("no section");
  });
  it("shows the section's bounds and permission letters in the header and the subject", async () => {
    // mutate: segment-letters-dropped (the header stops naming the section or
    // its permissions) and mutate: subject-cleared (the bar centre goes empty) -
    // both are caught here, once with an executable section and once with a
    // writable one.
    for (const [segment, letters] of [
      [{ rva: "0x2000", size: 24, read: true, write: false, execute: true }, "xr"],
      [{ rva: "0x2000", size: 24, read: true, write: true, execute: false }, "wr"],
    ] as const) {
      invoke.mockResolvedValue({
        schema: "kotama.hex/1",
        module: { id: "0".repeat(64), container: "elf64", arch: "x86_64", bitness: 64, base: "0x0" },
        rva: "0x2000",
        len: 2,
        bytes: "4142",
        segment,
      });
      const wrapper = mountShell();
      await nextTick();
      const tab = wrapper.findAll(".hk-tabs-trigger").find((b) => b.text() === "Hex");
      await tab!.trigger("click");
      await nextTick();
      await wrapper.find("input[placeholder=\"/bin/ls\"]").setValue("/bin/ls");
      await wrapper.find("input[placeholder=\"0x1040\"]").setValue("0x2000");
      await wrapper.find(".kotama-bar-actions [aria-label=Open]").trigger("click");
      await new Promise((r) => setTimeout(r, 0));
      await nextTick();
      const header = wrapper.find(".kotama-hex header").text();
      expect(header).toContain("0x2000+24");
      const shown = header
        .slice(header.indexOf("0x2000+24") + "0x2000+24".length)
        .trim();
      expect(shown, "permission letters").toBe(letters);
      expect(wrapper.find(".kotama-bar-center").text()).toContain("0x2000 · 2 bytes");
      wrapper.unmount();
    }
  });
});
it("switches to the scan view, starts a scan, renders hits and narrows it", async () => {
  invoke.mockReset();
  invoke
    .mockResolvedValueOnce({
      schema: "kotama.scan/1",
      scan_id: "scan-0",
      hits: ["0x10", "0x20"],
      count: 2,
      truncated: false,
      unreadable_pages: 0,
    })
    .mockResolvedValueOnce({
      schema: "kotama.scan/1",
      scan_id: "scan-0",
      hits: ["0x20"],
      count: 1,
      truncated: true,
      unreadable_pages: 2,
    });
  const wrapper = mountShell();
  await nextTick();
  const tab = wrapper.findAll(".hk-tabs-trigger").find((b) => b.text() === "Scan");
  expect(tab, "the Scan tab exists").toBeTruthy();
  await tab!.trigger("click");
  await nextTick();
  const scan = wrapper.find(".kotama-bar-actions [aria-label=Scan]");
  expect(scan.exists()).toBe(true);
  expect(scan.attributes("disabled")).toBeDefined();
  await wrapper.find("input[aria-label=\"PID\"]").setValue("42");
  await wrapper.find("input[aria-label=\"Value\"]").setValue("0x10");
  expect(scan.attributes("disabled")).toBeUndefined();
  await scan.trigger("click");
  await new Promise((r) => setTimeout(r, 0));
  await nextTick();
  expect(invoke).toHaveBeenCalledWith("scan_start", { pid: "42", kind: "u32", value: "0x10" });
  expect(wrapper.findAll(".kotama-hits code").map((n) => n.text())).toEqual(["0x10", "0x20"]);
  expect(wrapper.find(".kotama-scan header").text()).toContain("2 hits");
  await wrapper.find("select[aria-label=\"Narrow kind\"]").setValue("changed");
  await wrapper.find("input[aria-label=\"Times\"]").setValue("3");
  await wrapper.find(".kotama-scan footer button").trigger("click");
  await new Promise((resolve) => setTimeout(resolve, 0));
  await nextTick();
  expect(invoke).toHaveBeenLastCalledWith("scan_next", {
    scan_id: "scan-0",
    kind: "changed",
    times: 3,
  });
  expect(wrapper.findAll(".kotama-hits code").map((n) => n.text())).toEqual(["0x20"]);
  const header = wrapper.find(".kotama-scan header").text();
  expect(header).toContain("1 hits");
  expect(header).toContain("truncated at the hit cap");
  expect(header).toContain("2 unreadable pages");
});
it("refuses out-of-range narrow times before invoking scan_next", async () => {
  invoke.mockReset();
  invoke.mockResolvedValueOnce({
   schema: "kotama.scan/1",
    scan_id: "scan-0",
    hits: ["0x10"],
    count: 1,
    truncated: false,
    unreadable_pages: 0,
  });
  const wrapper = mountShell();
  await nextTick();
  const tab = wrapper.findAll(".hk-tabs-trigger").find((b) => b.text() === "Scan");
  await tab!.trigger("click");
  await nextTick();
  await wrapper.find("input[aria-label=\"PID\"]").setValue("42");
  await wrapper.find("input[aria-label=\"Value\"]").setValue("7");
  await wrapper.find(".kotama-bar-actions [aria-label=Scan]").trigger("click");
  await new Promise((resolve) => setTimeout(resolve, 0));
  await nextTick();
  await wrapper.find("input[aria-label=\"Times\"]").setValue("0");
  await wrapper.find(".kotama-scan footer button").trigger("click");
  await nextTick();
  expect(invoke).toHaveBeenCalledTimes(1);
  expect(wrapper.find(".kotama-error").text()).toContain("Times must be 1..=16.");
});
