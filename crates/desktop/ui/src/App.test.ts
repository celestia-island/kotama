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
});