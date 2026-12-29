import { beforeEach, describe, expect, it, vi } from "vitest";

const invoke = vi.fn();
vi.mock("@tauri-apps/api/core", () => ({ invoke: (...args: unknown[]) => invoke(...args) }));

import { NARROW_KINDS, SCAN_KINDS, SCAN_SCHEMA, scanNext, scanStart } from "./scan";
import type { ScanJson } from "../../../contract/bindings/ScanJson";

const good: ScanJson = {
  schema: "kotama.scan/1",
  scan_id: "scan-0",
  hits: ["0x10", "0x20"],
  count: 2,
  truncated: false,
  unreadable_pages: 0,
};

describe("scan", () => {
  beforeEach(() => invoke.mockClear());
  it("names the contract and the kinds the server accepts", () => {
    expect(SCAN_SCHEMA).toBe("kotama.scan/1");
    expect(SCAN_KINDS).toEqual(["u32", "i32", "u64", "f32", "bytes"]);
    expect(NARROW_KINDS).toEqual(["unchanged", "changed", "increased", "decreased"]);
  });
  it("returns the document untouched when the schema is ours", async () => {
    invoke.mockResolvedValueOnce(good);
    await expect(scanStart({ pid: "42", kind: "u32", value: "7" })).resolves.toBe(good);
  });
  it("refuses a document that is not kotama.scan/1", async () => {
    invoke.mockResolvedValueOnce({ schema: "kotama.cfg/1" });
    await expect(scanStart({ pid: "42", kind: "u32", value: "7" })).rejects.toThrow(/scan\.schema/);
    invoke.mockResolvedValueOnce({ schema: "kotama.scan/2" });
    await expect(scanNext({ scan_id: "scan-1", kind: "changed" })).rejects.toThrow(/scan\.schema/);
  });
  it("passes scan_start arguments as strings under the wire's own keys", async () => {
    invoke.mockResolvedValueOnce(good);
    await scanStart({ pid: "42", kind: "u64", value: "0xffffffffffffffff" });
    expect(invoke).toHaveBeenCalledWith("scan_start", {
      pid: "42",
      kind: "u64",
      value: "0xffffffffffffffff",
    });
  });
  it("passes scan_next times only when the caller set it", async () => {
    invoke.mockResolvedValueOnce(good).mockResolvedValueOnce(good);
    await scanNext({ scan_id: "scan-1", kind: "changed", times: 3 });
    await scanNext({ scan_id: "scan-1", kind: "unchanged" });
    expect(invoke).toHaveBeenNthCalledWith(1, "scan_next", {
      scan_id: "scan-1",
      kind: "changed",
      times: 3,
    });
    expect(invoke).toHaveBeenNthCalledWith(2, "scan_next", {
      scan_id: "scan-1",
      kind: "unchanged",
    });
  });
});
