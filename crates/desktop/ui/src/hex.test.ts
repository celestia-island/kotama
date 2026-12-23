import { describe, expect, it, vi } from "vitest";

const invoke = vi.fn();
vi.mock("@tauri-apps/api/core", () => ({ invoke: (...args: unknown[]) => invoke(...args) }));

import { HEX_SCHEMA, hex, rowsOf } from "./hex";
import type { HexJson } from "../../../contract/bindings/HexJson";

const good = { schema: HEX_SCHEMA } as HexJson;

function window(rva: string, bytes: string): HexJson {
  return {
    schema: HEX_SCHEMA,
    module: { id: "0".repeat(64), container: "elf64", arch: "x86_64", bitness: 64, base: "0x0" },
    rva,
    len: bytes.length / 2,
    bytes,
    segment: null,
  };
}

describe("hex", () => {
  it("names the contract the shell answers", () => {
    // mutate: schema-followed (the literal replaced by the constant) - this
    // pin catches it; pinned, never read from the constant.
    expect(HEX_SCHEMA).toBe("kotama.hex/1");
  });
  it("returns the document untouched when the schema is ours", async () => {
    invoke.mockResolvedValueOnce(good);
    await expect(hex({ path: "/bin/ls", rva: "0x1000" })).resolves.toBe(good);
  });
  it("refuses a document that is not kotama.hex/1 — the runtime half of the contract", async () => {
    invoke.mockResolvedValueOnce({ schema: "kotama.pseudo/1" });
    await expect(hex({ path: "/bin/ls", rva: "0x1000" })).rejects.toThrow(/hex.schema/);
  });
  it("passes the path, the start and the optional length through", async () => {
    invoke.mockResolvedValueOnce(good);
    await hex({ path: "/bin/ls", rva: "0x1000", len: 64 });
    expect(invoke).toHaveBeenCalledWith("hex", { path: "/bin/ls", rva: "0x1000", len: 64 });
  });
});

describe("rowsOf", () => {
  // mutate: row-offset-off-by-one (rows are numbered from one byte late) and
  // mutate: ascii-unfiltered (non-printables pass through) - both are caught
  // by the table below.
  it("lays the window out in sixteen-byte rows with offsets and ASCII", () => {
    // 0x48 H, 0x69 i, 0x00 NUL (a dot), 0x21 !, then twelve NULs to fill the row,
    // then one byte into a second row.
    const bytes = "48690021" + "00".repeat(12) + "7f";
    const rows = rowsOf(window("0x1000", bytes));
    expect(rows).toHaveLength(2);
    expect(rows[0].offset).toBe("0x1000");
    expect(rows[0].cells).toHaveLength(16);
    expect(rows[0].ascii).toBe("Hi.!............");
    expect(rows[1].offset).toBe("0x1010");
    expect(rows[1].cells).toEqual(["7f"]);
    expect(rows[1].ascii).toBe(".");
  });
  it("an empty window has no rows", () => {
    expect(rowsOf(window("0x0", ""))).toEqual([]);
  });
});
