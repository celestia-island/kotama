import { describe, expect, it } from "vitest";
import type { CfgJson } from "../../../contract/bindings/CfgJson";
import { nextCursor, parseAddress, summarize } from "./paging";

// A minimal document that satisfies the generated type. Field names are the
// contract's; if the DTO changes, this fails to compile and the view must follow.
const doc: CfgJson = {
  schema: "kotama.cfg/1",
  module: { id: "a".repeat(64), container: "elf64", arch: "x86_64", bitness: 64, base: "0x0" },
  function: {
    uri: "kotama://a/functions/0x1040",
    rva: "0x1040",
    name: null,
    size: 32,
    covered: 32,
    size_inferred: false,
    truncated: false,
    evidence: ["eh_frame"],
    bounds: { trust: "exact", limit: "0x1060" },
  },
  nodes: [
    {
      id: "0x1040",
      start: "0x1040",
      end: "0x1050",
      insn_count: 4,
      terminator: { kind: "jmp", insn: "e9" },
    },
  ],
  edges: [],
  symbols: [],
  layout: { rank: { "0x1040": 0 }, order: ["0x1040"] },
  incomplete: [],
  page: { cursor: "0x1040", blocks_total: 3, blocks_returned: 1, complete: false, next: "0x1060" },
};

// A second document that exercises what the first one leaves degenerate: a
// named function, coverage short of the size, inferred bounds, last page.
const lastPage: CfgJson = {
  ...doc,
  function: { ...doc.function, name: "kotama_open", size: 64, covered: 32, bounds: { trust: "inferred", limit: "0x1080" }, size_inferred: true },
  page: { cursor: "0x1060", blocks_total: 3, blocks_returned: 2, complete: true, next: null },
};

describe("summarize", () => {
  it("falls back to the address when the function has no name", () => {
    expect(summarize(doc).title).toBe("0x1040");
  });
  it("prefers the name when there is one", () => {
    expect(summarize(lastPage).title).toBe("kotama_open");
  });
  it("spans rva to the bounds limit", () => {
    expect(summarize(doc).range).toBe("0x1040–0x1060");
    expect(summarize(lastPage).range).toBe("0x1040–0x1080");
  });
  it("shows coverage short of the size as such", () => {
    expect(summarize(lastPage).covered).toBe("32 / 64 bytes");
  });
  it("carries an inferred tag when the bounds are a guess", () => {
    expect(summarize(lastPage).trust).toBe("inferred");
  });
  it("knows when there is no next page", () => {
    expect(summarize(lastPage).hasNext).toBe(false);
    expect(nextCursor(lastPage)).toBeNull();
  });
  it("shows the page against the function's total", () => {
    expect(summarize(doc).blocks).toBe("1 / 3 blocks");
  });
  it("carries the bounds trust tag", () => {
    expect(summarize(doc).trust).toBe("exact");
  });
  it("shows covered bytes against the size", () => {
    expect(summarize(doc).covered).toBe("32 / 32 bytes");
  });
  it("hands back the next cursor", () => {
    expect(summarize(doc).hasNext).toBe(true);
    expect(nextCursor(doc)).toBe("0x1060");
  });
});

describe("parseAddress", () => {
  it("accepts both spellings the shell accepts", () => {
    expect(parseAddress("0x1040")).toBe("0x1040");
    expect(parseAddress("4160")).toBe("0x1040");
    expect(parseAddress(" 0X1040 ")).toBe("0x1040");
    expect(parseAddress("+4160")).toBe("0x1040");
  });
  it("refuses what is not an address", () => {
    expect(parseAddress("")).toBeNull();
    expect(parseAddress("bc50")).toBeNull();
    expect(parseAddress("-1")).toBeNull();
  });
  it("keeps every bit of a large address and stops at u64", () => {
    expect(parseAddress("18446744073709551615")).toBe("0xffffffffffffffff");
    expect(parseAddress("18446744073709551616")).toBeNull();
    expect(parseAddress("0x10000000000000000")).toBeNull();
  });
});
