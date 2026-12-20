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

describe("summarize", () => {
  it("falls back to the address when the function has no name", () => {
    expect(summarize(doc).title).toBe("0x1040");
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
  it("hands back the next cursor and knows when there is none", () => {
    expect(summarize(doc).hasNext).toBe(true);
    expect(nextCursor(doc)).toBe("0x1060");
    expect(nextCursor({ ...doc, page: { ...doc.page, next: null } })).toBeNull();
  });
});

describe("parseAddress", () => {
  it("accepts both spellings the shell accepts", () => {
    expect(parseAddress("0x1040")).toBe("0x1040");
    expect(parseAddress("4160")).toBe("0x1040");
    expect(parseAddress(" 0X1040 ")).toBe("0x1040");
  });
  it("refuses what is not an address", () => {
    expect(parseAddress("")).toBeNull();
    expect(parseAddress("bc50")).toBeNull();
    expect(parseAddress("-1")).toBeNull();
  });
});
