// Paging over a `kotama.cfg/1` document — pure, so it is tested without a
// webview. The shapes come from the generated bindings; the semantics from
// `docs/kotama.cfg.md`: addresses travel as lower-case `0x` strings (no
// bigint through `JSON.parse`), sizes as numbers, `page.next` is `null` on
// the last page.

import type { CfgJson } from "../../../contract/bindings/CfgJson";

/** What the view shows above the block list. */
export interface PageSummary {
  /** Function name when the module has one, else its address. */
  readonly title: string;
  /** `bounds.start–bounds.end` of the function, the document's spelling. */
  readonly range: string;
  /** `exact` or `inferred`: whether the bounds are the symbol's or a guess. */
  readonly trust: string;
  /** Blocks on this page against the function's total. */
  readonly blocks: string;
  /** Bytes the decompiler covered against the function's size. */
  readonly covered: string;
  /** Whether another page follows. */
  readonly hasNext: boolean;
}

/** Describe a page the way the terminal would: name or address, range, counts. */
export function summarize(doc: CfgJson): PageSummary {
  const fn = doc.function;
  return {
    title: fn.name ?? fn.rva,
    range: `${fn.rva}–${fn.bounds.limit}`,
    trust: fn.bounds.trust,
    blocks: `${doc.page.blocks_returned} / ${doc.page.blocks_total} blocks`,
    covered: `${fn.covered} / ${fn.size} bytes`,
    hasNext: doc.page.next !== null,
  };
}

/** The cursor for the next page, or `null` on the last one. */
export function nextCursor(doc: CfgJson): string | null {
  return doc.page.next;
}

/** Parse what a person types into the address box: `0x1040` or `4160`. The
 * shell's Rust side parses the same way; this only decides whether to send. */
export function parseAddress(text: string): string | null {
  // Rust's `parse_address` is the reference: trim, an optional leading `+`,
  // `0x`/`0X` hex, else decimal as an exact u64. BigInt, not Number — an
  // address past 2^53 would otherwise lose bits on the way to hex.
  const trimmed = text.trim().replace(/^\+/, "");
  const hex = /^(0x|0X)[0-9a-fA-F]+$/.test(trimmed);
  const decimal = /^\d+$/.test(trimmed);
  if (!hex && !decimal) return null;
  const value = BigInt(trimmed);
  // Rust parses into u64; past that it is not an address on this target.
  if (value > 0xffff_ffff_ffff_ffffn) return null;
  return `0x${value.toString(16)}`;
}
