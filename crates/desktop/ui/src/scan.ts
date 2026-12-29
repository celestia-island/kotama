// The bridge to `invoke("scan_start", …)` and `invoke("scan_next", …)`: the
// shell's two scan commands return the `kotama.scan/1` document from the
// contract bindings. The schema is checked at runtime because `invoke`'s
// generic is a cast, not a parse (the rule `cfg.ts` follows).

import { invoke } from "@tauri-apps/api/core";
import type { ScanJson } from "../../../contract/bindings/ScanJson";

/** The `kotama.scan/1` schema string, as the document carries it. */
export const SCAN_SCHEMA = "kotama.scan/1";

/** The initial-scan value kinds the server's `scan_start` accepts. */
export const SCAN_KINDS = ["u32", "i32", "u64", "f32", "bytes"] as const;
/** One of the kinds `scan_start` accepts. */
export type ScanKind = (typeof SCAN_KINDS)[number];

/** The predicates `scan_next` accepts. */
export const NARROW_KINDS = ["unchanged", "changed", "increased", "decreased"] as const;
/** One of the predicates `scan_next` accepts. */
export type NarrowKind = (typeof NARROW_KINDS)[number];

/** `scan_start`'s arguments, as the wire expects them (all strings). */
export interface ScanStartArgs {
  /** Target pid typed in the shell. */
  readonly pid: string;
  /** Value kind. */
  readonly kind: ScanKind;
  /** Value text; the shell parses it for the kind. */
  readonly value: string;
}

/** `scan_next`'s arguments, as the wire expects them. */
export interface ScanNextArgs {
  /** The scan id `scan_start` returned. */
  readonly scan_id: string;
  /** Narrowing predicate. */
  readonly kind: NarrowKind;
  /** Repeats, 1..=16; omitted = once. */
  readonly times?: number;
}

function checked(doc: ScanJson): ScanJson {
  if ((doc as { schema?: unknown }).schema !== SCAN_SCHEMA) {
    throw new Error(
      `scan.schema: expected ${SCAN_SCHEMA}, got ${String((doc as { schema?: unknown }).schema)}`,
    );
  }
  return doc;
}

/** Start a scan; the result is checked as `kotama.scan/1`. */
export async function scanStart(args: ScanStartArgs): Promise<ScanJson> {
  const doc: ScanJson = await invoke("scan_start", {
    pid: args.pid,
    kind: args.kind,
    value: args.value,
  });
  return checked(doc);
}

/** Narrow a scan; `times` is omitted on the wire when the caller did not set it. */
export async function scanNext(args: ScanNextArgs): Promise<ScanJson> {
  const wire: { scan_id: string; kind: NarrowKind; times?: number } = {
    scan_id: args.scan_id,
    kind: args.kind,
  };
  if (args.times !== undefined) {
    wire.times = args.times;
  }
  const doc: ScanJson = await invoke("scan_next", wire);
  return checked(doc);
}
