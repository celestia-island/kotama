// The bridge to `invoke("pseudo", …)`: a path and an optional function address
// in, the `kotama.pseudo/1` document out. The schema is checked at runtime for
// the same reason `cfg.ts` checks its own.

import { invoke } from "@tauri-apps/api/core";
import type { PseudoJson } from "../../../contract/bindings/PseudoJson";

/** The `kotama.pseudo/1` schema string, as the document carries it. */
export const PSEUDO_SCHEMA = "kotama.pseudo/1";

/** The `pseudo` command's arguments, as the frontend sends them. */
export interface PseudoArgs {
  readonly path: string;
  /** Function RVA (`0x` hex or decimal). Absent = the first discovered. */
  readonly function?: string;
}

/** One function's pseudo-C. Rejects with the shell's text — the same words
 * `kotama pseudo` would print — or with `pseudo.schema` if the shell answered
 * something that is not a `kotama.pseudo/1` document. */
export async function pseudo(args: PseudoArgs): Promise<PseudoJson> {
  const doc: PseudoJson = await invoke("pseudo", { ...args });
  if ((doc as { schema?: unknown }).schema !== PSEUDO_SCHEMA) {
    throw new Error(
      `pseudo.schema: expected ${PSEUDO_SCHEMA}, got ${String((doc as { schema?: unknown }).schema)}`,
    );
  }
  return doc;
}
