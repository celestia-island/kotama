// The bridge to `invoke("functions", …)`: one path in, the `kotama.functions/1`
// table out. The schema is checked at runtime because `invoke`'s generic is a
// cast, not a parse (the rule `cfg.ts` follows).

import { invoke } from "@tauri-apps/api/core";
import type { FunctionsJson } from "../../../contract/bindings/FunctionsJson";

/** The `kotama.functions/1` schema string, as the document carries it. */
export const FUNCTIONS_SCHEMA = "kotama.functions/1";

/** The `functions` command's arguments, as the frontend sends them. */
export interface FunctionsArgs {
  readonly path: string;
}

/** One module's function table. Rejects with the shell's text — the same words
 * `kotama functions` would print — or with `functions.schema` if the shell
 * answered something that is not a `kotama.functions/1` document. */
export async function functions(args: FunctionsArgs): Promise<FunctionsJson> {
  const doc: FunctionsJson = await invoke("functions", { path: args.path });
  if ((doc as { schema?: unknown }).schema !== FUNCTIONS_SCHEMA) {
    throw new Error(
      `functions.schema: expected ${FUNCTIONS_SCHEMA}, got ${String((doc as { schema?: unknown }).schema)}`,
    );
  }
  return doc;
}
