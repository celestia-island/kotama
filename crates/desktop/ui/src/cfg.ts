// The one bridge to the shell: `invoke("cfg", …)`. The argument names are the
// wire's (snake_case, pinned by `rename_all` on the Rust side); the result is
// typed as the generated `CfgJson` — and checked at runtime for the one field
// that names the contract, because `invoke`'s generic is a cast, not a parse:
// if the shell ever answered a different schema, TypeScript would not notice.

import { invoke } from "@tauri-apps/api/core";
import type { CfgJson } from "../../../contract/bindings/CfgJson";

/** The `kotama.cfg/1` schema string, as the document carries it. */
export const CFG_SCHEMA = "kotama.cfg/1";

/** The `cfg` command's arguments, as the frontend sends them. */
export interface CfgArgs {
  readonly path: string;
  readonly function?: string;
  readonly cursor?: string;
  readonly page_size?: number;
}

/** Project one function's control-flow graph. Rejects with the shell's text —
 * the same words `kotama cfg` would print — or with `cfg.schema` if the shell
 * answered something that is not a `kotama.cfg/1` document. */
export async function cfg(args: CfgArgs): Promise<CfgJson> {
  const doc: CfgJson = await invoke("cfg", { ...args });
  if ((doc as { schema?: unknown }).schema !== CFG_SCHEMA) {
    throw new Error(`cfg.schema: expected ${CFG_SCHEMA}, got ${String((doc as { schema?: unknown }).schema)}`);
  }
  return doc;
}