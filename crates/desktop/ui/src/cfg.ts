// The one bridge to the shell: `invoke("cfg", …)` as typed as the contract
// allows. The argument names are the wire's (snake_case, pinned by
// `rename_all` on the Rust side); the result is the generated `CfgJson`.

import { invoke } from "@tauri-apps/api/core";
import type { CfgJson } from "../../../contract/bindings/CfgJson";

/** The `cfg` command's arguments, as the frontend sends them. */
export interface CfgArgs {
  readonly path: string;
  readonly function?: string;
  readonly cursor?: string;
  readonly page_size?: number;
}

/** Project one function's control-flow graph. Rejects with the shell's text —
 * the same words `kotama cfg` would print. */
export function cfg(args: CfgArgs): Promise<CfgJson> {
  return invoke<CfgJson>("cfg", { ...args });
}
