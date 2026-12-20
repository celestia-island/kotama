import { describe, expect, it, vi } from "vitest";

const invoke = vi.fn();
vi.mock("@tauri-apps/api/core", () => ({ invoke: (...args: unknown[]) => invoke(...args) }));

import { CFG_SCHEMA, cfg } from "./cfg";
import type { CfgJson } from "../../../contract/bindings/CfgJson";

const good = { schema: CFG_SCHEMA } as CfgJson;

describe("cfg", () => {
  it("returns the document untouched when the schema is ours", async () => {
    invoke.mockResolvedValueOnce(good);
    await expect(cfg({ path: "/bin/ls" })).resolves.toBe(good);
  });
  it("refuses a document that is not kotama.cfg/1 — the runtime half of the contract", async () => {
    invoke.mockResolvedValueOnce({ schema: "something.else/2" });
    await expect(cfg({ path: "/bin/ls" })).rejects.toThrow(/cfg.schema/);
  });
  it("passes the snake_case keys through and drops nothing", async () => {
    invoke.mockResolvedValueOnce(good);
    await cfg({ path: "/bin/ls", function: "0x1040", cursor: "0x1060" });
    expect(invoke).toHaveBeenCalledWith("cfg", { path: "/bin/ls", function: "0x1040", cursor: "0x1060" });
  });
});
