import { describe, expect, it, vi } from "vitest";

const invoke = vi.fn();
vi.mock("@tauri-apps/api/core", () => ({ invoke: (...args: unknown[]) => invoke(...args) }));

import { FUNCTIONS_SCHEMA, functions } from "./functions";
import type { FunctionsJson } from "../../../contract/bindings/FunctionsJson";

const good = { schema: FUNCTIONS_SCHEMA } as FunctionsJson;

describe("functions", () => {
  it("names the contract the shell answers", () => {
    // mutate: schema-followed (the literal replaced by the constant) - this
    // pin catches it.
    // Pinned, never read from the constant: a silent follow of the schema
    // would refuse every document at run time while the tests stay green.
    expect(FUNCTIONS_SCHEMA).toBe("kotama.functions/1");
  });
  it("returns the document untouched when the schema is ours", async () => {
    invoke.mockResolvedValueOnce(good);
    await expect(functions({ path: "/bin/ls" })).resolves.toBe(good);
  });
  it("refuses a document that is not kotama.functions/1 — the runtime half of the contract", async () => {
    invoke.mockResolvedValueOnce({ schema: "kotama.cfg/1" });
    await expect(functions({ path: "/bin/ls" })).rejects.toThrow(/functions.schema/);
  });
  it("passes the path through under the wire's own key", async () => {
    invoke.mockResolvedValueOnce(good);
    await functions({ path: "/bin/ls" });
    expect(invoke).toHaveBeenCalledWith("functions", { path: "/bin/ls" });
  });
});
