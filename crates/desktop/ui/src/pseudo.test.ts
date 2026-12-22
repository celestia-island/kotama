import { describe, expect, it, vi } from "vitest";

const invoke = vi.fn();
vi.mock("@tauri-apps/api/core", () => ({ invoke: (...args: unknown[]) => invoke(...args) }));

import { PSEUDO_SCHEMA, pseudo } from "./pseudo";
import type { PseudoJson } from "../../../contract/bindings/PseudoJson";

const good = { schema: PSEUDO_SCHEMA } as PseudoJson;

describe("pseudo", () => {
  it("names the contract the shell answers", () => {
    // mutate: schema-followed (the literal replaced by the constant) - this
    // pin catches it.
    // Pinned, never read from the constant: a silent follow of the schema
    // would refuse every document at run time while the tests stay green.
    expect(PSEUDO_SCHEMA).toBe("kotama.pseudo/1");
  });
  it("returns the document untouched when the schema is ours", async () => {
    invoke.mockResolvedValueOnce(good);
    await expect(pseudo({ path: "/bin/ls" })).resolves.toBe(good);
  });
  it("refuses a document that is not kotama.pseudo/1 — the runtime half of the contract", async () => {
    invoke.mockResolvedValueOnce({ schema: "kotama.cfg/1" });
    await expect(pseudo({ path: "/bin/ls" })).rejects.toThrow(/pseudo.schema/);
  });
  it("passes the path and the optional function address through", async () => {
    invoke.mockResolvedValueOnce(good);
    await pseudo({ path: "/bin/ls", function: "0x1040" });
    expect(invoke).toHaveBeenCalledWith("pseudo", { path: "/bin/ls", function: "0x1040" });
  });
});
