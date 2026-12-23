// The bridge to `invoke("hex", …)`: a path, a start and a length in, the
// `kotama.hex/1` window out. The schema is checked at runtime like the others.

import { invoke } from "@tauri-apps/api/core";
import type { HexJson } from "../../../contract/bindings/HexJson";

/** The `kotama.hex/1` schema string, as the document carries it. */
export const HEX_SCHEMA = "kotama.hex/1";

/** The `hex` command's arguments, as the frontend sends them. */
export interface HexArgs {
  readonly path: string;
  /** Window start (`0x` hex or decimal). */
  readonly rva: string;
  /** Bytes to read. Absent = the shell's default. */
  readonly len?: number;
}

/** A window of the image. Rejects with the shell's text — the same words
 * `kotama hex` would print — or with `hex.schema` if the shell answered
 * something that is not a `kotama.hex/1` document. */
export async function hex(args: HexArgs): Promise<HexJson> {
  const doc: HexJson = await invoke("hex", { ...args });
  if ((doc as { schema?: unknown }).schema !== HEX_SCHEMA) {
    throw new Error(
      `hex.schema: expected ${HEX_SCHEMA}, got ${String((doc as { schema?: unknown }).schema)}`,
    );
  }
  return doc;
}

/** One row of a hex dump: the offset and sixteen bytes. */
export interface HexRow {
  /** Row start, `0x%x` lowercase. */
  readonly offset: string;
  /** Up to 16 bytes as two-char hex, spaced. */
  readonly cells: readonly string[];
  /** The printable rendering of the same bytes (`.` for the rest). */
  readonly ascii: string;
}

/** Split a window into 16-byte rows with an ASCII column — the classic dump
 * shape, computed here so the view stays markup. */
export function rowsOf(doc: HexJson): HexRow[] {
  const bytes = doc.bytes;
  const start = Number.parseInt(doc.rva, 16);
  const rows: HexRow[] = [];
  for (let at = 0; at < bytes.length; at += 32) {
    const chunk = bytes.slice(at, at + 32);
    const cells: string[] = [];
    let ascii = "";
    for (let i = 0; i < chunk.length; i += 2) {
      const byte = Number.parseInt(chunk.slice(i, i + 2), 16);
      cells.push(chunk.slice(i, i + 2));
      ascii += byte >= 0x20 && byte < 0x7f ? String.fromCharCode(byte) : ".";
    }
    rows.push({ offset: `0x${(start + at / 2).toString(16)}`, cells, ascii });
  }
  return rows;
}
