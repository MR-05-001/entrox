export const INPUT_LIMIT = 8 * 1024 * 1024;
const HEADER_LIMIT = 8 * 1024;
const OUTPUT_LIMIT = 16 * 1024 * 1024;

export type Mode = 'analyze' | 'inspect' | 'auto' | 'transform' | 'digest' | 'verify' | 'pipe';
export type Direction = 'encode' | 'decode' | 'compress' | 'decompress';
type OutputDigest = { algorithm: string; expected: string };
export type RunOptions =
  | { operation: 'analyze' | 'inspect' }
  | { operation: 'auto'; deep: boolean; scan: boolean; output_digest?: OutputDigest }
  | { operation: 'transform'; algorithm: string; direction: Direction; parameter?: string; output_digest?: OutputDigest }
  | { operation: 'digest'; algorithm: string }
  | { operation: 'verify'; algorithm: string; expected: string }
  | { operation: 'pipe'; recipe: string };

export interface Catalog {
  operations: {
    id: string;
    category: string;
    summary: string;
    parameter?: { name: string; hint: string; secret: boolean };
    directions: { name: Direction | 'hash'; security: string }[];
  }[];
  pipeline: {
    stages: { token: string; label: string }[];
    final: string;
    max_stages: number;
  };
}

export interface RunResult {
  status: string;
  report?: unknown;
  result_base64?: string;
  verified?: boolean;
}

export function frameRun(options: RunOptions, input: Blob): Blob {
  const header = new TextEncoder().encode(JSON.stringify(options));
  if (header.byteLength > HEADER_LIMIT) throw new Error('The operation settings are too large.');
  if (input.size > INPUT_LIMIT) throw new Error('Input must be 8 MiB or smaller.');
  const length = new Uint8Array(4);
  new DataView(length.buffer).setUint32(0, header.byteLength);
  return new Blob([length, header, input], { type: 'application/octet-stream' });
}

export function bytesFromResult(result: RunResult): Uint8Array<ArrayBuffer> | undefined {
  const base64 = result.verified ? result.result_base64 : undefined;
  if (base64 === undefined) return undefined;
  if (base64.length > Math.ceil(OUTPUT_LIMIT / 3) * 4) throw new Error('The result exceeds 16 MiB.');
  const decoded = atob(base64);
  if (decoded.length > OUTPUT_LIMIT) throw new Error('The result exceeds 16 MiB.');
  const bytes = new Uint8Array(decoded.length);
  for (let i = 0; i < bytes.length; i++) bytes[i] = decoded.charCodeAt(i);
  return bytes;
}

const unsafeDisplay = /[\u0000-\u001f\u007f-\u009f\u061c\u200e\u200f\u2028-\u202e\u2066-\u2069]/g;

export function visibleText(value: string): string {
  return value.replace(unsafeDisplay, char => '\\u' + char.charCodeAt(0).toString(16).padStart(4, '0'));
}

export function prettyReport(value: unknown): string {
  return JSON.stringify(value ?? {}, null, 2).split('\n').map(visibleText).join('\n');
}

export function describeBytes(bytes: Uint8Array): { preview: string; text?: string } {
  const limit = 3072;
  const sample = bytes.subarray(0, limit);
  const truncated = bytes.length > sample.length;
  try {
    const decoder = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });
    const text = decoder.decode(bytes);
    if (!text.includes('\0')) {
      return { text, preview: visibleText(text.slice(0, limit)) + (text.length > limit ? '…' : '') };
    }
  } catch {
    // A binary result is rendered as hex and can be saved byte-for-byte.
  }
  const hex = Array.from(sample, b => b.toString(16).padStart(2, '0'));
  const lines: string[] = [];
  for (let i = 0; i < hex.length; i += 16) lines.push(hex.slice(i, i + 16).join(' '));
  return { preview: lines.join('\n') + (truncated ? '\n…' : '') };
}
