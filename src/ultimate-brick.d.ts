export const FNV_OFFSET_64: bigint;
export const FNV_PRIME_64: bigint;
export const DEFAULT_X86_PROGRAM: Uint8Array;

export interface X86ExecResult {
  eax: number;
  ecx: number;
  edx: number;
  ebx: number;
  halted: boolean;
  truncated: boolean;
  byteCount: number;
  output: string;
  trace: string;
}

export function isVariationSelector(cp: number): boolean;
export function encodeVariationByte(byteVal: number): number;
export function decodeVariationCodepoint(cp: number): number;
export function encodeGlyph(carrier: string, bytes: Uint8Array | number[]): string;
export function decodeGlyph(glyph: string): Uint8Array;
export function executeX86(codeBytes: Uint8Array | number[]): X86ExecResult;
export function buildWasmWithCustomSections(
  payloadBytes: Uint8Array | number[],
  customMap?: Map<string, Uint8Array | string> | Record<string, Uint8Array | string | number[]>
): Uint8Array;
export function fnv1a64(bytes: Uint8Array | number[]): bigint;
export function merkleRootFnv1a64(bytes: Uint8Array | number[]): {
  leafCount: number;
  root: bigint;
  rootHex: string;
};
