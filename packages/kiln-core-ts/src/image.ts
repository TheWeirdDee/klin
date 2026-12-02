// ESP-IDF application image parser (app image format: header magic 0xE9, esp_app_desc_t magic 0xABCD5432).
import { sha256Hex } from "./statements.js";

export const ESP_IMAGE_MAGIC = 0xe9;
export const APP_DESC_MAGIC = 0xabcd5432;
export const CHIP_IDS: Record<number, string> = {
  0: "esp32",
  2: "esp32s2",
  5: "esp32c3",
  9: "esp32s3",
  12: "esp32c2",
  13: "esp32c6",
  16: "esp32h2",
};

export interface EspImageInfo {
  projectName: string;
  version: string;
  idfVersion: string;
  target: string;
  chipId: number;
  size: number;
  sha256: string;
  segmentCount: number;
}
export class ImageError extends Error {
  constructor(
    public code: "NOT_ESP_IMAGE" | "NO_APP_DESC" | "TRUNCATED" | "TOO_LARGE",
    message: string,
  ) {
    super(message);
    this.name = "ImageError";
  }
}
const cstr = (b: Uint8Array, off: number, len: number): string => {
  let end = off;
  while (end < off + len && b[end] !== 0) end++;
  return new TextDecoder("ascii").decode(b.subarray(off, end));
};

export const MAX_IMAGE_BYTES = 4 * 1024 * 1024;

export function parseEspImage(bytes: Uint8Array): EspImageInfo {
  if (bytes.length > MAX_IMAGE_BYTES) throw new ImageError("TOO_LARGE", "Image is larger than 4 MiB.");
  if (bytes.length < 24 + 8 + 256)
    throw new ImageError("TRUNCATED", "File is too short to be an ESP-IDF app image.");
  if (bytes[0] !== ESP_IMAGE_MAGIC)
    throw new ImageError(
      "NOT_ESP_IMAGE",
      "This file isn't an ESP-IDF app image (magic byte 0xE9 not found).",
    );
  const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const chipId = dv.getUint16(12, true);
  const segmentCount = bytes[1]!;
  const descOff = 24 + 8; // first segment data follows the 8-byte segment header
  if (dv.getUint32(descOff, true) !== APP_DESC_MAGIC)
    throw new ImageError("NO_APP_DESC", "No esp_app_desc_t found (magic 0xABCD5432 missing).");
  return {
    version: cstr(bytes, descOff + 16, 32),
    projectName: cstr(bytes, descOff + 48, 32),
    idfVersion: cstr(bytes, descOff + 112, 32),
    target: CHIP_IDS[chipId] ?? `chip-0x${chipId.toString(16)}`,
    chipId,
    size: bytes.length,
    sha256: sha256Hex(bytes),
    segmentCount,
  };
}
