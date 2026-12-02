// Content-addressed artifact store (spec 16.3 `artifacts/`): data/artifacts/sha256/ab/cd/<hash>, atomic writes,
// streaming SHA-256, size cap, ESP-IDF image checks. Names are derived from the hash only (no path traversal).
import { createHash, randomBytes } from "node:crypto";
import {
  createReadStream,
  createWriteStream,
  existsSync,
  mkdirSync,
  renameSync,
  statSync,
  unlinkSync,
} from "node:fs";
import { join } from "node:path";
import { pipeline } from "node:stream/promises";
import { Transform, type Readable } from "node:stream";
import { parseEspImage, ImageError, type EspImageInfo } from "@kiln/core";

export const MAX_ARTIFACT_BYTES = 4 * 1024 * 1024;
export const HASH_RE = /^[0-9a-f]{64}$/;

export class ArtifactError extends Error {
  constructor(
    public code: "TOO_LARGE" | "NOT_ESP_IMAGE" | "NO_APP_DESC" | "TRUNCATED" | "BAD_HASH" | "NOT_FOUND",
    message: string,
  ) {
    super(message);
    this.name = "ArtifactError";
  }
}

export class ArtifactStore {
  constructor(private root: string) {
    mkdirSync(join(root, "tmp"), { recursive: true });
  }
  pathOf(sha: string): string {
    if (!HASH_RE.test(sha)) throw new ArtifactError("BAD_HASH", "invalid artifact hash");
    return join(this.root, "sha256", sha.slice(0, 2), sha.slice(2, 4), sha);
  }
  has(sha: string): boolean {
    return HASH_RE.test(sha) && existsSync(this.pathOf(sha));
  }
  size(sha: string): number {
    return statSync(this.pathOf(sha)).size;
  }

  /** Streams `src` to a temp file while hashing and counting; verifies ESP-IDF image structure; renames atomically. */
  async put(
    src: Readable,
    kind: "plain" | "sealed" = "plain",
  ): Promise<{ sha256: string; size: number; info?: EspImageInfo }> {
    const tmp = join(this.root, "tmp", randomBytes(12).toString("hex"));
    const hash = createHash("sha256");
    const head: Buffer[] = [];
    let size = 0;
    const meter = new Transform({
      transform(chunk: Buffer, _enc, cb) {
        size += chunk.length;
        if (size > MAX_ARTIFACT_BYTES)
          return cb(new ArtifactError("TOO_LARGE", "Image is larger than 4 MiB."));
        hash.update(chunk);
        if (head.reduce((n, b) => n + b.length, 0) < 512) head.push(chunk);
        cb(null, chunk);
      },
    });
    try {
      await pipeline(src, meter, createWriteStream(tmp, { flags: "wx", mode: 0o600 }));
      let info: EspImageInfo | undefined;
      if (kind === "plain") {
        const full = await readAll(tmp);
        try {
          info = parseEspImage(full);
        } catch (e) {
          if (e instanceof ImageError)
            throw new ArtifactError(e.code === "TOO_LARGE" ? "TOO_LARGE" : e.code, e.message);
          throw e;
        }
      }
      const sha = hash.digest("hex");
      const dest = this.pathOf(sha);
      mkdirSync(join(dest, ".."), { recursive: true });
      if (existsSync(dest)) unlinkSync(tmp);
      else renameSync(tmp, dest);
      return { sha256: sha, size, info };
    } catch (e) {
      try {
        unlinkSync(tmp);
      } catch {
        /* ignore */
      }
      if (e instanceof ArtifactError) throw e;
      if ((e as { code?: string }).code === "ERR_STREAM_PREMATURE_CLOSE")
        throw new ArtifactError("TRUNCATED", "Upload was interrupted.");
      throw e;
    }
  }

  /** Stores already-sealed bytes (no ESP-IDF structure check; the bytes are ciphertext). */
  async putBuffer(buf: Buffer, kind: "plain" | "sealed"): Promise<{ sha256: string; size: number }> {
    const { Readable } = await import("node:stream");
    const r = await this.put(Readable.from([buf]), kind);
    return { sha256: r.sha256, size: r.size };
  }

  read(sha: string, range?: { start: number; end: number }): Readable {
    if (!this.has(sha)) throw new ArtifactError("NOT_FOUND", "artifact not found");
    return createReadStream(this.pathOf(sha), range ? { start: range.start, end: range.end } : undefined);
  }
}

async function readAll(path: string): Promise<Uint8Array> {
  const { readFile } = await import("node:fs/promises");
  return new Uint8Array(await readFile(path));
}

/** Parses a single-range "Range: bytes=a-b" header against a size. Returns null if absent, "invalid" if unsatisfiable. */
export function parseRange(
  h: string | undefined,
  size: number,
): { start: number; end: number } | null | "invalid" {
  if (!h) return null;
  const m = /^bytes=(\d*)-(\d*)$/.exec(h.trim());
  if (!m || (m[1] === "" && m[2] === "")) return "invalid";
  let start: number, end: number;
  if (m[1] === "") {
    const n = Number(m[2]);
    if (n === 0) return "invalid";
    start = Math.max(0, size - n);
    end = size - 1;
  } else {
    start = Number(m[1]);
    end = m[2] === "" ? size - 1 : Math.min(Number(m[2]), size - 1);
  }
  if (start >= size || start > end) return "invalid";
  return { start, end };
}
