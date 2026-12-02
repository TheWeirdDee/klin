import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join } from "node:path";
import { CliError } from "./signer.js";

const sessionPath = () =>
  process.env["KILN_HOME"]
    ? join(process.env["KILN_HOME"], "session.json")
    : join(homedir(), ".kiln", "session.json");
export const loadCookie = (service: string): string | undefined => {
  try {
    const s = JSON.parse(readFileSync(sessionPath(), "utf8")) as Record<string, string>;
    return s[service];
  } catch {
    return undefined;
  }
};
export const saveCookie = (service: string, cookie: string): void => {
  const p = sessionPath();
  mkdirSync(dirname(p), { recursive: true, mode: 0o700 });
  const cur = existsSync(p) ? (JSON.parse(readFileSync(p, "utf8")) as Record<string, string>) : {};
  cur[service] = cookie;
  writeFileSync(p, JSON.stringify(cur), { mode: 0o600 });
};

export interface ApiError {
  code: string;
  message: string;
  details?: unknown;
}
export class ApiRefused extends CliError {
  constructor(
    public status: number,
    public error: ApiError,
  ) {
    super(error.message, 2);
  }
}

/** Minimal client for the Kiln service API. Network failures exit 3, refusals exit 2. */
export class Api {
  constructor(
    public base: string,
    private cookie?: string,
  ) {
    this.base = base.replace(/\/$/, "");
  }
  private async call<T>(
    method: string,
    path: string,
    body?: unknown,
    extra: RequestInit = {},
  ): Promise<{ status: number; data: T; headers: Headers }> {
    let res: Response;
    try {
      res = await fetch(this.base + path, {
        method,
        ...extra,
        headers: {
          ...(body !== undefined ? { "content-type": "application/json" } : {}),
          ...(this.cookie ? { cookie: this.cookie, origin: this.base } : {}),
          ...(extra.headers as Record<string, string> | undefined),
        },
        body: body !== undefined ? JSON.stringify(body) : (extra.body as never),
      });
    } catch (e) {
      throw new CliError(`Can't reach the Kiln service at ${this.base}: ${(e as Error).message}`, 3);
    }
    const text = await res.text();
    let data: unknown = null;
    try {
      data = text ? JSON.parse(text) : null;
    } catch {
      data = text;
    }
    if (!res.ok) {
      const err = (data as { error?: ApiError } | null)?.error ?? {
        code: `HTTP_${res.status}`,
        message: String(text).slice(0, 200),
      };
      throw new ApiRefused(res.status, err);
    }
    return { status: res.status, data: data as T, headers: res.headers };
  }
  get<T = unknown>(path: string) {
    return this.call<T>("GET", path).then((r) => r.data);
  }
  post<T = unknown>(path: string, body: unknown = {}) {
    return this.call<T>("POST", path, body);
  }
  async upload<T = unknown>(path: string, name: string, bytes: Uint8Array): Promise<T> {
    const b = "----kilnbin" + Math.random().toString(16).slice(2);
    const body = Buffer.concat([
      Buffer.from(
        `--${b}\r\ncontent-disposition: form-data; name="file"; filename="${name.replace(/[^A-Za-z0-9._-]/g, "_")}"\r\ncontent-type: application/octet-stream\r\n\r\n`,
      ),
      Buffer.from(bytes),
      Buffer.from(`\r\n--${b}--\r\n`),
    ]);
    return (
      await this.call<T>("POST", path, undefined, {
        body,
        headers: { "content-type": `multipart/form-data; boundary=${b}` },
      })
    ).data;
  }
  /** Polls a relay job until it is confirmed (exit 0) or fails (refused, exit 2). */
  async waitJob(
    id: number,
    timeoutMs = 90000,
  ): Promise<{ state: string; tx?: string; links?: { explorer: string } }> {
    const t0 = Date.now();
    for (;;) {
      const j = await this.get<{
        state: string;
        tx?: string;
        error?: string;
        errorCode?: string;
        links?: { explorer: string };
      }>(`/api/v1/jobs/${id}`);
      if (j.state === "confirmed") return j;
      if (j.state === "failed" || j.state === "reverted")
        throw new ApiRefused(409, {
          code: j.errorCode ?? "JOB_FAILED",
          message: j.error ?? "The transaction failed.",
        });
      if (Date.now() - t0 > timeoutMs)
        throw new CliError(`Timed out waiting for job ${id} (still ${j.state}).`, 3);
      await new Promise((r) => setTimeout(r, 1500));
    }
  }
}
