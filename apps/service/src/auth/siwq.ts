// Sign In With QoreChain (QoreSign siwq-v1): single-use nonces, domain + chain bound, both signature layers verified,
// the account's ML-DSA key must be registered with proof of possession. Sessions are signed random ids.
import { createHmac, randomBytes, timingSafeEqual } from "node:crypto";
import { and, eq, lt } from "drizzle-orm";
import {
  createSiwqMessage,
  parseSiwqMessage,
  type MessageSignature,
  type SiwqSignature,
} from "@qorechain/qoresign";
import { verifyMessageWithChain, verifySiwqWithChain } from "@qorechain/qoresign/network";
import type { Db } from "../db/index.js";
import { nonces, sessions } from "../db/schema.js";
import type { Config } from "../config.js";

export class AuthError extends Error {
  constructor(
    public code: string,
    message: string,
    public status = 401,
  ) {
    super(message);
    this.name = "AuthError";
  }
}
export const SESSION_TTL_SEC = 12 * 3600;
const NONCE_TTL_SEC = 600;
const ALNUM = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789";
const randAlnum = (n: number) => Array.from(randomBytes(n), (b) => ALNUM[b % ALNUM.length]).join("");

export class AuthService {
  constructor(
    private db: Db,
    private cfg: Config,
    private now: () => number = () => Math.floor(Date.now() / 1000),
    private verifyImpl: typeof verifySiwqWithChain = verifySiwqWithChain,
    private verifyMsgImpl: typeof verifyMessageWithChain = verifyMessageWithChain,
  ) {}
  get domain(): string {
    return new URL(this.cfg.KILN_PUBLIC_URL).host;
  }

  issueNonce(address?: string): {
    nonce: string;
    domain: string;
    chainId: string;
    uri: string;
    issuedAt: string;
    expirationTime: string;
    statement: string;
    message?: string;
  } {
    const t = this.now();
    this.db
      .delete(nonces)
      .where(lt(nonces.createdAt, t - NONCE_TTL_SEC * 6))
      .run();
    const nonce = randAlnum(16);
    this.db.insert(nonces).values({ nonce, createdAt: t, used: 0 }).run();
    const fields = {
      domain: this.domain,
      uri: this.cfg.KILN_PUBLIC_URL,
      chainId: this.cfg.KILN_CHAIN_ID,
      nonce,
      issuedAt: new Date(t * 1000).toISOString(),
      expirationTime: new Date((t + NONCE_TTL_SEC) * 1000).toISOString(),
      statement: "Sign in to Kiln. This does not send a transaction.",
    };
    return { ...fields, ...(address ? { message: createSiwqMessage({ ...fields, address }) } : {}) };
  }

  /** Verifies a signed sign-in; returns the session cookie value. */
  async verify(
    message: string,
    signature: SiwqSignature,
  ): Promise<{ address: string; cookie: string; expiresAt: number }> {
    let fields;
    try {
      fields = parseSiwqMessage(message);
    } catch {
      throw new AuthError("SIWQ_MALFORMED", "The sign-in message is malformed.");
    }
    const row = this.db.select().from(nonces).where(eq(nonces.nonce, fields.nonce)).get();
    if (!row || row.used || this.now() - row.createdAt > NONCE_TTL_SEC)
      throw new AuthError("NONCE_INVALID", "This sign-in link expired or was already used. Try again.");
    // single use: claim the nonce atomically before verifying, so a replay cannot win a race
    const claimed = this.db
      .update(nonces)
      .set({ used: 1 })
      .where(and(eq(nonces.nonce, fields.nonce), eq(nonces.used, 0)))
      .returning()
      .get();
    if (!claimed) throw new AuthError("NONCE_INVALID", "This sign-in was already used.");
    let proven: boolean;
    try {
      const r = await this.verifyImpl({
        message,
        signature,
        domain: this.domain,
        nonce: fields.nonce,
        chainId: this.cfg.KILN_CHAIN_ID,
        rest: this.cfg.KILN_REST_URLS[0]!,
        address: fields.address,
      });
      proven = r.possessionProven;
    } catch (e) {
      throw new AuthError("SIWQ_INVALID", `Sign-in check failed: ${(e as Error).message.split("\n")[0]}`);
    }
    if (!proven)
      throw new AuthError(
        "KEY_NOT_PROVEN",
        "Your key was registered without proof of possession, so Kiln can't trust it. Rotate it in QoreX or use another account.",
        403,
      );
    const id = randomBytes(32).toString("hex");
    const t = this.now();
    this.db
      .insert(sessions)
      .values({ id, address: fields.address, createdAt: t, expiresAt: t + SESSION_TTL_SEC })
      .run();
    return { address: fields.address, cookie: this.sign(id), expiresAt: t + SESSION_TTL_SEC };
  }

  /**
   * Sign-in with a QoreX `signArbitrary` signature over the SIWQ text (V-24 fallback): the message is signed as
   * "qorechain-msg-v1|chain|text", and both layers are verified against the key registered on chain.
   */
  async verifyMessageSignature(
    message: string,
    signature: MessageSignature,
  ): Promise<{ address: string; cookie: string; expiresAt: number }> {
    let fields;
    try {
      fields = parseSiwqMessage(message);
    } catch {
      throw new AuthError("SIWQ_MALFORMED", "The sign-in message is malformed.");
    }
    if (fields.domain !== this.domain || fields.chainId !== this.cfg.KILN_CHAIN_ID)
      throw new AuthError("SIWQ_DOMAIN", "This sign-in was made for another site or chain.");
    if (fields.expirationTime && Date.parse(fields.expirationTime) < this.now() * 1000)
      throw new AuthError("NONCE_INVALID", "This sign-in link expired. Try again.");
    const row = this.db.select().from(nonces).where(eq(nonces.nonce, fields.nonce)).get();
    if (!row || row.used || this.now() - row.createdAt > NONCE_TTL_SEC)
      throw new AuthError("NONCE_INVALID", "This sign-in link expired or was already used. Try again.");
    const claimed = this.db
      .update(nonces)
      .set({ used: 1 })
      .where(and(eq(nonces.nonce, fields.nonce), eq(nonces.used, 0)))
      .returning()
      .get();
    if (!claimed) throw new AuthError("NONCE_INVALID", "This sign-in was already used.");
    let proven: boolean;
    try {
      const r = await this.verifyMsgImpl({
        chainId: this.cfg.KILN_CHAIN_ID,
        signer: fields.address,
        data: message,
        signature,
        rest: this.cfg.KILN_REST_URLS[0]!,
      } as never);
      proven = r.possessionProven;
    } catch (e) {
      throw new AuthError(
        "SIGNATURE_INVALID",
        `Sign-in check failed: ${(e as Error).message.split("\n")[0]}`,
      );
    }
    if (!proven)
      throw new AuthError(
        "KEY_NOT_PROVEN",
        "Your key was registered without proof of possession, so Kiln can't trust it. Rotate it in QoreX or use another account.",
        403,
      );
    const id = randomBytes(32).toString("hex");
    const t = this.now();
    this.db
      .insert(sessions)
      .values({ id, address: fields.address, createdAt: t, expiresAt: t + SESSION_TTL_SEC })
      .run();
    return { address: fields.address, cookie: this.sign(id), expiresAt: t + SESSION_TTL_SEC };
  }

  private mac(id: string): string {
    return createHmac("sha256", this.cfg.KILN_SESSION_SECRET).update(id).digest("hex").slice(0, 32);
  }
  private sign(id: string): string {
    return `${id}.${this.mac(id)}`;
  }

  session(cookie: string | undefined): { id: string; address: string } | undefined {
    if (!cookie) return undefined;
    const [id, tag] = cookie.split(".");
    if (!id || !tag || !/^[0-9a-f]{64}$/.test(id)) return undefined;
    const want = Buffer.from(this.mac(id)),
      got = Buffer.from(tag);
    if (want.length !== got.length || !timingSafeEqual(want, got)) return undefined;
    const row = this.db.select().from(sessions).where(eq(sessions.id, id)).get();
    if (!row || row.expiresAt <= this.now()) return undefined;
    return { id: row.id, address: row.address };
  }
  logout(cookie: string | undefined): void {
    const s = this.session(cookie);
    if (s) this.db.delete(sessions).where(eq(sessions.id, s.id)).run();
  }
}
