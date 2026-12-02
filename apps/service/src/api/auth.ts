import type { FastifyInstance } from "fastify";
import { z } from "zod";
import type { Services } from "../app.js";
import { SESSION_TTL_SEC, AuthError } from "../auth/siwq.js";
import { HttpError, parse } from "./util.js";

const Sig = z.object({
  signatureType: z.enum(["ml-dsa-87-hybrid", "secp256k1"]),
  classical: z.object({
    keyType: z.enum(["secp256k1", "eth_secp256k1"]),
    publicKey: z.string().max(200),
    signature: z.string().max(200),
  }),
  pq: z.object({ algorithmId: z.number().int(), signature: z.string().max(8000) }).optional(),
});

export function registerAuth(app: FastifyInstance, s: Services): void {
  const secure = s.cfg.KILN_PUBLIC_URL.startsWith("https://");
  const limit = { config: { rateLimit: { max: 10, timeWindow: "1 minute" } } };
  app.post("/api/v1/auth/nonce", limit, async (req) => {
    const b = parse(z.object({ address: z.string().max(80).optional() }).default({}), req.body ?? {});
    return s.auth.issueNonce(b.address);
  });
  app.post("/api/v1/auth/verify", limit, async (req, reply) => {
    const b = parse(z.object({ message: z.string().max(2000), signature: Sig }), req.body);
    try {
      const r = await s.auth.verify(b.message, b.signature);
      reply.setCookie("kiln_session", r.cookie, {
        httpOnly: true,
        secure,
        sameSite: "strict",
        path: "/",
        maxAge: SESSION_TTL_SEC,
      });
      return { address: r.address, expiresAt: r.expiresAt };
    } catch (e) {
      if (e instanceof AuthError) throw new HttpError(e.status, e.code, e.message);
      throw e;
    }
  });
  // QoreX path: the SIWQ text signed with signArbitrary (signature object as QoreSign's MessageSignature)
  app.post("/api/v1/auth/verify-message", limit, async (req, reply) => {
    const b = parse(z.object({ message: z.string().max(2000), signature: Sig }), req.body);
    try {
      const r = await s.auth.verifyMessageSignature(b.message, b.signature as never);
      reply.setCookie("kiln_session", r.cookie, {
        httpOnly: true,
        secure,
        sameSite: "strict",
        path: "/",
        maxAge: SESSION_TTL_SEC,
      });
      return { address: r.address, expiresAt: r.expiresAt };
    } catch (e) {
      if (e instanceof AuthError) throw new HttpError(e.status, e.code, e.message);
      throw e;
    }
  });
  app.get("/api/v1/auth/me", async (req) => {
    return { address: req.sessionAddress ?? null }; // anonymous visitors get 200 with no address (no console noise)
  });
  app.post("/api/v1/auth/logout", async (req, reply) => {
    s.auth.logout(req.cookies["kiln_session"]);
    reply.clearCookie("kiln_session", { path: "/" });
    return { ok: true };
  });
}
