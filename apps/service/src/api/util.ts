import type { FastifyReply, FastifyRequest } from "fastify";
import { z, ZodError, type ZodTypeAny } from "zod";
import { qoreAddresses } from "@qorechain/sdk";

export class HttpError extends Error {
  constructor(
    public status: number,
    public code: string,
    message: string,
    public details?: unknown,
  ) {
    super(message);
    this.name = "HttpError";
  }
}

export const FLEET_RE = /^[0-9a-f]{16}$/;
export const ADDR_RE = /^0x[0-9a-fA-F]{40}$/;
export const b64Sig = z
  .string()
  .regex(/^[A-Za-z0-9+/]+={0,2}$/, "base64")
  .refine((s) => Buffer.from(s, "base64").length === 4627, "ML-DSA-87 signatures are 4627 bytes");

export function parse<T extends ZodTypeAny>(schema: T, value: unknown): z.infer<T> {
  const r = schema.safeParse(value);
  if (!r.success)
    throw new HttpError(
      400,
      "INVALID_INPUT",
      r.error.issues.map((i) => `${i.path.join(".") || "body"}: ${i.message}`).join("; "),
      r.error.issues,
    );
  return r.data;
}

/** Account address in any form -> 20 lowercase-hex bytes (0x...). */
export function addr0x(a: string): string {
  try {
    return (
      "0x" +
      Buffer.from(
        (a.startsWith("0x") ? qoreAddresses({ evm: a }) : qoreAddresses({ cosmos: a })).addressBytes,
      ).toString("hex")
    ).toLowerCase();
  } catch {
    throw new HttpError(400, "INVALID_ADDRESS", `Not a valid QoreChain address: ${a.slice(0, 64)}`);
  }
}
export const qorOf = (a0x: string): string => qoreAddresses({ evm: a0x }).cosmos;

export function sendError(reply: FastifyReply, err: unknown): FastifyReply {
  if (err instanceof HttpError)
    return reply.status(err.status).send({
      error: { code: err.code, message: err.message, ...(err.details ? { details: err.details } : {}) },
    });
  if (err instanceof ZodError)
    return reply
      .status(400)
      .send({ error: { code: "INVALID_INPUT", message: err.issues.map((i) => i.message).join("; ") } });
  const e = err as { statusCode?: number; code?: string; message?: string };
  if (e.statusCode && e.statusCode < 500)
    return reply
      .status(e.statusCode)
      .send({ error: { code: e.code ?? "BAD_REQUEST", message: e.message ?? "Bad request" } });
  reply.log.error({ err }, "unhandled error");
  return reply
    .status(500)
    .send({ error: { code: "INTERNAL", message: "Something went wrong on the Kiln service." } });
}
export type Req = FastifyRequest;
export const jsonSafe = <T>(v: T): unknown =>
  JSON.parse(
    JSON.stringify(v, (_, x) =>
      typeof x === "bigint"
        ? x.toString()
        : x instanceof Uint8Array || Buffer.isBuffer(x)
          ? Buffer.from(x as Uint8Array).toString("base64")
          : x,
    ),
  );
