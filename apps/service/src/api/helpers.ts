// Shared lookups for route handlers.
import { and, desc, eq } from "drizzle-orm";
import type { Services } from "../app.js";
import { fleets, setMembers, sets } from "../db/schema.js";
import { FLEET_RE, HttpError, addr0x } from "./util.js";

export function fleetOr404(s: Services, fleet: string) {
  if (!FLEET_RE.test(fleet))
    throw new HttpError(400, "INVALID_FLEET", "Fleet IDs are 16 lowercase hex characters.");
  const f = s.db.select().from(fleets).where(eq(fleets.fleet, fleet)).get();
  if (!f) throw new HttpError(404, "FLEET_NOT_FOUND", "No such fleet.");
  return f;
}
export function onchainFleet(s: Services, fleet: string) {
  const f = fleetOr404(s, fleet);
  if (f.state !== "onchain")
    throw new HttpError(409, "FLEET_NOT_ON_CHAIN", "This fleet has not been created on QoreChain yet.");
  return f;
}
export function currentSet(s: Services, fleet: string, version: number) {
  const set = s.db
    .select()
    .from(sets)
    .where(and(eq(sets.fleet, fleet), eq(sets.version, version)))
    .get();
  const members = s.db
    .select()
    .from(setMembers)
    .where(and(eq(setMembers.fleet, fleet), eq(setMembers.version, version)))
    .all()
    .sort((a, b) => a.idx - b.idx);
  return { set, members };
}
export function memberIndex(members: { idx: number; address: string }[], address: string): number {
  const a = addr0x(address);
  const m = members.find((x) => x.address === a);
  return m ? m.idx : -1;
}
/** The signed-in account must be a maintainer in the fleet's current set. */
export function requireMaintainer(s: Services, req: { sessionAddress?: string }, fleet: string) {
  if (!req.sessionAddress)
    throw new HttpError(401, "SESSION_EXPIRED", "Your session ended. Sign in again with QoreX.");
  const f = onchainFleet(s, fleet);
  const { members } = currentSet(s, fleet, f.setVersion);
  const idx = memberIndex(members, req.sessionAddress);
  if (idx < 0)
    throw new HttpError(403, "NOT_A_MAINTAINER", "Your account is not a maintainer of this fleet.");
  return { fleet: f, members, idx };
}
export const latestSet = (s: Services, fleet: string) =>
  s.db.select().from(sets).where(eq(sets.fleet, fleet)).orderBy(desc(sets.version)).get();
