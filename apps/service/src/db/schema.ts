// Drizzle schema (spec section 16.4). Authoritative data is on chain; these tables are an index plus service state.
import { sqliteTable, text, integer, blob, primaryKey, uniqueIndex, index } from "drizzle-orm/sqlite-core";

export const fleets = sqliteTable("fleets", {
  fleet: text("fleet").primaryKey(),
  name: text("name").notNull(),
  setVersion: integer("set_version").notNull(),
  threshold: integer("threshold").notNull(),
  paused: integer("paused").notNull().default(0),
  pauseSeq: integer("pause_seq").notNull().default(0),
  epoch: integer("epoch").notNull().default(1),
  latestReadyCounter: integer("latest_ready_counter").notNull().default(0),
  createdTx: text("created_tx"),
  createdAt: integer("created_at").notNull(),
  state: text("state").notNull().default("onchain"), // draft | onchain
  createdBy: text("created_by"),
});

export const sets = sqliteTable(
  "sets",
  {
    fleet: text("fleet").notNull(),
    version: integer("version").notNull(),
    threshold: integer("threshold").notNull(),
    data: text("data").notNull(),
    dataSha256: text("data_sha256").notNull(),
    beaconKeySha256: text("beacon_key_sha256").notNull(),
    beaconPubkey: blob("beacon_pubkey", { mode: "buffer" }),
    tx: text("tx"),
    onchain: integer("onchain").notNull().default(0),
  },
  (t) => [primaryKey({ columns: [t.fleet, t.version] })],
);

export const setMembers = sqliteTable(
  "set_members",
  {
    fleet: text("fleet").notNull(),
    version: integer("version").notNull(),
    idx: integer("idx").notNull(),
    address: text("address").notNull(),
    keySha256: text("key_sha256").notNull(),
    pubkey: blob("pubkey", { mode: "buffer" }).notNull(),
  },
  (t) => [primaryKey({ columns: [t.fleet, t.version, t.idx] })],
);

export const setSignatures = sqliteTable(
  "set_signatures",
  {
    fleet: text("fleet").notNull(),
    version: integer("version").notNull(),
    signer: text("signer").notNull(),
    role: text("role", { enum: ["old", "new", "genesis"] }).notNull(),
    mldsaSig: blob("mldsa_sig", { mode: "buffer" }).notNull(),
    classicalJson: text("classical_json"),
    verifiedAt: integer("verified_at").notNull(),
  },
  (t) => [primaryKey({ columns: [t.fleet, t.version, t.signer, t.role] })],
);

export const releases = sqliteTable(
  "releases",
  {
    fleet: text("fleet").notNull(),
    counter: integer("counter").notNull(),
    setVersion: integer("set_version").notNull(),
    project: text("project").notNull(),
    version: text("version").notNull(),
    imageSha256: text("image_sha256").notNull(),
    imageSize: integer("image_size").notNull(),
    payload: text("payload").notNull(),
    payloadSha256: text("payload_sha256").notNull(),
    epoch: integer("epoch").notNull(),
    status: text("status").notNull(), // draft | proposed | ready | revoked
    data: text("data").notNull(),
    proposedTx: text("proposed_tx"),
    readyTx: text("ready_tx"),
    revokedTx: text("revoked_tx"),
    revokeReason: text("revoke_reason"),
  },
  (t) => [primaryKey({ columns: [t.fleet, t.counter] })],
);

export const approvals = sqliteTable(
  "approvals",
  {
    fleet: text("fleet").notNull(),
    counter: integer("counter").notNull(),
    memberIdx: integer("member_idx").notNull(),
    setVersion: integer("set_version").notNull(),
    address: text("address").notNull(),
    mldsaSig: blob("mldsa_sig", { mode: "buffer" }).notNull(),
    classicalJson: text("classical_json"),
    state: text("state", { enum: ["pending", "relayed", "onchain", "refused"] }).notNull(),
    tx: text("tx"),
    error: text("error"),
    createdAt: integer("created_at").notNull(),
  },
  (t) => [primaryKey({ columns: [t.fleet, t.counter, t.memberIdx, t.setVersion] })],
);

/** Signatures collected for revoke / pause / resume / device actions until the quorum is complete. */
export const actionSignatures = sqliteTable(
  "action_signatures",
  {
    id: integer("id").primaryKey({ autoIncrement: true }),
    fleet: text("fleet").notNull(),
    kind: text("kind").notNull(), // revoke | pause | resume | enroll | remove | set-old | set-new
    subject: text("subject").notNull(), // counter, pause-seq, device address, ...
    setVersion: integer("set_version").notNull(),
    memberIdx: integer("member_idx").notNull(),
    address: text("address").notNull(),
    mldsaSig: blob("mldsa_sig", { mode: "buffer" }).notNull(),
    data: text("data").notNull(),
    createdAt: integer("created_at").notNull(),
  },
  (t) => [uniqueIndex("action_sig_unique").on(t.fleet, t.kind, t.subject, t.setVersion, t.memberIdx)],
);

export const pauses = sqliteTable(
  "pauses",
  {
    fleet: text("fleet").notNull(),
    pauseSeq: integer("pause_seq").notNull(),
    state: text("state").notNull(),
    signers: text("signers").notNull(),
    tx: text("tx"),
  },
  (t) => [primaryKey({ columns: [t.fleet, t.pauseSeq] })],
);

export const devices = sqliteTable(
  "devices",
  {
    fleet: text("fleet").notNull(),
    address: text("address").notNull(),
    deviceKeySha256: text("device_key_sha256"),
    kemKeySha256: text("kem_key_sha256"),
    pubkey: blob("pubkey", { mode: "buffer" }),
    cardJson: text("card_json"),
    enrollSeq: integer("enroll_seq").notNull().default(0),
    status: text("status").notNull().default("seen"), // seen | enrolling | enrolled | removed
    lastCounter: integer("last_counter").notNull().default(0),
    lastResult: text("last_result"),
    lastCheckin: integer("last_checkin"),
    runningVersion: text("running_version"),
  },
  (t) => [primaryKey({ columns: [t.fleet, t.address] })],
);

export const checkins = sqliteTable(
  "checkins",
  {
    id: integer("id").primaryKey({ autoIncrement: true }),
    fleet: text("fleet").notNull(),
    device: text("device").notNull(),
    at: integer("at").notNull(),
    reportedCounter: integer("reported_counter").notNull(),
    setVersion: integer("set_version").notNull(),
    beaconSeq: integer("beacon_seq").notNull(),
    offeredCounter: integer("offered_counter"),
    userAgent: text("user_agent"),
  },
  (t) => [index("checkins_device").on(t.fleet, t.device)],
);

export const receipts = sqliteTable(
  "receipts",
  {
    fleet: text("fleet").notNull(),
    device: text("device").notNull(),
    bootSeq: integer("boot_seq").notNull(),
    data: text("data").notNull(),
    mldsaSig: blob("mldsa_sig", { mode: "buffer" }).notNull(),
    result: text("result").notNull(),
    code: text("code").notNull(),
    counter: integer("counter").notNull(),
    state: text("state").notNull(), // received | queued | pending | onchain | refused
    tx: text("tx"),
    error: text("error"),
  },
  (t) => [primaryKey({ columns: [t.fleet, t.device, t.bootSeq] })],
);

export const artifacts = sqliteTable("artifacts", {
  sha256: text("sha256").primaryKey(),
  size: integer("size").notNull(),
  kind: text("kind", { enum: ["plain", "sealed"] }).notNull(),
  project: text("project"),
  version: text("version"),
  idfVer: text("idf_ver"),
  chipId: integer("chip_id"),
  uploadedBy: text("uploaded_by"),
  createdAt: integer("created_at").notNull(),
});

export const epochs = sqliteTable(
  "epochs",
  {
    fleet: text("fleet").notNull(),
    epoch: integer("epoch").notNull(),
    secretEnc: blob("secret_enc", { mode: "buffer" }).notNull(),
    createdAt: integer("created_at").notNull(),
  },
  (t) => [primaryKey({ columns: [t.fleet, t.epoch] })],
);

export const epochEnvelopes = sqliteTable(
  "epoch_envelopes",
  {
    fleet: text("fleet").notNull(),
    epoch: integer("epoch").notNull(),
    device: text("device").notNull(),
    envelope: blob("envelope", { mode: "buffer" }).notNull(),
  },
  (t) => [primaryKey({ columns: [t.fleet, t.epoch, t.device] })],
);

export const beacons = sqliteTable(
  "beacons",
  {
    fleet: text("fleet").notNull(),
    beaconSeq: integer("beacon_seq").notNull(),
    data: text("data").notNull(),
    sig: blob("sig", { mode: "buffer" }).notNull(),
    revokedList: text("revoked_list").notNull(),
    registryBlock: integer("registry_block").notNull(),
    issued: integer("issued").notNull(),
  },
  (t) => [primaryKey({ columns: [t.fleet, t.beaconSeq] })],
);

export const relayJobs = sqliteTable(
  "relay_jobs",
  {
    id: integer("id").primaryKey({ autoIncrement: true }),
    kind: text("kind").notNull(),
    fleet: text("fleet"),
    idem: text("idem").notNull().unique(),
    calldata: blob("calldata", { mode: "buffer" }).notNull(),
    state: text("state").notNull(), // queued | signed | sent | confirmed | reverted | failed
    tx: text("tx"),
    rawTx: text("raw_tx"),
    nonce: integer("nonce"),
    error: text("error"),
    errorCode: text("error_code"),
    meta: text("meta"),
    attempts: integer("attempts").notNull().default(0),
    createdAt: integer("created_at").notNull(),
    updatedAt: integer("updated_at").notNull(),
  },
  (t) => [index("relay_jobs_state").on(t.state)],
);

export const windows = sqliteTable("windows", {
  id: integer("id").primaryKey({ autoIncrement: true }),
  openedTx: text("opened_tx"),
  openedHeight: integer("opened_height"),
  expiryHeight: integer("expiry_height"),
  maxTxs: integer("max_txs"),
  maxValue: text("max_value"),
  allowedTargets: text("allowed_targets"),
  closed: integer("closed").notNull().default(0),
});

export const keyHealth = sqliteTable("key_health", {
  address: text("address").primaryKey(),
  pinnedSha256: text("pinned_sha256"),
  chainSha256: text("chain_sha256"),
  registered: integer("registered").notNull(),
  proven: integer("proven").notNull(),
  drift: integer("drift").notNull(),
  checkedAt: integer("checked_at").notNull(),
});

export const chainCursor = sqliteTable("chain_cursor", {
  name: text("name").primaryKey(),
  block: integer("block").notNull(),
});
export const sessions = sqliteTable("sessions", {
  id: text("id").primaryKey(),
  address: text("address").notNull(),
  createdAt: integer("created_at").notNull(),
  expiresAt: integer("expires_at").notNull(),
});
export const nonces = sqliteTable("nonces", {
  nonce: text("nonce").primaryKey(),
  createdAt: integer("created_at").notNull(),
  used: integer("used").notNull().default(0),
});

export const events = sqliteTable(
  "events",
  {
    id: integer("id").primaryKey({ autoIncrement: true }),
    fleet: text("fleet"),
    kind: text("kind").notNull(),
    payload: text("payload").notNull(),
    tx: text("tx"),
    logIndex: integer("log_index"),
    block: integer("block"),
    at: integer("at").notNull(),
  },
  (t) => [uniqueIndex("events_tx_log").on(t.tx, t.logIndex), index("events_fleet").on(t.fleet, t.id)],
);
