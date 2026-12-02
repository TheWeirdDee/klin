// Typed wrapper around kiln_core.wasm (the browser virtual device). All decisions are made by the C core;
// this file only copies bytes into and out of WebAssembly memory.
import { fromHex } from "./statements.js";

export const CODE_BY_NUMBER = [
  "OK",
  "E_PARSE",
  "E_DOMAIN",
  "E_TARGET",
  "E_SET_VERSION",
  "E_SET_CHAIN",
  "E_GENESIS",
  "E_BEACON_SIG",
  "E_BEACON_REPLAY",
  "E_BEACON_EXPIRED",
  "E_PAUSED",
  "E_ROLLBACK",
  "E_NOT_LATEST",
  "E_REVOKED",
  "E_QUORUM",
  "E_SIGNER",
  "E_SEAL_NO_KEY",
  "E_SIZE",
  "E_HASH",
  "E_NET",
  "E_FLASH",
  "E_SELFTEST",
  "E_RECEIPT_INVALID",
] as const;
export type DeviceCode = (typeof CODE_BY_NUMBER)[number];

export interface KilnCoreModule {
  HEAPU8: Uint8Array;
  _kw_alloc(n: number): number;
  _kw_free(p: number): void;
  _kw_reset(chain: number, registry: number, fleet: number, genesis: number): void;
  _kw_load_genesis(d: number, l: number, pks: number, bpk: number, sigs: number, n: number): number;
  _kw_apply_set(
    d: number,
    l: number,
    pks: number,
    bpk: number,
    os: number,
    no: number,
    ns: number,
    nn: number,
  ): number;
  _kw_verify_beacon(d: number, l: number, sig: number, revoked: number, now: number): number;
  _kw_accept_release(d: number, l: number, sigs: number, n: number, now: number): number;
  _kw_last_have(): number;
  _kw_last_need(): number;
  _kw_check_image(p: number, l: number): number;
  _kw_install(): number;
  _kw_state_json(out: number, cap: number): number;
  _kw_set_installed(c: number): void;
  _kw_sha256(d: number, l: number, out: number): number;
  _kw_verify_statement_sig(chain: number, d: number, l: number, sig: number, sl: number, pk: number): number;
  _kw_check_canonical(d: number, l: number, out: number, cap: number): number;
}
export type KilnCoreFactory = () => Promise<KilnCoreModule>;

export interface IndexedSig {
  idx: number;
  sig: Uint8Array;
}
export interface DeviceConfig {
  chain: string;
  registry: string;
  fleet: string;
  genesisSha256: string;
}
export interface Verdict {
  code: DeviceCode;
  have?: number;
  need?: number;
}

const enc = new TextEncoder();
const PK = 2592;
const SIG = 4627;

export class KilnDevice {
  private constructor(private m: KilnCoreModule) {}
  static async create(factory: KilnCoreFactory): Promise<KilnDevice> {
    return new KilnDevice(await factory());
  }

  private put(b: Uint8Array): number {
    const p = this.m._kw_alloc(b.length);
    this.m.HEAPU8.set(b, p);
    return p;
  }
  private str(s: string): number {
    return this.put(new Uint8Array([...enc.encode(s), 0]));
  }
  private with<T>(allocs: number[], f: () => T): T {
    try {
      return f();
    } finally {
      for (const p of allocs) this.m._kw_free(p);
    }
  }
  private sigBlob(sigs: IndexedSig[]): Uint8Array {
    const out = new Uint8Array(sigs.length * (1 + SIG));
    sigs.forEach((s, i) => {
      if (s.sig.length !== SIG) throw new Error(`signature must be ${SIG} bytes`);
      out[i * (1 + SIG)] = s.idx;
      out.set(s.sig, i * (1 + SIG) + 1);
    });
    return out;
  }
  private flatKeys(keys: Uint8Array[]): Uint8Array {
    const out = new Uint8Array(keys.length * PK);
    keys.forEach((k, i) => {
      if (k.length !== PK) throw new Error(`public key must be ${PK} bytes`);
      out.set(k, i * PK);
    });
    return out;
  }
  private code(n: number): DeviceCode {
    return CODE_BY_NUMBER[n] ?? "E_PARSE";
  }

  reset(cfg: DeviceConfig): void {
    const a = [
      this.str(cfg.chain),
      this.put(fromHex(cfg.registry.replace(/^0x/, ""))),
      this.put(fromHex(cfg.fleet)),
      this.put(fromHex(cfg.genesisSha256)),
    ];
    this.with(a, () => this.m._kw_reset(a[0]!, a[1]!, a[2]!, a[3]!));
  }

  loadGenesis(
    data: Uint8Array,
    memberKeys: Uint8Array[],
    beaconKey: Uint8Array,
    sigs: IndexedSig[],
  ): DeviceCode {
    const a = [
      this.put(data),
      this.put(this.flatKeys(memberKeys)),
      this.put(beaconKey),
      this.put(this.sigBlob(sigs)),
    ];
    return this.with(a, () =>
      this.code(this.m._kw_load_genesis(a[0]!, data.length, a[1]!, a[2]!, a[3]!, sigs.length)),
    );
  }

  applySet(
    data: Uint8Array,
    memberKeys: Uint8Array[],
    beaconKey: Uint8Array,
    oldSigs: IndexedSig[],
    newSigs: IndexedSig[],
  ): DeviceCode {
    const a = [
      this.put(data),
      this.put(this.flatKeys(memberKeys)),
      this.put(beaconKey),
      this.put(this.sigBlob(oldSigs)),
      this.put(this.sigBlob(newSigs)),
    ];
    return this.with(a, () =>
      this.code(
        this.m._kw_apply_set(a[0]!, data.length, a[1]!, a[2]!, a[3]!, oldSigs.length, a[4]!, newSigs.length),
      ),
    );
  }

  verifyBeacon(data: Uint8Array, sig: Uint8Array, revoked: string, nowSeconds: number): DeviceCode {
    const a = [this.put(data), this.put(sig), this.str(revoked)];
    return this.with(a, () =>
      this.code(this.m._kw_verify_beacon(a[0]!, data.length, a[1]!, a[2]!, nowSeconds)),
    );
  }

  acceptRelease(data: Uint8Array, sigs: IndexedSig[], nowSeconds: number): Verdict {
    const a = [this.put(data), this.put(this.sigBlob(sigs))];
    return this.with(a, () => {
      const code = this.code(this.m._kw_accept_release(a[0]!, data.length, a[1]!, sigs.length, nowSeconds));
      return code === "E_QUORUM" || code === "OK"
        ? { code, have: this.m._kw_last_have(), need: this.m._kw_last_need() }
        : { code };
    });
  }

  /** Size and SHA-256 check of the downloaded image against the last accepted release. */
  checkImage(image: Uint8Array): DeviceCode {
    const a = [this.put(image)];
    return this.with(a, () => this.code(this.m._kw_check_image(a[0]!, image.length)));
  }

  /** Commits the accepted release (anti-rollback counter). Returns the new installed counter. */
  install(): number {
    return this.m._kw_install();
  }
  setInstalled(counter: number): void {
    this.m._kw_set_installed(counter);
  }

  state(): Record<string, unknown> {
    const cap = 1024;
    const p = this.m._kw_alloc(cap);
    try {
      const n = this.m._kw_state_json(p, cap);
      return JSON.parse(new TextDecoder().decode(this.m.HEAPU8.subarray(p, p + n)));
    } finally {
      this.m._kw_free(p);
    }
  }

  sha256(b: Uint8Array): Uint8Array {
    const a = [this.put(b), this.m._kw_alloc(32)];
    return this.with(a, () => {
      this.m._kw_sha256(a[0]!, b.length, a[1]!);
      return this.m.HEAPU8.slice(a[1]!, a[1]! + 32);
    });
  }

  verifyStatementSig(chain: string, data: Uint8Array, sig: Uint8Array, pk: Uint8Array): boolean {
    const a = [this.str(chain), this.put(data), this.put(sig), this.put(pk)];
    return this.with(
      a,
      () => this.m._kw_verify_statement_sig(a[0]!, a[1]!, data.length, a[2]!, sig.length, a[3]!) === 1,
    );
  }

  /** Statement type if `data` is a canonical Kiln statement, otherwise null. */
  canonicalType(data: Uint8Array): string | null {
    const a = [this.put(data), this.m._kw_alloc(32)];
    return this.with(a, () => {
      if (this.m._kw_check_canonical(a[0]!, data.length, a[1]!, 32) !== 1) return null;
      let e = a[1]!;
      while (this.m.HEAPU8[e] !== 0) e++;
      return new TextDecoder().decode(this.m.HEAPU8.subarray(a[1]!, e));
    });
  }
}
