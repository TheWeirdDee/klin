// EVM window sizing (spec 16.3 `window/`): max_value covers value plus the maximum fee of every admitted tx.
const WEI_PER_UQOR = 10n ** 12n; // EVM uses 18 decimals, native uqor 6 decimals

export function weiToUqorRoundUp(wei: bigint): bigint {
  return (wei + WEI_PER_UQOR - 1n) / WEI_PER_UQOR;
}

/** max_value = ceil(maxTxs * gasLimit * maxFeePerGas / 1e12) * 1.2 (rounded up). */
export function windowMaxValueUqor(maxTxs: number, gasLimit: bigint, maxFeePerGasWei: bigint): bigint {
  const base = weiToUqorRoundUp(BigInt(maxTxs) * gasLimit * maxFeePerGasWei);
  return (base * 12n + 9n) / 10n;
}

export interface WindowState {
  live: boolean;
  remainingTxs: bigint;
  remainingBlocks: bigint;
  remainingValue: bigint;
}
/** Open a new window when none is live, fewer than 3 txs or 60 blocks remain, or the next tx could not be paid for. */
export function needsNewWindow(w: WindowState | null, nextTxMaxCostUqor: bigint): boolean {
  if (!w || !w.live) return true;
  if (w.remainingTxs < 3n || w.remainingBlocks < 60n) return true;
  return w.remainingValue < nextTxMaxCostUqor;
}
