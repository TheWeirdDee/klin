// Explorer and REST links (V-22: the explorer picks its network from a cookie, so we also link the REST JSON).
export const EXPLORER = "https://explore.qore.network";
export const REST_PUBLIC = "https://api-testnet.qore.host";
export const txLinks = (hash: string) => ({
  explorer: `${EXPLORER}/tx/${hash.replace(/^0x/, "").toUpperCase()}`,
  rest: `${REST_PUBLIC}/cosmos/tx/v1beta1/txs/${hash.replace(/^0x/, "").toUpperCase()}`,
});
export const addressLinks = (addr: string) => ({ explorer: `${EXPLORER}/address/${addr}` });
