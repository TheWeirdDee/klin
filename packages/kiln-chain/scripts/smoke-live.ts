import {
  RestPool,
  fetchPqAccount,
  fetchWindow,
  latestHeight,
  fetchBalanceUqor,
  makeClients,
  onChainKeyStatus,
} from "@kiln/chain";
const rest = new RestPool(["https://api-testnet.qore.host", "https://api-testnet-2.qore.host"]);
console.log("height", await latestHeight(rest));
const a = "qor1wdlqq84dtf5rruely2zwmwuj256y0qp90wepfn";
console.log("pq account", await fetchPqAccount(rest, a).catch((e) => String(e).slice(0, 120)));
console.log("window", (await fetchWindow(rest, a)).live);
console.log("balance", await fetchBalanceUqor(rest, a));
const [c1, c2] = makeClients(["https://evm-testnet.qore.host", "https://evm-testnet-2.qore.host"]);
console.log("evm blocks", await c1!.getBlockNumber(), await c2!.getBlockNumber());
console.log("keyStatus", await onChainKeyStatus(c1!, "0x737E001eAD5A6831F33f2284EDbb925534478025"));
const r2 = await new RestPool(["https://api-testnet-2.qore.host"]).get<{
  block: { header: { height: string } };
}>("/cosmos/base/tendermint/v1beta1/blocks/latest");
console.log("node2 height", r2.block.header.height);
