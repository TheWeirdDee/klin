import { Link } from "@tanstack/react-router";
import { useQuery } from "@tanstack/react-query";
import { api } from "../lib";
import { LinkButton, Panel, Chip } from "../ui";

const GH = "https://github.com/TheWeirdDee/klin";

/** Explanatory diagram (not live data): firmware, three maintainers, quorum, QoreChain, device check, install or refusal. */
function Diagram() {
  const box = "fill-[var(--panel)] stroke-[var(--ink)]";
  return (
    <figure className="border border-line rounded bg-panel p-3 sm:p-4">
      <svg viewBox="0 0 640 330" role="img" aria-labelledby="dg-t dg-d" className="w-full h-auto">
        <title id="dg-t">How a Kiln update reaches a device</title>
        <desc id="dg-d">
          A firmware image is signed by two of three maintainers. QoreChain checks the signatures. The device
          checks the quorum and the image hash itself, then installs or refuses.
        </desc>
        <g fontFamily="var(--font-sans)" fontSize="13" fill="var(--ink)">
          <rect x="10" y="130" width="120" height="70" rx="4" className={box} strokeWidth="1.5" />
          <text x="70" y="158" textAnchor="middle" fontWeight="600">
            Firmware
          </text>
          <text x="70" y="178" textAnchor="middle" fill="var(--muted)" className="mono">
            app.bin
          </text>
          {["Ada", "Tolu", "Musa"].map((n, i) => (
            <g key={n}>
              <rect
                x="190"
                y={30 + i * 90}
                width="110"
                height="56"
                rx="4"
                className={box}
                strokeWidth="1.5"
              />
              <text x="245" y={56 + i * 90} textAnchor="middle" fontWeight="600">
                {n}
              </text>
              <text x="245" y={74 + i * 90} textAnchor="middle" fill={i === 2 ? "var(--muted)" : "var(--ok)"}>
                {i === 2 ? "waiting" : "✓ signed"}
              </text>
              <path d={`M130 165 L190 ${58 + i * 90}`} stroke="var(--muted)" strokeWidth="1.2" fill="none" />
              <path d={`M300 ${58 + i * 90} L360 165`} stroke="var(--muted)" strokeWidth="1.2" fill="none" />
            </g>
          ))}
          <rect x="360" y="120" width="120" height="90" rx="4" className={box} strokeWidth="1.5" />
          <text x="420" y="148" textAnchor="middle" fontWeight="600">
            QoreChain
          </text>
          <text x="420" y="168" textAnchor="middle" fill="var(--muted)" className="mono">
            pqcVerify
          </text>
          <text x="420" y="188" textAnchor="middle" fill="var(--accent)" fontWeight="600">
            2 of 3
          </text>
          <path d="M480 165 L520 165" stroke="var(--ink)" strokeWidth="1.5" markerEnd="url(#ar)" />
          <rect
            x="520"
            y="95"
            width="110"
            height="140"
            rx="4"
            fill="var(--panel)"
            stroke="var(--accent)"
            strokeWidth="2"
          />
          <text x="575" y="122" textAnchor="middle" fontWeight="600">
            ESP32-C3
          </text>
          <text x="575" y="144" textAnchor="middle" fill="var(--muted)">
            checks itself:
          </text>
          <text x="575" y="164" textAnchor="middle" className="mono">
            quorum
          </text>
          <text x="575" y="182" textAnchor="middle" className="mono">
            image hash
          </text>
          <text x="575" y="200" textAnchor="middle" className="mono">
            counter
          </text>
          <text x="575" y="224" textAnchor="middle" fill="var(--ok)" fontWeight="600">
            install / refuse
          </text>
        </g>
        <defs>
          <marker id="ar" markerWidth="8" markerHeight="8" refX="6" refY="4" orient="auto">
            <path d="M0 0 L8 4 L0 8 z" fill="var(--ink)" />
          </marker>
        </defs>
      </svg>
      <figcaption className="text-sm text-muted mt-2">
        Explanatory example with two of three maintainers signed. The device does not trust the server or the
        chain RPC: it verifies the signatures itself.
      </figcaption>
    </figure>
  );
}

function Tiles() {
  const q = useQuery({
    queryKey: ["evidence-summary"],
    queryFn: () =>
      api<{
        measured: boolean;
        evidence: null | {
          refused?: number;
          installed?: number;
          expected?: number;
          runs?: number;
          approvalsVerified?: number;
        };
        live: { approvalsOnChain: number; receiptsOnChain: number; devicesWithReceipts: number };
      }>("/api/v1/evidence/summary"),
    retry: 0,
  });
  const e = q.data?.evidence,
    live = q.data?.live;
  const dash = (v: unknown) => (v === undefined || v === null ? "—" : String(v));
  return (
    <ul className="grid gap-3 sm:grid-cols-3 list-none p-0 m-0" aria-live="polite">
      <li className="border border-line rounded bg-panel p-4">
        <p className="text-3xl font-semibold mono">{e ? `${dash(e.refused)} / ${dash(e.installed)}` : "—"}</p>
        <p className="text-sm mt-1">
          {e
            ? `updates refused, ${e.installed} installed — every outcome as expected in ${e.expected} of ${e.runs} runs`
            : "updates refused / installed"}
        </p>
        {!e && <p className="text-sm text-muted">{q.isLoading ? "Loading…" : "Not measured yet."}</p>}
      </li>
      <li className="border border-line rounded bg-panel p-4">
        <p className="text-3xl font-semibold mono">{live ? live.approvalsOnChain : "—"}</p>
        <p className="text-sm mt-1">approvals verified on QoreChain by pqcVerify</p>
        {!live && <p className="text-sm text-muted">{q.isLoading ? "Loading…" : "Not measured yet."}</p>}
      </li>
      <li className="border border-line rounded bg-panel p-4">
        <p className="text-3xl font-semibold mono">{live ? live.devicesWithReceipts : "—"}</p>
        <p className="text-sm mt-1">
          devices reporting signed install receipts (contract support only; device side not built yet)
        </p>
        {!live && <p className="text-sm text-muted">{q.isLoading ? "Loading…" : "Not measured yet."}</p>}
      </li>
    </ul>
  );
}

const FAQ: [string, string][] = [
  [
    "What does “2 of 3” protect against?",
    "A leaked or stolen maintainer key can approve nothing on its own. Every release needs signatures from at least the quorum of different maintainers, over the exact image hash. The device checks that itself before it writes a byte, so a hijacked server or a malicious gateway can't make it install anything the quorum didn't approve. Kiln doesn't judge what is inside an image: if your maintainers approve a compromised build, devices install it, so each maintainer still has to check what they sign.",
  ],
  [
    "What hardware does it need?",
    "An ESP32-C3 running the Kiln OTA agent (ESP-IDF v6). The firmware was tested in Espressif's QEMU emulator; the /try demo runs its C verification core in WebAssembly. We have not tested on physical hardware yet, so we make no claim about hardware timings. ESP32's ROM secure boot still uses classical signatures; Kiln adds the quorum check on top of the app update path.",
  ],
  [
    "What if a maintainer key is lost or stolen?",
    "Your remaining quorum signs a new maintainer set, and the new set's quorum signs it too. Devices accept it because the old quorum signed it, so there is no reflash. If someone rotates the on-chain key of a maintainer, Kiln flags the drift and the contract refuses that maintainer's approvals until the set is updated. Replacing keys needs enough surviving old keys to reach the old quorum.",
  ],
  [
    "How much do I have to trust the Kiln service?",
    "For authenticity, not at all: it can't approve releases, change sets or forge receipts. It can delay updates or withhold newer fleet status until the status expires. Devices trust its signed fleet status for freshness, revocations and pauses, so a compromised beacon signing key could hide a revocation or a pause; it still can't authorise new firmware. Sealed (encrypted) releases are designed (the service would hold the fleet's epoch keys and could read those images) but are not in this build.",
  ],
  [
    "Where is the post-quantum part?",
    "Maintainers sign with ML-DSA-87, the signature CNSA 2.0 lists for firmware signing. QoreChain's pqcVerify precompile checks every approval on chain, against keys that pqcKeyStatus reports as registered with proof of possession. The device verifies the same signatures in C. Receipts prove a registered key signed; they are not hardware attestation.",
  ],
  [
    "Why QoreChain?",
    "It gives each maintainer key an on-chain home with proof of possession and a rotation rule, a precompile that verifies ML-DSA-87 in a contract, and a public, tamper-evident record of approvals, revocations and receipts. Without it you'd need your own registry and your own transparency log.",
  ],
  [
    "Is this production-ready?",
    "No. This is a testnet build and an emulator-tested prototype of the authorization layer. It has not run on a physical ESP32. The demo firmware does not enable ESP32 secure boot or flash encryption. One person holds all three demo maintainer keys. Sealed releases and on-device identity provisioning are not implemented yet. The contract went through two automated QCAI scans, which is not an independent security audit.",
  ],
  [
    "Can I verify it without trusting you?",
    "Yes. /verify checks a statement or receipt in your browser against the keys registered on QoreChain, with no Kiln server involved. /try runs the same C verification code as the firmware in WebAssembly. Every claim on this page links to code or a transaction.",
  ],
];

export function Landing() {
  return (
    <div>
      <section className="mx-auto max-w-6xl px-4 sm:px-6 pt-10 sm:pt-16 pb-10 grid gap-10 lg:grid-cols-[1.1fr_1fr] items-center">
        <div>
          <p className="mono text-sm uppercase tracking-wider text-accent font-semibold">
            OTA updates for ESP32 fleets
          </p>
          <h1 className="text-4xl sm:text-5xl font-semibold mt-3 max-w-[18ch]" id="page-title" tabIndex={-1}>
            No single key can push firmware to your fleet.
          </h1>
          <p className="text-lg text-muted mt-5 max-w-[56ch]">
            With Kiln, every device checks that a quorum of your maintainers — say 2 of 3 — signed the exact
            firmware image before it installs. If a key leaks, it can't push anything alone. If a key is lost
            or compromised, a surviving quorum of your maintainers can replace it on QoreChain and every
            device follows, without a reflash.
          </p>
          <div className="mt-6 flex flex-wrap gap-3">
            <LinkButton to="/try">Watch a device refuse a forged update →</LinkButton>
            <LinkButton to="/fleets/new" variant="secondary">
              Create a fleet
            </LinkButton>
          </div>
          <p className="mt-4">
            <a className="underline" href={`${GH}#how-it-works`} rel="noopener">
              How the device checks an update
            </a>
          </p>
        </div>
        <Diagram />
      </section>
      <p className="mx-auto max-w-6xl px-4 sm:px-6 text-sm text-muted -mt-4 mb-10">
        The interactive demo runs Kiln's C verification core in WebAssembly in your browser. The ESP32-C3
        firmware built on that core was tested separately in Espressif's QEMU emulator, not on physical
        hardware.
      </p>

      <section className="mx-auto max-w-6xl px-4 sm:px-6 pb-14" aria-labelledby="proof">
        <h2 id="proof" className="sr-only">
          Measured results
        </h2>
        <Tiles />
      </section>

      <section className="border-y border-line bg-panel/60">
        <div className="mx-auto max-w-6xl px-4 sm:px-6 py-14">
          <h2 className="text-2xl sm:text-3xl font-semibold">One signing key is one point of failure</h2>
          <div className="grid gap-6 md:grid-cols-2 mt-6">
            <ul className="space-y-4 list-none p-0">
              <li>
                <strong>MSI, 2023.</strong> After a breach, firmware image-signing keys for 57 products and
                Intel Boot Guard keys for 116 products were published; Boot Guard keys can't be revoked.{" "}
                <a
                  className="underline"
                  href="https://www.bleepingcomputer.com/news/security/intel-investigating-leak-of-intel-boot-guard-private-keys-after-msi-breach/"
                  rel="noopener"
                >
                  BleepingComputer
                </a>
              </li>
              <li>
                <strong>ASUS ShadowHammer, 2018–2019.</strong> A trojanized update tool was served from ASUS's
                own update servers and signed with real ASUS certificates; about 500,000 machines received it.{" "}
                <a
                  className="underline"
                  href="https://securelist.com/operation-shadowhammer-a-high-profile-supply-chain-attack/90380/"
                  rel="noopener"
                >
                  Kaspersky
                </a>
              </li>
              <li>
                <strong>Espressif esp-pqc, October 2026.</strong> ML-DSA verification in the ESP32 bootloader
                is new, and its documentation says a lost or compromised key prevents trusted updates and
                changing the key needs a bootloader reflash.{" "}
                <a
                  className="underline"
                  href="https://developer.espressif.com/blog/2026/10/esp32-post-quantum-cryptography/"
                  rel="noopener"
                >
                  Espressif
                </a>
              </li>
              <li>
                <strong>NSA CNSA 2.0.</strong> Software and firmware signing is the first category that must
                move to post-quantum signatures, because a device can't change how it checks updates after it
                ships.{" "}
                <a
                  className="underline"
                  href="https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0_FAQ_.PDF"
                  rel="noopener"
                >
                  NSA
                </a>
              </li>
            </ul>
            <div
              className="overflow-x-auto"
              tabIndex={0}
              role="region"
              aria-label="Comparison with existing approaches"
            >
              <table className="w-full text-sm">
                <caption className="text-left text-muted pb-2">
                  What existing approaches give, and what Kiln adds
                </caption>
                <thead>
                  <tr className="text-left border-b border-line">
                    <th className="py-2 pr-3">Approach</th>
                    <th className="py-2">Gives you</th>
                    <th className="py-2 pl-3">Not covered</th>
                  </tr>
                </thead>
                <tbody className="align-top">
                  {[
                    [
                      "ESP-IDF Secure Boot V2",
                      "ROM-verified boot, key revocation by eFuse",
                      "One key per slot, no multi-party approval",
                    ],
                    [
                      "esp-pqc (Espressif)",
                      "ML-DSA check in the bootloader",
                      "One pinned key; changing it reflashes the bootloader",
                    ],
                    [
                      "MCUboot",
                      "Hash, signature, anti-rollback, encrypted images",
                      "One signing authority per image",
                    ],
                    [
                      "TUF / Uptane",
                      "Thresholds, root rotation, rollback protection",
                      "Classical keys, vendor-hosted metadata, heavy for an MCU",
                    ],
                    [
                      "OTA services (Memfault, Mender)",
                      "Rollouts, cohorts, release health",
                      "One signing authority; you trust the vendor",
                    ],
                  ].map(([a, b, c]) => (
                    <tr key={a} className="border-b border-line">
                      <td className="py-2 pr-3 font-medium">{a}</td>
                      <td className="py-2">{b}</td>
                      <td className="py-2 pl-3 text-muted">{c}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <p className="text-sm text-muted mt-3">
              Threshold signing and key rotation are not new: TUF and Uptane have both. What Kiln adds is the
              combination of post-quantum (ML-DSA-87) maintainer signatures, signing keys registered and
              checked on chain, a configurable quorum, verification on the microcontroller itself, and key
              replacement without a bootloader reflash, under the trust assumptions in the threat model.
            </p>
          </div>
        </div>
      </section>

      <section
        className="mx-auto max-w-6xl px-4 sm:px-6 py-14 grid gap-8 lg:grid-cols-2"
        aria-labelledby="log"
      >
        <div>
          <h2 id="log" className="text-2xl sm:text-3xl font-semibold">
            One approval is refused. The second installs.
          </h2>
          <p className="text-muted mt-3 max-w-[52ch]">
            The firmware verifies the maintainers' ML-DSA-87 signatures itself. With one approval of two it
            writes nothing. After the second it checks the image hash while downloading, switches partitions,
            reboots and runs its self-test.
          </p>
          <p className="mt-3">
            <Link to="/try" className="underline">
              Try the same checks in your browser
            </Link>
          </p>
        </div>
        <div>
          <pre
            tabIndex={0}
            className="log-line bg-raised border border-line rounded p-4 overflow-x-auto m-0"
            aria-label="Device log excerpt"
          >{`W (1503) kiln: REFUSED E_QUORUM have=1 need=2 — no bytes written
I (33693) kiln: offer 1.4.2 counter=2 approvals=2 payload=plain
I (33693) kiln: quorum OK signers=2 verify_ms=3 (emulated)
I (36263) kiln: download 572576/572576 bytes sha256 OK
I (36363) kiln: INSTALLED 1.4.2 counter=2 — rebooting into ota_1
I (20015) kiln: self-test OK — marked valid`}</pre>
          <p className="text-sm text-muted mt-2">
            Real excerpt of the UART log from an emulated ESP32-C3 (QEMU) against a local test registry, 2 Dec
            2026.{" "}
            <a className="underline" href={`${GH}/blob/main/evidence/qemu/e2e-uart.log`} rel="noopener">
              Full log
            </a>
            . Timings are emulated.
          </p>
        </div>
      </section>

      <section id="how" className="border-y border-line bg-panel/60">
        <div className="mx-auto max-w-6xl px-4 sm:px-6 py-14">
          <h2 className="text-2xl sm:text-3xl font-semibold">How it works</h2>
          <ol className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4 mt-6 list-none p-0">
            {[
              "Build your firmware as usual. Kiln turns the .bin into a release.",
              "Each maintainer signs the release with an ML-DSA-87 key (the live testnet approvals used the Kiln CLI). Approvals are checked on QoreChain.",
              "Each device checks the quorum itself, then installs. It refuses releases older than the one it has (anti-rollback); falling back to the previous slot after a failed self-test is not tested yet.",
              "Lose or leak a key? As long as a quorum of the old keys survives, it swaps the key. Devices follow without a reflash.",
            ].map((t, i) => (
              <li key={i} className="border border-line rounded bg-panel p-4">
                <span className="mono text-accent font-semibold">0{i + 1}</span>
                <p className="mt-2">{t}</p>
              </li>
            ))}
          </ol>
        </div>
      </section>

      <section className="mx-auto max-w-6xl px-4 sm:px-6 py-14" aria-labelledby="chain">
        <h2 id="chain" className="text-2xl sm:text-3xl font-semibold">
          What runs on QoreChain
        </h2>
        <div className="grid gap-4 md:grid-cols-2 mt-6">
          <Panel title="Checked on chain">
            <p className="text-muted">
              Every approval, revocation, pause and set change is a signed statement. (The contract also
              accepts device enrolments and install receipts, but the device side of those is not built yet.)
              The KilnRegistry contract verifies it with the <span className="mono">pqcVerify</span>{" "}
              precompile (
              <a
                className="underline"
                href={`${GH}/blob/main/contracts/src/PqcPrecompiles.sol`}
                rel="noopener"
              >
                code
              </a>
              ) against keys <span className="mono">pqcKeyStatus</span> reports as registered with proof of
              possession. No call is authorised by an EVM sender key.
            </p>
          </Panel>
          <Panel title="Scoped relayer">
            <p className="text-muted">
              A relayer pays gas through an EVM window restricted to the registry (
              <span className="mono">allowed_targets</span>). Compromising it lets an attacker spend a small
              budget on registry calls, not approve anything.{" "}
              <a
                className="underline"
                href={`${GH}/blob/main/apps/service/src/window/manager.ts`}
                rel="noopener"
              >
                Window manager
              </a>
            </p>
          </Panel>
          <Panel title="Signed statements">
            <p className="text-muted">
              Maintainers sign the exact statement text with ML-DSA-87 keys. The live testnet approvals were
              made with the Kiln CLI; signing in the QoreX wallet (<span className="mono">signArbitrary</span>
              ) is wired in the console but not yet verified end to end. The statement names the chain,
              registry, fleet, set version, image hash and counter, so it can't be reused elsewhere.
            </p>
          </Panel>
          <Panel title="Proof">
            <p className="text-muted">
              The contract address, transactions and both audit reports are listed in the{" "}
              <a className="underline" href={GH} rel="noopener">
                README
              </a>{" "}
              and on{" "}
              <Link className="underline" to="/evidence">
                /evidence
              </Link>
              .
            </p>
          </Panel>
        </div>
      </section>

      <section className="border-y border-line bg-panel/60">
        <div className="mx-auto max-w-6xl px-4 sm:px-6 py-14">
          <h2 className="text-2xl sm:text-3xl font-semibold">For developers</h2>
          <p className="text-muted mt-2 max-w-[60ch]">
            Everything is open source (Apache-2.0). These commands are the ones the repository's tests run.
          </p>
          <div className="grid gap-4 md:grid-cols-2 mt-6">
            <pre
              tabIndex={0}
              className="log-line bg-raised border border-line rounded p-4 overflow-x-auto m-0"
            >{`./scripts/build-firmware.sh      # ESP-IDF v6.0.3 image
pnpm test                          # TS, service, WASM
cd contracts && forge test         # Solidity: unit, fuzz, invariants
make -C firmware/components/kiln_core/test test   # C core under ASan/UBSan`}</pre>
            <ul className="space-y-2 list-none p-0">
              {[
                ["Architecture and decisions", "docs/ARCHITECTURE.md"],
                ["Statement format and protocol", "spec/STATEMENTS.md"],
                ["Threat model", "docs/THREAT_MODEL.md"],
                ["Audit mapping", "docs/AUDIT.md"],
                ["Judge it in five minutes", "docs/JUDGES.md"],
              ].map(([l, p]) => (
                <li key={p}>
                  <a className="underline" href={`${GH}/blob/main/${p}`} rel="noopener">
                    {l}
                  </a>
                </li>
              ))}
            </ul>
          </div>
        </div>
      </section>

      <section className="mx-auto max-w-3xl px-4 sm:px-6 py-14" aria-labelledby="faq">
        <h2 id="faq" className="text-2xl sm:text-3xl font-semibold mb-6">
          Questions
        </h2>
        <div className="divide-y divide-line border-y border-line">
          {FAQ.map(([q, a]) => (
            <details key={q} className="py-3 group">
              <summary className="cursor-pointer min-h-[44px] flex items-center font-medium">{q}</summary>
              <p className="text-muted pb-2 max-w-[70ch]">{a}</p>
            </details>
          ))}
        </div>
      </section>

      <section className="mx-auto max-w-6xl px-4 sm:px-6 pb-4">
        <div className="border border-line rounded bg-panel p-6 sm:p-10 flex flex-wrap items-center justify-between gap-6">
          <div>
            <h2 className="text-2xl font-semibold">See a device say no.</h2>
            <p className="text-muted mt-1">
              No wallet and no sign-up. Pick an update and watch the verifier decide.
            </p>
          </div>
          <div className="flex gap-3 flex-wrap">
            <LinkButton to="/try">Try the virtual device</LinkButton>
            <LinkButton to="/fleets/new" variant="secondary">
              Create a fleet
            </LinkButton>
          </div>
        </div>
        <p className="mt-4 text-sm text-muted">
          <Chip tone="neutral">Testnet</Chip> Kiln runs on QoreChain testnet (diana). The device is emulated.
        </p>
      </section>
    </div>
  );
}
