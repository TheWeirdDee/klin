import { useEffect, useState, type ReactNode } from "react";
import { Link, Outlet, useRouterState } from "@tanstack/react-router";
import { useQuery } from "@tanstack/react-query";
import { Button, Banner, Mark, Modal } from "./ui";
import { useWallet, WALLET_COPY } from "./qorex";
import { api, shortAddr, store } from "./lib";

const GITHUB = "https://github.com/TheWeirdDee/klin";

function useTheme() {
  const [t, setT] = useState<"light" | "dark" | null>(() =>
    typeof document !== "undefined"
      ? (document.documentElement.getAttribute("data-theme") as "light" | "dark" | null)
      : null,
  );
  const toggle = () => {
    const dark = window.matchMedia("(prefers-color-scheme: dark)").matches;
    const cur = t ?? (dark ? "dark" : "light");
    const next = cur === "dark" ? "light" : "dark";
    document.documentElement.setAttribute("data-theme", next);
    store.set("kiln.theme", next);
    setT(next);
  };
  return { t, toggle };
}

export function ConnectModal({ open, onOpenChange }: { open: boolean; onOpenChange: (o: boolean) => void }) {
  const { wallet, connect, session } = useWallet();
  const [busy, setBusy] = useState(false);
  useEffect(() => {
    if (session) onOpenChange(false);
  }, [session, onOpenChange]);
  const msg =
    WALLET_COPY[wallet.state] ?? (wallet.state === "error" ? `Something went wrong: ${wallet.message}.` : "");
  return (
    <Modal
      open={open}
      onOpenChange={onOpenChange}
      title="Connect QoreX"
      description="Kiln asks QoreX to sign a one-time sign-in message. It sends no transaction and costs nothing."
    >
      <div className="space-y-4">
        {wallet.state !== "ready" && msg && (
          <Banner tone={wallet.state === "refused" ? "neutral" : "warn"}>{msg}</Banner>
        )}
        <Banner tone="neutral">
          Testnet prototype: signing with the QoreX wallet has not been verified end to end yet. The live
          approvals on QoreChain were signed with the kiln CLI (same ML-DSA-87 keys and statement format).
        </Banner>
        <ol className="list-decimal pl-5 space-y-1 text-muted">
          <li>QoreX detects Kiln and asks you to enable the testnet (diana).</li>
          <li>You sign a sign-in message (ML-DSA-87). Nothing is sent to the chain.</li>
          <li>Kiln checks it against the key registered for your account on QoreChain.</li>
        </ol>
        <div className="flex flex-wrap gap-2">
          <Button
            disabled={busy || wallet.state === "missing" || wallet.state === "old"}
            onClick={async () => {
              setBusy(true);
              try {
                await connect();
              } finally {
                setBusy(false);
              }
            }}
          >
            {busy ? "Waiting for QoreX…" : "Sign in with QoreX"}
          </Button>
          <Button variant="secondary" onClick={() => onOpenChange(false)}>
            Cancel
          </Button>
        </div>
        <p className="text-sm text-muted">
          No wallet? The virtual device at{" "}
          <Link to="/try" className="underline">
            /try
          </Link>
          , the verifier at{" "}
          <Link to="/verify" className="underline">
            /verify
          </Link>{" "}
          and the evidence page need none.
        </p>
      </div>
    </Modal>
  );
}

const NAV = [
  ["/fleets", "Fleets"],
  ["/verify", "Verify"],
  ["/evidence", "Evidence"],
] as const;

export function Header({ marketing }: { marketing: boolean }) {
  const [open, setOpen] = useState(false);
  const [connect, setConnect] = useState(false);
  const { session, signOut } = useWallet();
  const { toggle } = useTheme();
  const path = useRouterState({ select: (s) => s.location.pathname });
  useEffect(() => setOpen(false), [path]);
  const fleetMatch = /^\/f\/([0-9a-f]{16})/.exec(path);
  const items = marketing
    ? [
        <a key="how" href="/#how" className="px-3 py-2 hover:underline">
          How it works
        </a>,
        <Link key="try" to="/try" className="px-3 py-2 hover:underline">
          Try Kiln
        </Link>,
        <Link key="ev" to="/evidence" className="px-3 py-2 hover:underline">
          Evidence
        </Link>,
        <a key="gh" href={GITHUB} className="px-3 py-2 hover:underline" rel="noopener">
          Docs / GitHub
        </a>,
        <Link key="con" to="/fleets" className="px-3 py-2 hover:underline">
          Console
        </Link>,
      ]
    : [
        ...(fleetMatch
          ? [
              ["Overview", `/f/${fleetMatch[1]}`],
              ["Releases", `/f/${fleetMatch[1]}/releases`],
              ["Devices", `/f/${fleetMatch[1]}/devices`],
              ["Maintainers", `/f/${fleetMatch[1]}/maintainers`],
              ["Activity", `/f/${fleetMatch[1]}/activity`],
            ].map(([l, h]) => (
              <Link
                key={h}
                to={h as never}
                className="px-3 py-2 hover:underline"
                activeOptions={{ exact: h === `/f/${fleetMatch[1]}` }}
                activeProps={
                  { "aria-current": "page", className: "px-3 py-2 underline font-semibold" } as never
                }
              >
                {l}
              </Link>
            ))
          : [
              <Link
                key="f"
                to="/fleets"
                className="px-3 py-2 hover:underline"
                activeProps={
                  { "aria-current": "page", className: "px-3 py-2 underline font-semibold" } as never
                }
              >
                Fleets
              </Link>,
            ]),
        ...NAV.slice(1).map(([h, l]) => (
          <Link
            key={h}
            to={h}
            className="px-3 py-2 hover:underline"
            activeProps={{ "aria-current": "page", className: "px-3 py-2 underline font-semibold" } as never}
          >
            {l}
          </Link>
        )),
      ];
  return (
    <header className="border-b border-line bg-bg/95 sticky top-0 z-30 backdrop-blur-none">
      <div className="mx-auto max-w-6xl px-4 sm:px-6 h-16 flex items-center gap-3">
        <Link
          to="/"
          className="flex items-center gap-2 font-semibold text-lg min-h-[44px]"
          aria-label="Kiln home"
        >
          <Mark />
          <span>Kiln</span>
        </Link>
        <nav aria-label="Primary" className="hidden md:flex items-center ml-4 text-sm">
          {items}
        </nav>
        <div className="ml-auto flex items-center gap-2">
          <button
            type="button"
            onClick={toggle}
            className="min-w-[44px] min-h-[44px] text-muted hover:text-ink"
            aria-label="Switch colour theme"
          >
            <span aria-hidden="true" className="text-xl">
              ◐
            </span>
          </button>
          {marketing && (
            <Link
              to="/try"
              className="hidden sm:inline-flex items-center min-h-[44px] px-3 rounded bg-accent text-accent-ink text-sm font-semibold"
            >
              Try Kiln
            </Link>
          )}
          {session ? (
            <Button
              variant="secondary"
              onClick={() => void signOut()}
              aria-label={`Signed in as ${session}. Sign out`}
            >
              <span className="mono">{shortAddr(session)}</span>
              <span className="text-muted">· diana</span>
            </Button>
          ) : (
            <Button variant="secondary" onClick={() => setConnect(true)}>
              Connect QoreX
            </Button>
          )}
          <button
            type="button"
            className="md:hidden min-w-[44px] min-h-[44px] border border-line rounded"
            aria-expanded={open}
            aria-controls="mobile-nav"
            aria-label={open ? "Close menu" : "Open menu"}
            onClick={() => setOpen((o) => !o)}
          >
            {open ? "✕" : "☰"}
          </button>
        </div>
      </div>
      {open && (
        <nav
          id="mobile-nav"
          aria-label="Primary"
          className="md:hidden border-t border-line bg-panel px-4 py-2 flex flex-col text-base"
        >
          {items}
        </nav>
      )}
      <ConnectModal open={connect} onOpenChange={setConnect} />
    </header>
  );
}

export function Footer() {
  return (
    <footer className="border-t border-line mt-16">
      <div className="mx-auto max-w-6xl px-4 sm:px-6 py-8 grid gap-6 sm:grid-cols-3 text-sm">
        <div>
          <div className="flex items-center gap-2 font-semibold">
            <Mark size={22} />
            Kiln
          </div>
          <p className="text-muted mt-2">No single key can push firmware to your fleet.</p>
        </div>
        <div className="text-muted space-y-1">
          <p>Runs on QoreChain testnet (diana). Not mainnet.</p>
          <p>
            The demo device is an emulated ESP32-C3 (Espressif QEMU) running the same firmware that flashes to
            real hardware. Emulated timings are not hardware timings.
          </p>
          <p>In the demo, one person holds all three maintainer keys.</p>
        </div>
        <ul className="space-y-1">
          <li>
            <a className="underline" href={GITHUB} rel="noopener">
              Source on GitHub
            </a>
          </li>
          <li>
            <Link className="underline" to="/evidence">
              Evidence and limits
            </Link>
          </li>
          <li>
            <Link className="underline" to="/verify">
              Check a release yourself
            </Link>
          </li>
          <li className="text-muted">Apache-2.0 licence</li>
        </ul>
      </div>
    </footer>
  );
}

export function Layout() {
  const path = useRouterState({ select: (s) => s.location.pathname });
  const marketing = path === "/" || path === "/try";
  const fleet = /^\/f\/([0-9a-f]{16})/.exec(path)?.[1];
  useEffect(() => {
    document.getElementById("page-title")?.focus({ preventScroll: true });
  }, [path]);
  return (
    <>
      <a href="#main" className="skip">
        Skip to content
      </a>
      <Header marketing={marketing} />
      {fleet && <PausedBanner fleet={fleet} />}
      <main id="main">{<Outlet />}</main>
      <Footer />
    </>
  );
}

export function PausedBanner({ fleet }: { fleet: string }) {
  const q = useQuery({
    queryKey: ["fleet", fleet],
    queryFn: () => api(`/api/v1/fleets/${fleet}`),
    staleTime: 10000,
  });
  const d = q.data as { paused?: boolean; name?: string; threshold?: number } | undefined;
  if (!d?.paused) return null;
  return (
    <div className="mx-auto max-w-6xl px-4 sm:px-6 pt-4">
      <Banner tone="warn">
        Fleet paused. No device will install updates until {d.threshold} maintainers resume.
      </Banner>
    </div>
  );
}
export type { ReactNode };
