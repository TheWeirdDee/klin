import AxeBuilder from "@axe-core/playwright";
import { expect, test, type Page } from "@playwright/test";

async function fleetId(): Promise<string> {
  const r = await fetch("http://127.0.0.1:8787/api/v1/fleets");
  const j = (await r.json()) as { fleets?: { fleet: string }[] } | { fleet: string }[];
  const list = Array.isArray(j) ? j : (j.fleets ?? []);
  if (!list.length) throw new Error("the demo server has no seeded fleet");
  return list[0]!.fleet;
}

async function paths(): Promise<[string, string][]> {
  const f = await fleetId();
  return [
    ["landing", "/"],
    ["try", "/try"],
    ["fleets", "/fleets"],
    ["fleet", `/f/${f}`],
    ["releases", `/f/${f}/releases`],
    ["release", `/f/${f}/releases/3`],
    ["maintainers", `/f/${f}/maintainers`],
    ["verify", "/verify"],
    ["evidence", "/evidence"],
    ["not found", "/nope"],
  ];
}

// The live pages hold an SSE stream open, so "networkidle" never fires; wait for the page's own loaded state instead.
async function settle(page: Page, path: string) {
  await page.goto(path, { waitUntil: "load" });
  await page.waitForSelector("h1");
  await page.waitForFunction(() => !/Loading/.test(document.body.innerText), undefined, { timeout: 15_000 });
  if (path === "/try") await page.waitForSelector("text=Reset device");
}

test("the six /try scenarios give the verdicts the protocol requires", async ({ page }) => {
  const errors: string[] = [];
  page.on("pageerror", (e) => errors.push(String(e)));
  await settle(page, "/try");
  await page.waitForTimeout(1500);
  const buttons = [
    "Install with only one maintainer's signature",
    "Install a copy with one byte changed",
    "Install the approved release",
    "Install an older release",
    "Install a revoked release",
    "Replay an old fleet status",
  ];
  for (const b of buttons) {
    const btn = page.getByRole("button", { name: b });
    await expect(btn).toBeEnabled({ timeout: 30_000 });
    await btn.click();
    await page.waitForTimeout(1200);
  }
  const log = (await page.locator("ol li .mono").allTextContents()).join("\n");
  for (const code of ["E_QUORUM", "E_HASH", "E_ROLLBACK", "E_REVOKED", "E_BEACON_REPLAY"])
    expect(log, code).toContain(code);
  expect(log).toMatch(/INSTALLED/i);
  expect(errors).toEqual([]);
});

test("no horizontal scrolling at 390px and no console errors", async ({ browser }) => {
  const ctx = await browser.newContext({ viewport: { width: 390, height: 844 } });
  const page = await ctx.newPage();
  const errors: string[] = [];
  page.on("console", (m) => {
    if (m.type() === "error") errors.push(m.text());
  });
  page.on("pageerror", (e) => errors.push(String(e)));
  for (const [name, path] of await paths()) {
    await settle(page, path);
    const over = await page.evaluate(
      () => document.documentElement.scrollWidth - document.documentElement.clientWidth,
    );
    expect(over, `${name} overflows by ${over}px`).toBeLessThanOrEqual(0);
  }
  expect(errors).toEqual([]);
  await ctx.close();
});

for (const scheme of ["light", "dark"] as const) {
  test(`axe finds no serious or critical issues (${scheme})`, async ({ browser }) => {
    const ctx = await browser.newContext({ colorScheme: scheme });
    const page = await ctx.newPage();
    for (const [name, path] of await paths()) {
      await settle(page, path);
      const res = await new AxeBuilder({ page })
        .withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"])
        .analyze();
      const bad = res.violations.filter((v) => v.impact === "serious" || v.impact === "critical");
      expect(
        bad.map(
          (v) =>
            `${v.id}: ${v.nodes
              .slice(0, 2)
              .map((n) => n.target.join(" "))
              .join(", ")}`,
        ),
        `${name} (${scheme})`,
      ).toEqual([]);
    }
    await ctx.close();
  });
}

test("/try: reversed order, reload and a failed download keep each verdict and the device state", async ({
  page,
}) => {
  await settle(page, "/try");
  await page.getByRole("button", { name: "Reset device" }).click();
  await page.waitForSelector("text=Reset device");
  const counter = async () =>
    Number(/counter (\d+)/.exec(await page.locator("text=pond-sensor-07").innerText())?.[1]);
  const click = async (name: string | RegExp) => {
    const btn = page.getByRole("button", { name });
    await expect(btn).toBeEnabled({ timeout: 30_000 });
    await btn.click();
    await expect(btn).toBeEnabled({ timeout: 30_000 });
  };
  await click("Install the approved release");
  const installed = await counter();
  await page.reload();
  await settle(page, "/try");
  expect(await counter()).toBe(installed);
  for (const b of [
    "Replay an old fleet status",
    "Install a revoked release",
    "Install a copy with one byte changed",
    /Install with only/,
  ])
    await click(b);
  const log = (await page.locator("ol li .mono").allTextContents()).join("\n");
  for (const code of ["E_BEACON_REPLAY", "E_REVOKED", "E_HASH", "E_QUORUM"])
    expect(log, code).toContain(code);
  expect(log).not.toMatch(/SECURITY TEST FAILED/);
  expect(await counter()).toBe(installed);
  // The firmware download fails mid-check: the error is shown and the counter is back where it was.
  await page.route("**/artifacts/**", (r) => r.abort());
  await click("Install a copy with one byte changed");
  await expect(page.locator("ol li").first()).toContainText("ERROR");
  expect(await counter()).toBe(installed);
});
