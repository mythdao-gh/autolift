/**
 * Smoke e2e for the standalone AutoLift extension: the build boots, the options page
 * accepts the config (rpcUrl/chainId/autoliftStore), the built-in AutoLift Cell wallet
 * registers, and a dapp page connects to it through the injected provider.
 *
 * Run: ./node_modules/.bin/playwright test (from autolift/extension).
 */
import { test, expect, chromium, type BrowserContext } from "playwright/test";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const EXTENSION_PATH = path.resolve(__dirname, "../dist");
const DAPP_URL = "https://dapp.example/";

test.setTimeout(60_000);

let context: BrowserContext;
let extensionId: string;

test.beforeAll(async () => {
  context = await chromium.launchPersistentContext("", {
    headless: false,
    args: [
      `--disable-extensions-except=${EXTENSION_PATH}`,
      `--load-extension=${EXTENSION_PATH}`,
      "--headless=new",
      "--no-first-run",
    ],
  });
  await context.route(DAPP_URL, async (route) => {
    await route.fulfill({
      contentType: "text/html",
      body: "<!doctype html><html><head><title>dapp</title></head><body></body></html>",
    });
  });
  let worker = context.serviceWorkers()[0];
  if (!worker) worker = await context.waitForEvent("serviceworker");
  extensionId = new URL(worker.url()).host;
});

test.afterAll(async () => {
  await context?.close();
});

test("boots, configures, and connects the built-in AutoLift wallet", async () => {
  // Configure via the UI message channel (storage.onChanged does not wake the SW).
  const options = await context.newPage();
  await options.goto(`chrome-extension://${extensionId}/src/ui/options/options.html`);
  await options.evaluate(() =>
    chrome.runtime.sendMessage({
      kind: "setConfig",
      patch: {
        rpcUrl: "http://127.0.0.1:8546",
        chainId: 31337,
        // No live Store in this smoke test — a stand-in address; registration only
        // derives the counterfactual cell (no RPC until a request needs it).
        autoliftStore: "0x0000000000000000000000000000000000000001",
      },
    }),
  );
  await options.close();

  const page = await context.newPage();
  await page.goto(DAPP_URL);
  const accountsPromise = page.evaluate(() =>
    (window as never as { ethereum: { request(a: { method: string }): Promise<string[]> } })[
      "ethereum"
    ].request({ method: "eth_requestAccounts" }),
  ) as Promise<string[]>;

  // The approval window opens; approve it.
  const approval = await context.waitForEvent("page");
  await approval.getByRole("button", { name: "Connect" }).click();
  const result = await accountsPromise;
  expect(result.length).toBe(1);
  expect(result[0]).toMatch(/^0x[0-9a-fA-F]{40}$/);
  await page.close();
});
