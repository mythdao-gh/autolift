import { fileURLToPath } from "node:url";
import { defineConfig } from "vite";
import { svelte } from "@sveltejs/vite-plugin-svelte";
import { crx } from "@crxjs/vite-plugin";
import manifest from "./manifest.config.js";

// The internals are wallitify's (shared sources via relative imports). m3-svelte's
// styles.css exports use the `style` condition which Vite does not match on bare
// specifiers; alias to the real files in wallitify's node_modules.
const wallitifyExt = fileURLToPath(new URL("../../wallitify/extension", import.meta.url));
const m3etc = (name: string): string =>
  fileURLToPath(
    new URL(`../../wallitify/extension/node_modules/m3-svelte/package/etc/${name}`, import.meta.url),
  );

export default defineConfig({
  plugins: [svelte(), crx({ manifest })],
  resolve: {
    alias: {
      "m3-svelte-styles": m3etc("styles.css"),
      "m3-svelte-recommended-styles": m3etc("recommended-styles.css"),
      // The shared sources resolve @mythdao/* workspace packages from wallitify's tree
      // (subpath exports mapped explicitly — vite aliases don't apply exports maps).
      // wallitify's shared extension sources import the pinned package; resolve it
      // from this app's own node_modules (they share source, not a workspace).
      "@mythdao/flow-encoding": fileURLToPath(new URL("./node_modules/@mythdao/flow-encoding/dist/index.js", import.meta.url)),
      "@mythdao/wallet-protocol": fileURLToPath(new URL("../../wallitify/packages/protocol/src/index.ts", import.meta.url)),
      "@mythdao/wallet-adapters/erc4337": fileURLToPath(new URL("../../wallitify/packages/adapters/src/erc4337/index.ts", import.meta.url)),
      "@mythdao/wallet-adapters/signer": fileURLToPath(new URL("../../wallitify/packages/adapters/src/signer.ts", import.meta.url)),
      "@mythdao/wallet-adapters": fileURLToPath(new URL("../../wallitify/packages/adapters/src/index.ts", import.meta.url)),
    },
  },
  build: {
    // MV3 service workers support native dynamic import; vite's modulepreload
    // polyfill touches document (no document in a SW) and breaks them.
    modulePreload: false,
    rollupOptions: {
      input: {
        approval: fileURLToPath(new URL("./src/ui/approval/approval.html", import.meta.url)),
        options: fileURLToPath(new URL("./src/ui/options/options.html", import.meta.url)),
        popup: fileURLToPath(new URL("./src/ui/popup/popup.html", import.meta.url)),
      },
      output: {
        entryFileNames: (chunkInfo: { name?: string }) =>
          chunkInfo.name === "autoliftWallet"
            ? "assets/autolift-wallet.js"
            : "assets/[name]-[hash].js",
        chunkFileNames: "assets/[name]-[hash].js",
      },
    },
  },
});
