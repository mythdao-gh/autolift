import { fileURLToPath, URL } from "node:url";
import { defineConfig } from "vite";
import { svelte } from "@sveltejs/vite-plugin-svelte";

// m3-svelte's styles.css exports use the `style` condition which Vite does not
// match on bare specifiers; alias to the real files (wallitify's in-house pattern).
const m3etc = (name: string): string =>
  fileURLToPath(new URL(`./node_modules/m3-svelte/package/etc/${name}`, import.meta.url));

export default defineConfig({
  plugins: [svelte()],
  resolve: {
    alias: {
      "m3-svelte-styles": m3etc("styles.css"),
      "m3-svelte-recommended-styles": m3etc("recommended-styles.css"),
    },
  },
});
