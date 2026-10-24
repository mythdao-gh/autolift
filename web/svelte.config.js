import { vitePreprocess } from "@sveltejs/vite-plugin-svelte";

/** Svelte config for the sphinc-wallet panel (no SvelteKit; plain vite). */
export default {
  preprocess: vitePreprocess(),
};
