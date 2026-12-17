import type { ManifestV3Export } from "@crxjs/vite-plugin";

/**
 * AutoLift standalone extension — the same MV3 machinery as wallitify (shared
 * sources; see src/**), AutoLift-branded, with the AutoLift Cell wallet as the
 * headline built-in. The wallet activates when config.autoliftStore is set
 * (options page); per-chain defaults land with the deployments.
 */
const manifest: ManifestV3Export = {
  manifest_version: 3,
  name: "AutoLift",
  version: "0.0.1",
  description:
    "AutoLift Cell wallet: context-funded transactions — passkey-verified web context, zk-proven effects, refunds and rewards from the Store.",
  permissions: ["storage", "tabs"],
  host_permissions: ["<all_urls>"],
  background: {
    service_worker: "src/background/index.ts",
    type: "module",
  },
  content_scripts: [
    {
      matches: ["http://*/*", "https://*/*"],
      js: ["src/content/index.iife.ts"],
      run_at: "document_start",
      all_frames: true,
    },
  ],
  action: {
    default_popup: "src/ui/popup/popup.html",
    default_title: "AutoLift",
  },
  options_page: "src/ui/options/options.html",
  web_accessible_resources: [
    {
      resources: ["stub.js"],
      matches: ["http://*/*", "https://*/*"],
    },
  ],
};

export default manifest;
