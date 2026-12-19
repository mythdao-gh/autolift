// Build for the AutoLift standalone extension: refresh the shared pieces from
// wallitify's tree (the stub bundle and the autolift artifacts), then vite build.
import { execSync } from "node:child_process";
import { copyFileSync, mkdirSync } from "node:fs";
import { fileURLToPath } from "node:url";
import path from "node:path";

const here = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(here, "..");
const wallitifyExt = path.resolve(root, "../../wallitify/extension");

// The stub bundle (shared internals: the EIP-1193 MAIN-world provider).
execSync("pnpm --filter @mythdao/wallet-stub build", {
  cwd: path.resolve(wallitifyExt, ".."),
  stdio: "inherit",
});
mkdirSync(path.join(root, "public"), { recursive: true });
copyFileSync(
  path.join(wallitifyExt, "../packages/stub/dist/stub.js"),
  path.join(root, "public/stub.js"),
);

// The CellProxy creation code (synced from autolift/out; forge build must be fresh).
execSync("node scripts/sync-autolift-artifacts.mjs", { cwd: wallitifyExt, stdio: "inherit" });

execSync(process.platform === "win32" ? "node_modules/.bin/vite.cmd build" : "./node_modules/.bin/vite build", { cwd: root, stdio: "inherit" });
