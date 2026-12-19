// Package the extension for chromium + firefox: per-target materialization,
// store zips, sideload docs. Run AFTER `pnpm build` (needs dist/).
import { materialize, packageTargets } from "@mythdao/ext-build";
import { readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const manifest = JSON.parse(readFileSync(path.join(root, "dist", "manifest.json"), "utf8"));
const name = String(manifest.name).toLowerCase().replace(/\s+/g, "-");

materialize({
  distDir: path.join(root, "dist"),
  outDir: path.join(root, "artifacts"),
  geckoId: `${name}@gkgo`,
});
const zips = packageTargets({
  outDir: path.join(root, "artifacts"),
  name,
  version: manifest.version,
});
console.log("artifacts:", zips.map((z) => path.basename(z)).join(", "), "+ artifacts/SIDELOADING.md");
