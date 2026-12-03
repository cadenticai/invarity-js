// Builds reguard for publishing, for both module systems:
//   dist/*.js        ESM (Node 20+), shared code split into dist/chunks
//   dist/cjs/*.cjs   CommonJS (require), one bundle per entry point
//   dist/types       declarations for import (.d.ts); dist/types-cjs for require (.d.cts)
// The internal @re-detect/shared code and types are bundled in, so it is never published.
import { execFileSync } from "node:child_process";
import { cpSync, mkdirSync, readdirSync, readFileSync, renameSync, rmSync, statSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { build } from "esbuild";

const ENTRIES = ["index", "next", "fetch", "fastify", "testing"];
rmSync("dist", { recursive: true, force: true });
const common = { bundle: true, platform: "node", target: "node20", legalComments: "none", logLevel: "warning" };
await build({ ...common, entryPoints: ENTRIES.map((e) => `src/${e}.ts`), outdir: "dist", splitting: true, format: "esm", chunkNames: "chunks/[name]-[hash]" });
await build({ ...common, entryPoints: ENTRIES.map((e) => `src/${e}.ts`), outdir: "dist/cjs", format: "cjs", outExtension: { ".js": ".cjs" } });

const tsc = join("..", "..", "node_modules", ".bin", "tsc");
execFileSync(tsc, ["-p", "tsconfig.build.json"], { stdio: "inherit" });
const walk = (dir) => readdirSync(dir).flatMap((n) => (statSync(join(dir, n)).isDirectory() ? walk(join(dir, n)) : [join(dir, n)]));
// The node declarations import "@re-detect/shared"; point them at the copy shipped in dist/types.
for (const p of walk(join("dist", "types", "node", "src")).filter((n) => n.endsWith(".d.ts")))
  writeFileSync(p, readFileSync(p, "utf8").replaceAll('"@re-detect/shared"', '"../../shared/src/index.js"'));
// CommonJS declarations: the same files as .d.cts, with relative imports pointing at .cjs.
cpSync(join("dist", "types"), join("dist", "types-cjs"), { recursive: true });
for (const p of walk(join("dist", "types-cjs")).filter((n) => n.endsWith(".d.ts"))) {
  writeFileSync(p, readFileSync(p, "utf8").replace(/(from\s+["'])(\.{1,2}\/[^"']+)\.js(["'])/g, "$1$2.cjs$3").replace(/(import\(["'])(\.{1,2}\/[^"']+)\.js(["']\))/g, "$1$2.cjs$3"));
  renameSync(p, p.replace(/\.d\.ts$/, ".d.cts"));
}
mkdirSync("dist/cjs", { recursive: true });
console.log(`reguard: ${ENTRIES.map((e) => `${e} (esm + cjs)`).join(", ")} + types`);
