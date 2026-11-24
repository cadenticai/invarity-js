// Builds @re-detect/node for publishing: dist/index.js and dist/next.js (ESM, Node 20+), with the
// internal @re-detect/shared code bundled in, and dist/types (declarations, self-contained: the
// shared types ship inside the package instead of pointing at an unpublished one).
import { execFileSync } from "node:child_process";
import { readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { build } from "esbuild";

rmSync("dist", { recursive: true, force: true });
await build({
  entryPoints: ["src/index.ts", "src/next.ts"],
  outdir: "dist",
  bundle: true,
  splitting: true, // one copy of the shared core when an app imports both entry points
  format: "esm",
  platform: "node",
  target: "node20",
  chunkNames: "chunks/[name]-[hash]",
  legalComments: "none",
  logLevel: "warning",
});

const tsc = join("..", "..", "node_modules", ".bin", "tsc");
execFileSync(tsc, ["-p", "tsconfig.build.json"], { stdio: "inherit" });
// The node declarations import "@re-detect/shared"; point them at the copy shipped in dist/types.
const typesDir = join("dist", "types", "node", "src");
for (const f of readdirSync(typesDir).filter((n) => n.endsWith(".d.ts"))) {
  const p = join(typesDir, f);
  writeFileSync(p, readFileSync(p, "utf8").replaceAll('"@re-detect/shared"', '"../../shared/src/index.js"'));
}
const js = readdirSync("dist").filter((n) => n.endsWith(".js"));
console.log(`@re-detect/node: dist/${js.join(", dist/")} + dist/types`);
