// Builds the SDK: dist/re-detect.js (script tag, starts itself from data-site), dist/trap.js (the
// debugger trap's own script, served under /node_modules/), dist/index.mjs (npm/ESM, starts nothing
// on import), dist/index.d.ts (public types), dist/version.json.
import { copyFileSync, mkdirSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { gzipSync } from "node:zlib";
import { build } from "esbuild";

const pkg = JSON.parse(readFileSync(new URL("./package.json", import.meta.url), "utf8"));
const define = { __RE_DETECT_VERSION__: JSON.stringify(pkg.version) };
// The `debugger` statement in src/trap.ts is load-bearing (probe A3): never let the bundler drop it.
const common = { bundle: true, target: "es2020", minify: true, legalComments: "none", define, logLevel: "warning" };
// Start clean, so stale files from older builds never ship in the npm package.
rmSync("dist", { recursive: true, force: true });
mkdirSync("dist", { recursive: true });
// The script tag build advertises a source map. Reguard's collector serves it with decoy sources
// only: browsers fetch it only with DevTools open, source-map downloaders always.
await build({ ...common, entryPoints: ["src/global.ts"], format: "iife", outfile: "dist/re-detect.js", footer: { js: "//# sourceMappingURL=sdk.js.map" } });
// A developer who stops here (a debugger that doesn't ignore-list, or the moment DevTools attaches)
// reads why; the script holds nothing else.
await build({ ...common, entryPoints: ["src/trap.ts"], format: "iife", outfile: "dist/trap.js", banner: { js: "/* Reguard. Stopped here? Resume (F8): it won't stop again on this page. */" } });
await build({ ...common, entryPoints: ["src/index.ts"], format: "esm", outfile: "dist/index.mjs" });
copyFileSync("index.d.ts", "dist/index.d.ts");
writeFileSync("dist/version.json", JSON.stringify({ version: pkg.version }) + "\n");

const BUDGET_GZ = 16 * 1024;
const js = readFileSync("dist/re-detect.js");
const gz = gzipSync(js).length;
// The trap lives only in dist/trap.js: a `debugger` statement in the main script would stop DevTools.
if (/\bdebugger\b/.test(js.toString())) throw new Error("dist/re-detect.js contains a debugger statement: it belongs in src/trap.ts only");
if (!/\bdebugger\b/.test(readFileSync("dist/trap.js", "utf8"))) throw new Error("the build dropped the debugger trap");
if (!js.includes("/_s/chunks/rg-4f2b9c1e.js") || !js.includes("/_s/v1/admin/export")) throw new Error("the build dropped the static decoys");
if (gz > BUDGET_GZ) throw new Error(`dist/re-detect.js is ${gz} B gzipped, over the ${BUDGET_GZ} B budget`);
console.log(`re-detect ${pkg.version}: dist/re-detect.js ${statSync("dist/re-detect.js").size} B (${gz} B gzip), dist/index.mjs ${statSync("dist/index.mjs").size} B`);
