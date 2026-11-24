// The browser script's size budget. Run after `npm run build`: node scripts/size.mjs
import { readFileSync } from "node:fs";
import { gzipSync } from "node:zlib";

const BUDGET_GZ = 16 * 1024;
let over = false;
for (const file of ["packages/sdk/dist/re-detect.js", "packages/sdk/dist/index.mjs"]) {
  const bytes = readFileSync(file);
  const gz = gzipSync(bytes).length;
  const tooBig = gz > BUDGET_GZ;
  over ||= tooBig;
  console.log(`${file}: ${bytes.length} B, ${gz} B gzipped${tooBig ? `, over the ${BUDGET_GZ} B budget` : ""}`);
}
if (over) process.exit(1);
