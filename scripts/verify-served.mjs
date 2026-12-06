// Check that a served, pinned browser script is a byte-for-byte build of this checkout:
//   npm run build -w packages/sdk
//   node scripts/verify-served.mjs [version]   (default: packages/sdk/package.json's version)
// Check out the release tag for that version first (git checkout v<version>).
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";

const pkg = JSON.parse(readFileSync("packages/sdk/package.json", "utf8"));
const version = process.argv[2] ?? pkg.version;
if (!/^\d+\.\d+\.\d+$/.test(version)) {
  console.error(`Not a version: ${version}`);
  process.exit(2);
}
if (version !== pkg.version) {
  console.error(`This checkout builds ${pkg.version}. Run: git checkout v${version}, then build again.`);
  process.exit(2);
}
const built = JSON.parse(readFileSync("packages/sdk/dist/version.json", "utf8")).version;
if (built !== version) {
  console.error(`packages/sdk/dist was built from ${built}. Run: npm run build -w packages/sdk`);
  process.exit(2);
}
const sha = (b) => createHash("sha256").update(b).digest("hex");
// The script, and from 0.9.5 its debugger trap (one statement, served under /node_modules/).
const files = [["packages/sdk/dist/re-detect.js", `https://api.reguard.site/_s/sdk/${version}.js`]];
const [maj, min, pat] = version.split(".").map(Number);
if (maj > 0 || min > 9 || (min === 9 && pat >= 5)) files.push(["packages/sdk/dist/trap.js", `https://api.reguard.site/_s/node_modules/reguard/${version}.js`]);
let differ = false;
for (const [path, url] of files) {
  const local = readFileSync(path);
  const res = await fetch(url);
  if (!res.ok) {
    console.error(`${url} answered ${res.status}`);
    process.exit(2);
  }
  const served = Buffer.from(await res.arrayBuffer());
  console.log(`local   ${sha(local)}  ${path}`);
  console.log(`served  ${sha(served)}  ${url}`);
  if (!local.equals(served)) differ = true;
}
if (differ) {
  console.error("They differ.");
  process.exit(1);
}
console.log(files.length > 1 ? "Identical: the served script and its trap are this code." : "Identical: the served script is this code.");
