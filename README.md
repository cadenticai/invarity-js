# Reguard for JavaScript

Reguard catches AI agents and tools that reverse engineer or copy your web app (REA, AI browser
agents, crawlers, scanners, site copiers, source-map downloaders) and tells your server, so you can
slow them down. Normal visitors see nothing.

This repository is the code that runs on your users' devices and inside your servers: the browser
SDK and the server package. It is MIT licensed.

## Packages

| Package | What it is |
|---|---|
| [`@re-detect/node`](packages/node) | The server package. `app.use(reguard())` serves Reguard's script from your own domain, adds the tag to your pages, verifies each visitor's signed verdict (`req.reguard`), can block flagged visitors, and sends Reguard request summaries: keyed hashes and shapes, never values. Next.js helpers in `@re-detect/node/next`. |
| [`@re-detect/sdk`](packages/sdk) | The browser SDK. It records how a page is being driven (automation and inspection traces, timings, event counts), never what anyone types, and reports to Reguard. Most sites never install it: the server package or a script tag loads it. |
| [`packages/shared`](packages/shared) | Code both use: the wire format, the data-collection choices, request descriptions and signed verdicts. Bundled into the other two, not published on its own. |

## Install

```bash
npm install @re-detect/node
```

```js
import reguard from "@re-detect/node";

app.use(reguard()); // reads REGUARD_KEY from the environment
```

No server of your own? One tag in your pages' `<head>`:

```html
<script async src="https://api.reguard.site/_s/sdk.js" data-site="YOUR_SITE_ID"></script>
```

Get a site key at https://reguard.site/app/. The full guide (Next.js, verdicts, blocking, and
choosing what Reguard receives) is at https://reguard.site/docs/.

## What is open, and what is hosted

**Open, here:** everything that runs on your users' devices and inside your servers. You can read
exactly what the browser script records, what your server sends to Reguard (and what it never
sends), and build both yourself.

**Hosted, at reguard.site:** the collector, the detection rules and the model. They decide which
combinations of signals add up to a reverse-engineering attempt, and they change without a
release. Code that reads this repository learns what is measured, not how Reguard decides.

The browser script also carries a few references that never run (honeytoken endpoints under
`/_s/`, chunks nothing loads) for tools that mine script text, and Reguard serves the script's
source map with decoy sources. Both are here in plain sight; neither changes anything for visitors.

## Build from source

Node 20 or newer.

```bash
npm ci
npm run typecheck
npm test
npm run build   # packages/sdk/dist and packages/node/dist
npm run size    # the browser script's budget: 16 KB gzipped
```

## Verify the script you serve

Every release of the browser script stays at a pinned address that never changes,
`https://api.reguard.site/_s/sdk/<version>.js`, and is built from this repository with the exact
tool versions in `package-lock.json`. The build is byte-for-byte reproducible, so you can check
that the file your visitors load is this code. From a clone of this repository:

```bash
git checkout v0.6.0             # the release you serve
npm ci
npm run build -w packages/sdk
npm run verify:served -- 0.6.0  # fetches the served file and compares SHA-256
```

Or by hand:

```bash
shasum -a 256 packages/sdk/dist/re-detect.js
curl -s https://api.reguard.site/_s/sdk/0.6.0.js | shasum -a 256
```

The two hashes are the same. `/_s/sdk.js`, on api.reguard.site or on your own domain through
`reguard()`, serves the latest release.

## Contributing and security

See [CONTRIBUTING.md](CONTRIBUTING.md). Please report security problems privately, as described in
[SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE)
