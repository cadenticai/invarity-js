# Reguard for JavaScript

> **Reguard is now Invarity.** This repository holds the JavaScript source through 0.10.1, when the npm package was still called `reguard`. Current releases are published on npm as [`invarity`](https://www.npmjs.com/package/invarity); docs at https://invarity.io/docs/.

Reguard catches AI agents and tools that reverse engineer or copy your web app (REA, AI browser
agents, crawlers, scanners, site copiers, source-map downloaders) and tells your server, so you can
slow them down. Normal visitors see nothing.

This repository is the code that runs on your users' devices and inside your servers: the browser
SDK and the middleware for your server. It is MIT licensed.

## Packages

| Package | What it is |
|---|---|
| [`reguard`](packages/node) | Middleware for your server (Node.js; Next.js helpers in `reguard/next`). `app.use(reguard())` serves Reguard's script from your own domain, adds the tag to your pages, verifies each visitor's signed verdict (`req.reguard`), can block flagged visitors, and sends Reguard request summaries: keyed hashes and shapes, never values. |
| [Browser SDK](packages/sdk) | The browser SDK. It records how a page is being driven (automation and inspection traces, timings, event counts), never what anyone types, and reports to Reguard. Most sites never install it: the middleware or a script tag loads it. |
| [`packages/shared`](packages/shared) | Code both use: the wire format, the data-collection choices, request descriptions and signed verdicts. Bundled into the other two, not published on its own. |

## Install

```bash
npm install reguard
```

```js
import reguard from "reguard";            // or: const { reguard } = require("reguard")

app.use(reguard({ block: { dryRun: true } })); // reads REGUARD_KEY; dry run first, then block: true
```

Next.js helpers are in `reguard/next`, Hono/Bun/Deno/Workers in `reguard/fetch`, Fastify in
`reguard/fastify`, and test helpers (`verdictCookie`) in `reguard/testing`. Python and Go have
their own packages: `pip install reguard`, `go get reguard.site/reguard`.

No server of your own? One tag in your pages' `<head>`:

```html
<script async src="https://api.reguard.site/_s/sdk.js" data-site="YOUR_SITE_ID"></script>
```

Get a site key at https://reguard.site/app/. The full guide (Next.js, verdicts, blocking, alerts
and webhooks, the Visitors API, and choosing what Reguard receives) is at https://reguard.site/docs/.

## What is open, and what is hosted

**Open, here:** everything that runs on your users' devices and inside your servers. You can read
exactly what the browser script records, what your server sends to Reguard (and what it never
sends), and build both yourself.

**Hosted, at reguard.site:** the collector and the detection rules. They decide which
combinations of signals add up to a reverse-engineering attempt, and they change without a
release. Code that reads this repository learns what is measured, not how Reguard decides.

The browser script also carries a few decoys for tools that mine script text instead of running
it. They never run, and they change nothing for visitors.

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
git checkout script-v0.9.5      # the latest browser script release (0.9.5)
npm ci
npm run build -w packages/sdk
npm run verify:served -- 0.9.5  # fetches the served files and compares SHA-256
```

Or by hand:

```bash
shasum -a 256 packages/sdk/dist/re-detect.js packages/sdk/dist/trap.js
curl -s https://api.reguard.site/_s/sdk/0.9.5.js | shasum -a 256
curl -s https://api.reguard.site/_s/node_modules/reguard/0.9.5.js | shasum -a 256
```

Each pair of hashes is the same. `/_s/sdk.js`, on api.reguard.site or on your own domain through
`reguard()`, serves the latest release.

## Contributing and security

See [CONTRIBUTING.md](CONTRIBUTING.md). Please report security problems privately, as described in
[SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE)
