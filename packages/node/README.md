# @re-detect/node

Reguard for your server. Reguard spots tools that take your web app apart or copy it (REA, AI
browser agents, crawlers, scanners, site copiers, source-map downloaders) and tells your server,
so you can slow them down. Normal visitors see nothing.

```bash
npm install @re-detect/node
```

Put your site key in the server's environment as `REGUARD_KEY` (it looks like
`rgk.your-site.v1.…`; copy it from https://reguard.site/app/). Then:

```js
import reguard from "@re-detect/node";

app.use(reguard()); // Express, Connect, or anything that takes Connect-style middleware
```

`reguard()` serves `/_s/*` from your own domain, adds the Reguard script tag to your HTML pages,
puts each visitor's verdict on `req.reguard`, and sends Reguard short request summaries: hashes and
shapes, never values. Addresses are sent only as a keyed hash. With no `REGUARD_KEY` it does nothing,
so local development keeps working.

Choose what Reguard receives (the tag carries the same choices to the browser):

```js
app.use(reguard({
  collect: {
    pages: "masked",      // or "hashed" (keyed hashes only) or "off" (only the kind of request)
    addresses: "hashed",  // or "off": nothing about visitors' addresses
    behavior: true,       // false: no click, key or scroll timings from the browser
    requests: true,       // false: no request summaries
    skip: ["/account/*"], // pages Reguard never runs on or reports
  },
}));
```

Each setting and what it costs in detection: https://reguard.site/docs/#choosing-what-reguard-receives

Turn blocking on when you trust what you see:

```js
app.use(reguard({ block: true })); // confirmed copycats get a 429 "slow down" answer
```

## Next.js

```js
// next.config.mjs
import { withReguard } from "@re-detect/node/next";
export default withReguard({ /* your config */ });
```

```jsx
// app/layout.jsx
import Script from "next/script";
import { reguardScriptProps } from "@re-detect/node/next";

<Script {...reguardScriptProps()} />; // or reguardScriptProps({ collect: { pages: "hashed" } })
```

Full guide, verdicts, blocking and privacy: https://reguard.site/docs/

Node.js 20 or newer. ESM only.
