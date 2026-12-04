# reguard

Reguard for your server. Reguard spots tools that take your web app apart or copy it (REA, AI
browser agents, crawlers, scanners, site copiers, source-map downloaders) and tells your server,
so you can slow them down. Normal visitors see nothing.

```bash
npm install reguard
```

Put your site key in the server's environment as `REGUARD_KEY` (it looks like
`rgk.your-site.v1.…`; copy it from https://reguard.site/app/). Then:

```js
import reguard from "reguard";        // or: const { reguard } = require("reguard");

app.use(reguard());                    // Express, Connect, NestJS on Express
```

`reguard()` serves `/_s/*` from your own domain, adds the Reguard script tag to your HTML pages
(after `compression()`, so it sees the page first), puts each visitor's verdict on `req.reguard`, and
sends Reguard short request summaries: hashes and shapes, never values. With no `REGUARD_KEY` it
passes everything through, so local development keeps working. A mistake in the options throws a
`ReguardConfigError` at startup, naming the option.

## Read the verdict

```js
app.get("/api/export", (req, res) => {
  if (req.reguard?.flagged({ minStage: "alert" })) return res.status(429).end();
  // …
});
```

`req.reguard` is the visitor's verified verdict (or `null`): its `claims`, where they came from
(`source`: the browser, your server's summaries, or both), `flagged({ labels, minStage })`, and
`visitor`, Reguard's id for the visitor across its page loads. It's signed, so trust it over any
cookie: store it with your user's session, look it up, or match it to webhook events.

## Visitors and webhooks

```js
import { reguardApi, verifyWebhook } from "reguard";

const v = await reguardApi().visitor(req.reguard.visitor);   // REGUARD_KEY from the environment
if (v.caught) { /* v.labels, v.stage, v.catches, v.returns */ }

app.post("/hooks/reguard", express.raw({ type: "application/json" }), async (req, res) => {
  const event = await verifyWebhook(req.body, req.headers["reguard-signature"]);  // REGUARD_WEBHOOK_SECRET
  // event.type: "visitor.caught", "visitor.escalated", "visitor.returned" or "ping"
  res.sendStatus(204);
});
```

Add webhook URLs under Settings, Notifications. Prefer polling? `reguardApi().events({ after })`
returns the same events, oldest first, with a cursor.

## Block: dry run first

```js
app.use(reguard({ block: { dryRun: true } }));    // decide and report, never answer for your app
app.use(reguard({ block: true }));                // then answer flagged visitors with 429
app.use(reguard({
  block: {
    minStage: "alert",                            // only rules past their trial
    allow: ["/webhooks/*", "/healthz"],           // never blocked, paced or required
    respond: (req, res, decision) => res.status(403).json({ blocked: decision.reason }),
    onBlock: (decision) => metrics.increment(`reguard.${decision.reason}`),
  },
}));
```

Dry-run decisions are on `req.reguardDecision` and in the dashboard as "would have blocked".

## Other servers

- **Fastify:** `import reguard from "reguard/fastify"` then `await app.register(reguard, { block: true })`;
  reads `request.ip` when `trustProxy` is set, and sets `request.reguard`.
- **Next.js:** `withReguard()` in `next.config`, `<Script {...reguardScriptProps()} />`, and
  `reguardMiddleware({ block: true })` in `middleware.ts` (or `proxy.ts`), from `reguard/next`.
- **Hono, Remix, SvelteKit, Astro, Bun, Deno, Workers:** `reguardFetch()` from `reguard/fetch`, then
  `export default { fetch: rg.wrap(app.fetch) }`.

## Test your app

```js
import { testKey, verdictCookie, claim } from "reguard/testing";

const key = testKey("shop");            // reguard({ key }) in your test app
const cookie = await verdictCookie(key, { claims: [claim("unauthorized_extraction")] });
await request(app).get("/api/items").set("cookie", cookie).expect(429);
```

`signWebhook(secret, body)` signs a made-up delivery for testing your webhook handler.

## More

- Choose what Reguard receives with `collect` (pages, addresses, behavior, requests, skip).
- Get the visitor's address right behind your proxies with `clientIp` (auto-detected on common
  hosts).
- Share verdicts with sibling hosts using `cookieDomain`.
- Rotate keys without downtime using `previousKey`.
- Check health with `status()`.
- Render the tag yourself with `scriptTag({ nonce })`.

Full guide: https://reguard.site/docs/. Node.js 20 or newer, ESM and CommonJS. Source:
https://github.com/cadenticai/reguard-js (MIT).
