# @re-detect/sdk

Reguard's browser SDK. It spots reverse-engineering tools (REA and other agent and automation
tools) driving your web pages, and hands your server a signed verdict to act on. It watches first:
nothing is blocked unless your server decides to.

Most sites don't install this package. Pick one:

```js
// Node server: serves /_s/* and adds the tag for you
import reguard from "@re-detect/node";
app.use(reguard());
```

```html
<!-- Any other site: one tag, nothing to route -->
<script async src="https://api.reguard.site/_s/sdk.js" data-site="YOUR_SITE_ID"></script>
```

Or from npm, in your app's entry point:

```js
import { init } from "@re-detect/sdk";
init({ site: "YOUR_SITE_ID" });                                         // /_s on your own domain
init({ site: "YOUR_SITE_ID", prefix: "https://api.reguard.site/_s" });  // or straight to Reguard
```

Choose what Reguard receives with `collect` (or the tag's `data-pages`, `data-addresses`,
`data-behavior` and `data-skip` attributes):

```js
init({ site: "YOUR_SITE_ID", collect: { pages: "hashed", addresses: "off", behavior: false, skip: ["/account/*"] } });
```

Sign up and get your site id at https://reguard.site/app/. The full guide (Next.js, what it
catches and doesn't, privacy, every option) is at https://reguard.site/docs/.
