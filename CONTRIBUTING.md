# Contributing

Thanks for helping. Bug reports, fixes, tests and documentation are all welcome.

## Set up

Node 20 or newer.

```bash
npm ci
npm run typecheck
npm test
npm run build
npm run size
```

`packages/sdk` is the browser script, `packages/node` the server package (with the Next.js helpers
in `src/next.ts`), and `packages/shared` the code both use. Tests live next to each package in
`test/` and run with Vitest.

## Ground rules for changes

These keep Reguard safe to put on someone else's website:

- **Never record what people type.** The browser script may count events and measure timings; it
  must never read key values, field contents or page text.
- **Never break the host page.** Every probe runs isolated (`safe()`), errors are swallowed, and
  `init()` never throws. Nothing may change what a visitor sees.
- **Stay small and idle.** Probes run when the main thread is idle. The browser script has a
  budget of 16 KB gzipped (`npm run size`); CI fails above it.
- **Values stay on the customer's server.** Anything the server package sends is a keyed hash, a
  coarse shape or a count. Add to that list only with a reason in the pull request.
- **Respect the site's choices.** New data must honor `collect` (`pages`, `addresses`, `behavior`,
  `requests`, `skip`) and be documented with what turning it off costs.
- **The wire format only grows.** Probe and signal ids are stable strings; add new ids instead of
  renaming old ones.
- **Explain the mechanism.** A new probe needs a comment saying what it measures and why a tool
  produces it while a person does not.

Detection rules and the model are not in this repository. If you have found a signal a tool
leaves, open an issue describing it; if it shows a way to slip past Reguard, report it privately
(see [SECURITY.md](SECURITY.md)).

## Pull requests

- Keep each pull request to one change, with tests.
- Run `npm run typecheck`, `npm test`, `npm run build` and `npm run size` before you push.
- If you change a public type, update `packages/sdk/index.d.ts` too: `src/types-check.ts` fails the
  typecheck when the two drift.

By contributing you agree that your contribution is licensed under the [MIT License](LICENSE).
