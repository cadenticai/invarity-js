# packages/shared

Code the browser SDK and the server package share: the wire format between the browser and
Reguard (`index.ts`), the data-collection choices (`collect.ts`), how a request is described
without its values (`exchange.ts`), site keys (`keys.ts`), tool fingerprints (`tools.ts`) and
signed verdicts (`verdict.ts`, WebCrypto only).

It is bundled into `@re-detect/sdk` and `@re-detect/node` at build time and is not published on its
own.
