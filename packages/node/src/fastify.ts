/**
 * reguard/fastify: Reguard as a Fastify plugin (Fastify 4 and 5). Everything reguard() does: /_s/*
 * served first-party, the tag added to HTML pages, `request.reguard`, blocking and summaries.
 *
 *   import Fastify from "fastify";
 *   import reguard from "reguard/fastify";
 *
 *   const app = Fastify();
 *   await app.register(reguard, { block: { dryRun: true } });   // at the root: it covers the whole app
 *   app.get("/api/items", async (request) => (request.reguard?.flagged() ? [] : items));
 *
 * No dependency on fastify itself: the plugin is marked like fastify-plugin does, so registered at
 * the root its hooks and request decorations apply app-wide (inside a prefixed scope, only there).
 * Visitor addresses are read as reguard() reads them (your proxies, CloudFront, Cloudflare, the
 * host's header); set `clientIp` for anything else. Fastify's `trustProxy: true` would hand over the
 * client's own X-Forwarded-For entry, so it isn't used.
 */
import type { IncomingMessage, ServerResponse } from "node:http";
// Types only (fastify isn't a dependency): lets the declaration below add Reguard's fields to Fastify's request.
import type {} from "fastify";
import type { Decision, Verdict } from "./core.js";
import { reguard, type ReguardOptions, type ReguardRequest } from "./index.js";

export type { Decision, Verdict } from "./core.js";
export { ReguardConfigError } from "./config.js";

interface FastifyRequestLike {
  raw: IncomingMessage;
  ip?: string;
  reguard?: Verdict | null;
  reguardDecision?: Decision | null;
}
interface FastifyReplyLike {
  raw: ServerResponse;
  hijack(): unknown;
}
interface FastifyLike {
  addHook(name: "onRequest", hook: (request: FastifyRequestLike, reply: FastifyReplyLike, done: (err?: Error) => void) => void): unknown;
  addHook(name: "onClose", hook: (instance: unknown, done: () => void) => void): unknown;
  decorateRequest?(name: string, value: unknown): unknown;
  hasRequestDecorator?(name: string): boolean;
}

function plugin(fastify: FastifyLike, options: ReguardOptions, done: (err?: Error) => void): void {
  let mw: ReturnType<typeof reguard>;
  try {
    mw = reguard(options);
  } catch (e) {
    done(e as Error);
    return;
  }
  for (const name of ["reguard", "reguardDecision"]) if (!fastify.hasRequestDecorator?.(name)) fastify.decorateRequest?.(name, null);
  fastify.addHook("onRequest", (request, reply, next) => {
    const raw = request.raw as ReguardRequest;
    let passed = false;
    // When Reguard answers itself (/_s/*, a block, a denied source map), Fastify must not answer too.
    // Never restored afterwards: reguard() wraps writeHead too (to add the tag), on top of this.
    const res = reply.raw;
    const writeHead = res.writeHead;
    res.writeHead = function (this: ServerResponse, ...args: Parameters<ServerResponse["writeHead"]>) {
      if (!passed) {
        passed = true;
        reply.hijack();
      }
      return writeHead.apply(this, args);
    } as ServerResponse["writeHead"];
    mw(raw, res, () => {
      passed = true;
      request.reguard = raw.reguard ?? null;
      request.reguardDecision = raw.reguardDecision ?? null;
      next();
    });
  });
  fastify.addHook("onClose", (_instance, closed) => {
    void mw.close().finally(closed);
  });
  done();
}

// Like fastify-plugin: no encapsulation (decorations reach every route), and a readable name.
(plugin as unknown as Record<symbol, unknown>)[Symbol.for("skip-override")] = true;
(plugin as unknown as Record<symbol, unknown>)[Symbol.for("fastify.display-name")] = "reguard";

export const reguardFastify = plugin;
export default plugin;

declare module "fastify" {
  interface FastifyRequest {
    /** The visitor's verified verdict (null: none). Set by reguard/fastify. */
    reguard: Verdict | null;
    /** In a dry run, what Reguard would have done for this request (null: nothing). */
    reguardDecision: Decision | null;
  }
}
