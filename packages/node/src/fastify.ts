/**
 * reguard/fastify: Reguard as a Fastify plugin (Fastify 4 and 5). Everything reguard() does: /_s/*
 * served first-party, the tag added to HTML pages, `request.reguard`, blocking and summaries.
 *
 *   import Fastify from "fastify";
 *   import reguard from "reguard/fastify";
 *
 *   const app = Fastify({ trustProxy: true });   // then Reguard uses Fastify's request.ip
 *   await app.register(reguard, { block: { dryRun: true } });
 *   app.get("/api/items", async (request) => (request.reguard?.flagged() ? [] : items));
 *
 * No dependency on fastify itself: the plugin is marked like fastify-plugin does, so its request
 * decorations apply app-wide.
 */
import type { IncomingMessage, ServerResponse } from "node:http";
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
  initialConfig?: { trustProxy?: unknown };
}

const FASTIFY_IP = new WeakMap<IncomingMessage, string>();

function plugin(fastify: FastifyLike, options: ReguardOptions, done: (err?: Error) => void): void {
  let mw: ReturnType<typeof reguard>;
  try {
    // With Fastify's trustProxy set, request.ip is already the visitor's: use it unless told otherwise.
    const trusted = !!fastify.initialConfig?.trustProxy;
    mw = reguard(
      trusted && options.clientIp === undefined
        ? {
            ...options,
            clientIp: (req) => FASTIFY_IP.get(req as IncomingMessage) ?? null,
          }
        : options,
    );
  } catch (e) {
    done(e as Error);
    return;
  }
  for (const name of ["reguard", "reguardDecision"]) if (!fastify.hasRequestDecorator?.(name)) fastify.decorateRequest?.(name, null);
  fastify.addHook("onRequest", (request, reply, next) => {
    const raw = request.raw as ReguardRequest;
    if (request.ip) FASTIFY_IP.set(raw, request.ip);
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
