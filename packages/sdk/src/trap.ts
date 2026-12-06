// The debugger trap's one statement, in a file of its own: built to dist/trap.js and served at
// `/_s/node_modules/reguard/<version>.js`. Chrome DevTools ignore-lists /node_modules/ by default and
// V8 doesn't stop at a `debugger` statement in a script every attached client ignore-lists, so
// DevTools runs straight through it; a client that turns the Debugger on without ignore lists (and
// doesn't skip pauses) stops here until it lets go. probes/trap.ts loads and ticks it.
(self as unknown as Record<symbol, unknown>)[Symbol.for("reguard.trap")] = (): number => {
  const t0 = performance.now();
  // biome-ignore lint/suspicious/noDebugger: the trap itself
  debugger;
  return performance.now() - t0;
};
