/**
 * Experimental probes under evaluation (opt-in via SdkConfig.experiments). Not used by rules
 * until the verification runs show 0 clean hits and reliable target hits.
 */
import type { Recorder } from "../recorder.js";
import { round } from "../recorder.js";
import { every } from "../util.js";

/**
 * Accessibility-mode transition. Accessibility.getFullAXTree (REA inspect_web_page, MCP
 * snapshots) turns on Blink's accessibility tree for the page, and nothing turns it off when the
 * tool detaches. From then on every DOM mutation also updates the AX tree, so the cost of a fixed
 * mutation + layout workload rises relative to a non-DOM reference op and stays up.
 */
export function startAxMutationProbe(rec: Recorder): void {
  const host = document.createElement("div");
  host.setAttribute("aria-label", "probe");
  // Rendered (so it gets layout and AX objects) but invisible and off-screen.
  host.style.cssText = "position:absolute;left:-10000px;top:0;width:400px;opacity:0;pointer-events:none;";
  (document.body ?? document.documentElement).appendChild(host);
  const REF = JSON.stringify(Array.from({ length: 3000 }, (_, i) => ({ i, s: "x" + i })));
  const mutate = () => {
    const frag = document.createDocumentFragment();
    for (let i = 0; i < 300; i++) {
      const b = document.createElement(i % 2 ? "button" : "span");
      b.textContent = "item " + i;
      if (i % 3 === 0) b.setAttribute("role", "listitem");
      frag.appendChild(b);
    }
    host.appendChild(frag);
    void host.offsetHeight; // force style + layout (+ deferred AX work)
    host.textContent = "";
    void host.offsetHeight;
  };
  const best = (fn: () => void, k: number) => {
    let m = Infinity;
    for (let j = 0; j < k; j++) {
      const t = performance.now();
      fn();
      m = Math.min(m, performance.now() - t);
    }
    return m;
  };
  const series: Array<[number, number, number]> = [];
  rec.setLazy("x.ax_series", () => series.slice(-120));
  every(1000, () => {
    if (document.hidden) return;
    const tm = best(mutate, 3);
    const tr = Math.max(best(() => void JSON.parse(REF), 3), 0.05);
    series.push([round(performance.now() / 1000, 1), round(tm, 2), round(tm / tr, 2)]);
    if (series.length > 600) series.shift();
  });
}
