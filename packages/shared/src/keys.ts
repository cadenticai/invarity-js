/**
 * Customer site keys: `rgk.<siteId>.v<version>.<secret>`. One value to configure (REGUARD_KEY):
 * the site id and key version are readable from it, the secret part is what verifies verdicts and
 * authenticates request summaries. Bare secrets (the format before v0.4) still parse, without a site.
 */
export interface ParsedSiteKey {
  site?: string;
  version?: number;
  secret: string;
}

export const SITE_KEY_PREFIX = "rgk";

export function formatSiteKey(site: string, version: number, secret: string): string {
  return `${SITE_KEY_PREFIX}.${site}.v${version}.${secret}`;
}

export function parseSiteKey(key: string | null | undefined): ParsedSiteKey | null {
  const k = (key ?? "").trim();
  if (!k) return null;
  if (!k.startsWith(`${SITE_KEY_PREFIX}.`)) return /^[\w-]+$/.test(k) ? { secret: k } : null;
  const parts = k.split(".");
  if (parts.length < 4) return null;
  const secret = parts[parts.length - 1]!;
  const version = /^v(\d+)$/.exec(parts[parts.length - 2]!);
  const site = parts.slice(1, -2).join(".");
  if (!version || !site || !/^[\w-]+$/.test(secret)) return null;
  return { site, version: Number(version[1]), secret };
}
