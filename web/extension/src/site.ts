// A cheap "same site" guess for UI decisions only (show the field icon in a frame, accept a save offer from one).
// It is NOT the security check: the app compares registrable domains with the real public suffix list before any
// fill (ADR 0006 §4). A wrong guess only shows an icon whose fill the app then refuses.

/** Common multi-part public suffixes; anything else counts the last label as the suffix. */
const MULTI = new Set([
  "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au", "co.nz", "co.jp", "ne.jp", "or.jp",
  "com.br", "com.mx", "com.ar", "com.tr", "com.cn", "com.hk", "com.tw", "com.sg", "co.in", "co.za", "co.kr",
  "com.sa", "com.eg", "com.jo", "github.io", "herokuapp.com", "vercel.app", "netlify.app", "pages.dev",
  "web.app", "firebaseapp.com", "azurewebsites.net", "cloudfront.net", "blogspot.com", "appspot.com",
]);

export function siteOf(host: string): string | null {
  const h = host.toLowerCase().replace(/\.$/, "");
  if (!h.includes(".") || /^[\d.]+$/.test(h) || h.includes(":")) return null;
  const labels = h.split(".");
  const n = MULTI.has(labels.slice(-3).join(".")) ? 4 : MULTI.has(labels.slice(-2).join(".")) ? 3 : 2;
  return labels.length >= n ? labels.slice(-n).join(".") : null;
}

/** Same scheme and (by the guess above) the same site. */
export function sameSite(a: string, b: string): boolean {
  if (a === b) return true;
  try {
    const x = new URL(a);
    const y = new URL(b);
    if (x.protocol !== y.protocol) return false;
    const s = siteOf(x.hostname);
    return s !== null && s === siteOf(y.hostname);
  } catch {
    return false;
  }
}
