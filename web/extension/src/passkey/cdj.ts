// clientDataJSON per ADR 0006 §7. Built in the background from the sender's origins, never from the page.
import { b64uEncode, utf8 } from "./b64u.ts";

export function buildClientDataJSON(
  type: "webauthn.create" | "webauthn.get",
  challengeB64u: string,
  origin: string,
  topOrigin: string,
): string {
  const cross = topOrigin !== origin;
  const o: Record<string, unknown> = { type, challenge: challengeB64u, origin, crossOrigin: cross };
  if (cross) o.topOrigin = topOrigin;
  return JSON.stringify(o);
}

export async function sha256B64u(text: string): Promise<string> {
  return b64uEncode(new Uint8Array(await crypto.subtle.digest("SHA-256", utf8(text) as BufferSource)));
}
export const cdjB64u = (json: string): string => b64uEncode(utf8(json));

/** https, or http://localhost. */
export function secureOrigin(origin: string): boolean {
  try {
    const u = new URL(origin);
    return u.protocol === "https:" || (u.protocol === "http:" && u.hostname === "localhost");
  } catch {
    return false;
  }
}
