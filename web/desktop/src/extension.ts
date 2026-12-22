// Settings > Browser words for a paired extension (ADR 0013 Phase 5b), the same as the Mac's
// `PairedBrowserCopy`. Plain functions, so the rule can be tested without a UI.
import type { ExtDevice } from "./api.ts";

/** Shown when the app refused an old (v1) handshake from this extension, until it connects with v2. */
export const UPDATE_EXTENSION_NOTE = "Update the Keylet extension in this browser.";

/** The paired browser's row help: the update note in the warning colour, or when it connected and was last used. */
export function pairedDetail(
  d: Pick<ExtDevice, "pairedAt" | "lastSeen" | "needsUpdate">,
  seen: (ms: number | null) => string,
): { detail: string; warn: boolean } {
  if (d.needsUpdate) return { detail: UPDATE_EXTENSION_NOTE, warn: true };
  return { detail: `Connected ${seen(d.pairedAt)}. Last used ${seen(d.lastSeen)}.`, warn: false };
}
