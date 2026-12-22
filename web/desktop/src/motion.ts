// Motion rules shared by the micro-interactions (round 8, #21; DESIGN.md "Motion").
//   - Reduce Motion (the OS setting) means no movement and no morph: the change is instant.
//   - Anything a key press caused is instant too ("The Silent Keyboard Rule"): CSS reads
//     `html[data-input="key"]` (see app.css), scripts read `still()`.

/** How long a copy confirmation ("Copied", the check icon) stays before it flips back. */
export const COPY_FLASH_MS = 1500;

/** The last input was a key press (set by `trackInput`). */
export function byKeyboard(): boolean {
  return typeof document !== "undefined" && document.documentElement.dataset.input === "key";
}

/** True when a change should not animate: Reduce Motion, or the person is working by keyboard. */
export function still(): boolean {
  if (byKeyboard()) return true;
  return typeof matchMedia !== "undefined" && matchMedia("(prefers-reduced-motion: reduce)").matches;
}

/** `ms`, or 0 when the change should be instant (for Svelte transitions and animations). */
export function dur(ms: number): number {
  return still() ? 0 : ms;
}

/** Marks `<html data-input="key|pointer">` from the last input, so CSS can silence keyboard changes. */
export function trackInput(): void {
  const root = document.documentElement;
  const set = (v: "key" | "pointer") => {
    if (root.dataset.input !== v) root.dataset.input = v;
  };
  // Capture, so the mark is in place before the click or change a key press causes.
  addEventListener("keydown", (e) => {
    // A modifier alone (Ctrl, Shift) is not a command.
    if (e.key !== "Control" && e.key !== "Shift" && e.key !== "Alt" && e.key !== "Meta") set("key");
  }, true);
  addEventListener("pointerdown", () => set("pointer"), true);
  // Chromium also fires a mousemove when the layout changes under a resting pointer: only a real move counts.
  let lx = -1;
  let ly = -1;
  addEventListener("mousemove", (e) => {
    if (e.screenX === lx && e.screenY === ly) return;
    lx = e.screenX;
    ly = e.screenY;
    set("pointer");
  }, { capture: true, passive: true });
}
