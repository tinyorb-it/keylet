<script lang="ts" module>
  /** The main window has no system title bar on Windows (see `shell.rs`), so it draws one. */
  export const customTitleBar = typeof navigator !== "undefined" && /Windows/.test(navigator.userAgent);

  import { getCurrentWindow as currentWindow } from "@tauri-apps/api/window";

  /**
   * Makes an element the window's title bar: press and drag moves the window, a double click
   * maximizes or restores it. Controls inside (buttons, fields, links, tabs) keep working.
   *
   * The move loop starts only once the pointer has moved a few pixels with the button down.
   * Starting it on the press (as `data-tauri-drag-region` does) breaks the double click on
   * Windows: the second press lands while the first move loop is pending, and after maximize and
   * restore the window can no longer be dragged at all.
   */
  export function dragRegion(node: HTMLElement) {
    if (!customTitleBar) return;
    let lastUp = 0;
    let lx = 0;
    let ly = 0;
    let stop: (() => void) | null = null;
    const onDown = (e: MouseEvent) => {
      if (e.button !== 0) return;
      if ((e.target as Element | null)?.closest("button, input, select, textarea, a, [role=tab]")) return;
      e.preventDefault();
      stop?.();
      const now = performance.now();
      if (now - lastUp < 500 && Math.abs(e.screenX - lx) < 6 && Math.abs(e.screenY - ly) < 6) {
        lastUp = 0;
        currentWindow().toggleMaximize().catch((err) => console.error("keylet: maximize", err));
        return;
      }
      const sx = e.screenX;
      const sy = e.screenY;
      const onMove = (m: MouseEvent) => {
        if (!(m.buttons & 1)) return void stop?.();
        if (Math.abs(m.screenX - sx) < 4 && Math.abs(m.screenY - sy) < 4) return;
        stop?.();
        currentWindow().startDragging().catch((err) => console.error("keylet: drag", err));
      };
      const onUp = (u: MouseEvent) => {
        stop?.();
        lastUp = performance.now();
        lx = u.screenX;
        ly = u.screenY;
      };
      window.addEventListener("mousemove", onMove);
      window.addEventListener("mouseup", onUp);
      stop = () => {
        window.removeEventListener("mousemove", onMove);
        window.removeEventListener("mouseup", onUp);
        stop = null;
      };
    };
    node.addEventListener("mousedown", onDown);
    return {
      destroy: () => {
        stop?.();
        node.removeEventListener("mousedown", onDown);
      },
    };
  }
</script>

<script lang="ts">
  // Minimize, maximize/restore and close, drawn like Windows' own caption buttons and pinned to
  // the window's top-right corner above everything (sheets and dialogs included). They are not in
  // the Tab order, as on Windows; Alt+F4 and Win+arrow keys still work.
  import { onMount } from "svelte";
  import { getCurrentWindow } from "@tauri-apps/api/window";

  let maximized = $state(false);
  const win = customTitleBar ? getCurrentWindow() : null;

  async function sync() {
    try {
      maximized = (await win?.isMaximized()) ?? false;
    } catch {
      /* not a Tauri window (tests) */
    }
  }
  onMount(() => {
    if (!win) return;
    void sync();
    const off = win.onResized(() => void sync());
    return () => void off.then((f) => f());
  });
</script>

{#if customTitleBar}
  <div class="caption" role="group" aria-label="Window">
    <button class="cap-btn" tabindex="-1" aria-label="Minimize" title="Minimize" onclick={() => void win?.minimize()}>
      <svg viewBox="0 0 10 10" aria-hidden="true"><path d="M0 5h10" /></svg>
    </button>
    <button class="cap-btn" tabindex="-1" aria-label={maximized ? "Restore" : "Maximize"} title={maximized ? "Restore" : "Maximize"} onclick={() => void win?.toggleMaximize()}>
      {#if maximized}
        <svg viewBox="0 0 10 10" aria-hidden="true"><path d="M2.5 2.5V.5h7v7h-2" /><rect x=".5" y="2.5" width="7" height="7" /></svg>
      {:else}
        <svg viewBox="0 0 10 10" aria-hidden="true"><rect x=".5" y=".5" width="9" height="9" /></svg>
      {/if}
    </button>
    <button class="cap-btn cap-close" tabindex="-1" aria-label="Close" title="Close" onclick={() => void win?.close()}>
      <svg viewBox="0 0 10 10" aria-hidden="true"><path d="m.5.5 9 9M9.5.5l-9 9" /></svg>
    </button>
  </div>
{/if}
