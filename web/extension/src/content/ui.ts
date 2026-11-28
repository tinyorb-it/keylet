// In-page UI: the field icon, the inline menu frame and the save bar frame.
// Every piece lives in a closed shadow root on a host appended to <html>, so page CSS and script
// can neither restyle nor read it, and nothing here changes the page layout. The frames are
// extension pages (cross-origin to the page): page script can't read or click inside them.

const Z = "2147483647";
const KEY_SVG =
  '<svg viewBox="0 0 20 20" width="20" height="20" aria-hidden="true"><rect width="20" height="20" rx="6" fill="#5B45E0"/>' +
  '<circle cx="8" cy="10" r="3" fill="none" stroke="#fff" stroke-width="1.8"/>' +
  '<path d="M11 10h6M15 10v2.6" stroke="#fff" stroke-width="1.8" stroke-linecap="round" fill="none"/></svg>';

interface Shell {
  host: HTMLElement;
  root: ShadowRoot;
}
/**
 * The origin our iframes' messages carry. With use_dynamic_url the iframe's src uses a per-session random host,
 * but its document (and so `MessageEvent.origin`) is on the extension's real id. `e.source` must also be the
 * exact iframe we made, which is the stronger check.
 */
function extOrigin(): string {
  return `chrome-extension://${chrome.runtime.id}`;
}

function shell(cssText: string, css: string): Shell {
  const host = document.createElement("div");
  host.style.cssText = `all:initial !important;position:fixed !important;z-index:${Z} !important;${cssText}`;
  const root = host.attachShadow({ mode: "closed" });
  const style = document.createElement("style");
  style.textContent = css;
  root.append(style);
  document.documentElement.append(host);
  return { host, root };
}

interface FrameMsg {
  keylet: 1;
  type: "close" | "size";
  h?: number;
}
function parseFrameMsg(data: unknown): FrameMsg | null {
  if (!data || typeof data !== "object") return null;
  const d = data as Record<string, unknown>;
  if (d.keylet !== 1 || (d.type !== "close" && d.type !== "size")) return null;
  return { keylet: 1, type: d.type, h: typeof d.h === "number" && d.h > 0 && d.h < 600 ? Math.ceil(d.h) : undefined };
}

export interface Ui {
  syncIcons(targets: HTMLInputElement[], onClick: (field: HTMLInputElement) => void): void;
  openMenu(field: HTMLInputElement, token: string): void;
  closeMenu(): void;
  showSavebar(token: string): void;
  showPasskey(token: string): void;
  closePasskey(token?: string): void;
}

export function createUi(): Ui {
  const frameUrl = (page: string, token: string): string => chrome.runtime.getURL(page) + "?t=" + encodeURIComponent(token);

  // ---------------------------------------------------------------- field icons
  interface Icon {
    host: HTMLElement;
    onClick: (f: HTMLInputElement) => void;
  }
  const icons = new Map<HTMLInputElement, Icon>();
  let raf = 0;
  let poll = 0;

  /**
   * The box the user sees as the field. Some sites (Yahoo) draw the border on a wrapper around a short bare
   * input; then the icon belongs inside the wrapper's right edge. Only a close wrapper holding no other field counts.
   */
  const visualRect = (field: HTMLInputElement): DOMRect => {
    const r = field.getBoundingClientRect();
    if (r.height >= 26) return r;
    let el = field.parentElement;
    for (let i = 0; el && i < 3; el = el.parentElement, i++) {
      const w = el.getBoundingClientRect();
      if (w.height < r.height || w.height > 64 || w.width > r.width + 160 || w.width < r.width) break;
      const others = [...el.querySelectorAll("input, textarea, select")].filter((x) => x !== field && (x as HTMLInputElement).type !== "hidden");
      if (others.length) break;
      if (w.height >= 26) return w;
    }
    return r;
  };

  const place = (field: HTMLInputElement, icon: Icon): void => {
    const r = visualRect(field);
    const vw = document.documentElement.clientWidth;
    const vh = document.documentElement.clientHeight;
    const size = Math.min(20, Math.floor(r.height) - 6);
    const ok = field.isConnected && r.width >= 110 && size >= 14 && r.bottom > 0 && r.top < vh && r.right > 0 && r.left < vw;
    if (!ok) {
      icon.host.style.setProperty("display", "none", "important");
      return;
    }
    icon.host.style.cssText = `all:initial !important;position:fixed !important;z-index:${Z} !important;display:block !important;` +
      `left:${Math.round(r.right - size - 6)}px !important;top:${Math.round(r.top + (r.height - size) / 2)}px !important;` +
      `width:${size}px !important;height:${size}px !important;`;
  };
  const reposition = (): void => {
    raf = 0;
    for (const [f, i] of icons) place(f, i);
  };
  const schedule = (): void => {
    if (!raf) raf = requestAnimationFrame(reposition);
  };
  addEventListener("scroll", schedule, { capture: true, passive: true });
  addEventListener("resize", schedule, { passive: true });

  const makeIcon = (field: HTMLInputElement, onClick: (f: HTMLInputElement) => void): Icon => {
    const { host, root } = shell("display:none !important;", "button{all:unset;display:block;width:100%;height:100%;cursor:pointer;border-radius:6px}button:focus-visible{outline:2px solid #5B45E0;outline-offset:1px}svg{display:block;width:100%;height:100%}");
    const btn = document.createElement("button");
    btn.setAttribute("aria-label", "Fill with Keylet");
    btn.setAttribute("tabindex", "-1");
    btn.innerHTML = KEY_SVG;
    btn.addEventListener("mousedown", (e) => e.preventDefault()); // keep focus in the field
    btn.addEventListener("click", (e) => {
      if (!e.isTrusted) return; // page script can't click it
      e.preventDefault();
      e.stopPropagation();
      const icon = icons.get(field);
      icon?.onClick(field);
    });
    root.append(btn);
    return { host, onClick };
  };

  const syncIcons: Ui["syncIcons"] = (targets, onClick) => {
    const want = new Set(targets);
    for (const [f, i] of icons) {
      if (!want.has(f) || !f.isConnected) {
        i.host.remove();
        icons.delete(f);
      }
    }
    for (const f of want) {
      const have = icons.get(f);
      if (have) have.onClick = onClick;
      else icons.set(f, makeIcon(f, onClick));
    }
    if (icons.size && !poll) poll = window.setInterval(schedule, 500); // layout shifts fire no event
    if (!icons.size && poll) {
      clearInterval(poll);
      poll = 0;
    }
    schedule();
  };

  // ---------------------------------------------------------------- inline menu
  let menu: { host: HTMLElement; frame: HTMLIFrameElement; field: HTMLInputElement; off: () => void } | null = null;
  const MENU_W = 320;

  const placeMenu = (): void => {
    if (!menu) return;
    const r = menu.field.getBoundingClientRect();
    const vw = document.documentElement.clientWidth;
    const vh = document.documentElement.clientHeight;
    if (!menu.field.isConnected || r.bottom < 0 || r.top > vh) return closeMenu();
    const h = menu.frame.offsetHeight || 64;
    const left = Math.max(8, Math.min(r.left, vw - MENU_W - 8));
    const below = r.bottom + 4;
    const top = below + h > vh - 8 && r.top - h - 4 > 8 ? r.top - h - 4 : below;
    menu.host.style.setProperty("left", `${Math.round(left)}px`, "important");
    menu.host.style.setProperty("top", `${Math.round(top)}px`, "important");
  };

  function closeMenu(): void {
    if (!menu) return;
    menu.off();
    menu.host.remove();
    menu = null;
  }

  const openMenu: Ui["openMenu"] = (field, token) => {
    closeMenu();
    const { host, root } = shell(
      `left:0 !important;top:0 !important;width:${MENU_W}px !important;`,
      "iframe{display:block;width:100%;height:64px;border:0;border-radius:14px;box-shadow:0 18px 48px -12px rgba(15,16,20,.35),0 0 0 .5px rgba(20,22,40,.2);background:transparent}",
    );
    const frame = document.createElement("iframe");
    frame.src = frameUrl("menu.html", token);
    frame.setAttribute("title", "Keylet");
    frame.setAttribute("allowtransparency", "true");
    root.append(frame);
    const frameOrigin = extOrigin();
    const onDown = (e: Event): void => {
      if (!e.isTrusted || e.composedPath().includes(host)) return;
      closeMenu();
    };
    const onKey = (e: KeyboardEvent): void => {
      if (e.key === "Escape" && e.isTrusted) closeMenu();
    };
    const onMsg = (e: MessageEvent): void => {
      if (!menu || e.source !== frame.contentWindow || e.origin !== frameOrigin) return;
      const m = parseFrameMsg(e.data);
      if (!m) return;
      if (m.type === "close") closeMenu();
      else if (m.h) {
        frame.style.height = `${m.h}px`;
        placeMenu();
      }
    };
    const onMove = (): void => placeMenu();
    addEventListener("pointerdown", onDown, true);
    addEventListener("keydown", onKey, true);
    addEventListener("message", onMsg);
    addEventListener("scroll", onMove, { capture: true, passive: true });
    addEventListener("resize", onMove, { passive: true });
    frame.addEventListener("load", () => frame.focus());
    menu = {
      host,
      frame,
      field,
      off: () => {
        removeEventListener("pointerdown", onDown, true);
        removeEventListener("keydown", onKey, true);
        removeEventListener("message", onMsg);
        removeEventListener("scroll", onMove, true);
        removeEventListener("resize", onMove);
      },
    };
    placeMenu();
  };

  // ---------------------------------------------------------------- save bar (top frame only)
  let bar: { host: HTMLElement; frame: HTMLIFrameElement; off: () => void; timer: number } | null = null;
  const closeBar = (): void => {
    if (!bar) return;
    bar.off();
    clearTimeout(bar.timer);
    bar.host.remove();
    bar = null;
  };
  const showSavebar: Ui["showSavebar"] = (token) => {
    closeBar();
    const { host, root } = shell(
      "top:16px !important;right:16px !important;width:360px !important;",
      "iframe{display:block;width:100%;height:120px;border:0;border-radius:16px;box-shadow:0 24px 60px -16px rgba(15,16,20,.4),0 0 0 .5px rgba(20,22,40,.2);background:transparent}",
    );
    const frame = document.createElement("iframe");
    frame.src = frameUrl("savebar.html", token);
    frame.setAttribute("title", "Keylet");
    root.append(frame);
    const frameOrigin = extOrigin();
    const onMsg = (e: MessageEvent): void => {
      if (!bar || e.source !== frame.contentWindow || e.origin !== frameOrigin) return;
      const m = parseFrameMsg(e.data);
      if (!m) return;
      if (m.type === "close") closeBar();
      else if (m.h) frame.style.height = `${m.h}px`;
    };
    addEventListener("message", onMsg);
    bar = {
      host,
      frame,
      off: () => removeEventListener("message", onMsg),
      timer: window.setTimeout(closeBar, 90_000), // the background's token expires anyway
    };
  };

  // ---------------------------------------------------------------- passkey prompt (top frame only, centered card)
  let prompt: { host: HTMLElement; frame: HTMLIFrameElement; token: string; off: () => void; timer: number } | null = null;
  const closePasskey: Ui["closePasskey"] = (token) => {
    if (!prompt || (token !== undefined && token !== prompt.token)) return;
    prompt.off();
    clearTimeout(prompt.timer);
    prompt.host.remove();
    prompt = null;
  };
  const showPasskey: Ui["showPasskey"] = (token) => {
    closePasskey();
    const { host, root } = shell(
      "top:50% !important;left:50% !important;transform:translate(-50%,-50%) !important;width:min(380px,calc(100vw - 32px)) !important;",
      "iframe{display:block;width:100%;height:160px;border:0;border-radius:16px;box-shadow:0 24px 60px -16px rgba(15,16,20,.45),0 0 0 .5px rgba(20,22,40,.2);background:transparent}",
    );
    const frame = document.createElement("iframe");
    frame.src = frameUrl("passkey.html", token);
    frame.setAttribute("title", "Keylet");
    root.append(frame);
    const frameOrigin = extOrigin();
    const onMsg = (e: MessageEvent): void => {
      if (!prompt || e.source !== frame.contentWindow || e.origin !== frameOrigin) return;
      const m = parseFrameMsg(e.data);
      if (!m) return;
      if (m.type === "close") closePasskey();
      else if (m.h) frame.style.height = `${m.h}px`;
    };
    addEventListener("message", onMsg);
    frame.addEventListener("load", () => frame.focus());
    prompt = { host, frame, token, off: () => removeEventListener("message", onMsg), timer: window.setTimeout(() => closePasskey(), 5 * 60_000 + 100) };
  };

  return { syncIcons, openMenu, closeMenu, showSavebar, showPasskey, closePasskey };
}
