// SPIKE (ADR 0012): throwaway agent runtime, injected on demand with chrome.scripting.executeScript
// into the extension's isolated world. Extension APIs + DOM only. Not product code.
(() => {
  const KEY = Symbol.for('keylet.spike.agent');
  if (globalThis[KEY]) { globalThis[KEY].injections++; return; }
  const R = (globalThis[KEY] = { injections: 1, bornAt: Date.now(), bornPerf: performance.now() });

  // ---------- shadow / frame helpers ----------
  const shadowOf = (el) => {
    try {
      return (chrome.dom && chrome.dom.openOrClosedShadowRoot && chrome.dom.openOrClosedShadowRoot(el)) || el.shadowRoot || null;
    } catch { return el.shadowRoot || null; }
  };
  // chrome.runtime.getFrameId is Firefox-only (undefined in Chrome 159); frame<->element mapping uses a postMessage handshake:
  // child posts {nonce} to its parent and registers the nonce with the background (which learns sender.frameId);
  // the parent matches event.source === iframe.contentWindow and reports the nonce next to the iframe element.
  const frameIdOf = () => null;
  const elNonce = new WeakMap(); R.nonce = Array.from(crypto.getRandomValues(new Uint8Array(16)), (b) => b.toString(16).padStart(2, '0')).join(''); // randomUUID/subtle are secure-context only (undefined in data: frames and plain-http pages)
  const hello = () => {
    try { chrome.runtime.sendMessage({ spike: 'hello', nonce: R.nonce }).catch(() => {}); } catch {}
    if (window.parent !== window) { try { window.parent.postMessage({ __ks: 'hello', nonce: R.nonce }, '*'); } catch {} }
  };
  const pingChildren = () => { for (let i = 0; i < window.length; i++) { try { window[i].postMessage({ __ks: 'ping' }, '*'); } catch {} } };

  // ---------- sensitive-field detection (ADR 5.3) ----------
  const everPassword = new WeakSet();
  const filled = new WeakSet();
  const OTP_RE = /one-time-code|(^|[^a-z])(otp|totp|mfa|2fa)([^a-z]|$)|verification.?code|security.?code|passcode/i;
  const CARD_RE = /cc-(number|csc|exp)|card.?(number|num|no)|cvc|cvv|credit.?card|security.?code/i;
  const PW_RE = /pass(word|code)?|pwd/i;
  const labelText = (el) => {
    const parts = [el.getAttribute('aria-label'), el.name, el.id, el.getAttribute('placeholder'), el.getAttribute('autocomplete')];
    try { if (el.labels) for (const l of el.labels) parts.push(l.textContent); } catch {}
    return parts.filter(Boolean).join(' ');
  };
  function sensitiveKind(el) {
    const tag = el.localName;
    if (filled.has(el)) return 'filled';
    if (tag === 'input') {
      const t = (el.type || '').toLowerCase();
      if (t === 'password' || everPassword.has(el)) return 'password';
      if (t === 'hidden' || t === 'checkbox' || t === 'radio' || t === 'submit' || t === 'button') return null;
      const ac = (el.getAttribute('autocomplete') || '').toLowerCase();
      if (/cc-(number|csc|exp)/.test(ac)) return 'card';
      if (ac === 'one-time-code') return 'otp';
      let ts = ''; try { ts = getComputedStyle(el).webkitTextSecurity; } catch {}
      if (ts && ts !== 'none') return 'text-security';
      const lt = labelText(el);
      if (CARD_RE.test(lt)) return 'card';
      if (OTP_RE.test(lt)) return 'otp';
      return null;
    }
    if (el.isContentEditable && el.getAttribute('contenteditable') !== null) {
      const lt = labelText(el);
      if (PW_RE.test(lt) || OTP_RE.test(lt) || CARD_RE.test(lt)) return 'ce-labelled';
    }
    return null;
  }

  // ---------- observers: type toggles, mutations, animations, layout shifts ----------
  R.mut = 0; R.ls = 0; R.observed = new WeakSet();
  const typeObs = new MutationObserver((recs) => {
    for (const r of recs) if (r.type === 'attributes' && r.attributeName === 'type' && r.target.type === 'password') everPassword.add(r.target);
  });
  const mutObs = new MutationObserver((recs) => { R.mut += recs.length; });
  function observeRoot(root) {
    if (R.observed.has(root)) return; R.observed.add(root);
    typeObs.observe(root, { subtree: true, attributes: true, attributeFilter: ['type'] });
    mutObs.observe(root, { subtree: true, attributes: true, childList: true });
  }
  observeRoot(document);
  try {
    new PerformanceObserver((l) => { R.ls += l.getEntries().length; }).observe({ type: 'layout-shift', buffered: false });
  } catch {}

  // ---------- traversal ----------
  // calls cb(el) for every element incl. open+closed shadow roots; returns list of shadow roots visited
  function walkAll(root, cb, stats) {
    const stack = [root];
    while (stack.length) {
      const r = stack.pop();
      observeRoot(r);
      if (stats) stats.roots++;
      const all = r.querySelectorAll('*');
      for (let i = 0; i < all.length; i++) {
        const el = all[i];
        if (stats) stats.elements++;
        if (el.localName === 'input' && el.type === 'password') everPassword.add(el);
        cb(el);
        const sr = shadowOf(el);
        if (sr) { if (stats) { stats[sr.mode === 'closed' ? 'closed' : 'open'] = (stats[sr.mode === 'closed' ? 'closed' : 'open'] || 0) + 1; } stack.push(sr); }
      }
    }
  }

  addEventListener('message', (e) => {
    const d = e.data; if (!d || typeof d !== 'object') return;
    if (d.__ks === 'hello' && typeof d.nonce === 'string' && e.source && e.source !== window) {
      walkAll(document, (el) => { if ((el.localName === 'iframe' || el.localName === 'frame') && el.contentWindow === e.source) elNonce.set(el, d.nonce); });
    } else if (d.__ks === 'ping' && e.source === window.parent) hello();
  }, true);
  // ---------- ref registry ----------
  let nextId = 1; const ids = new WeakMap(); const byId = new Map();
  const refOf = (el) => { let id = ids.get(el); if (!id) { id = nextId++; ids.set(el, id); byId.set(id, new WeakRef(el)); } return 'e' + id; };
  const elOf = (ref) => { const m = /^(?:f\d+)?e(\d+)$/.exec(ref); if (!m) return null; const w = byId.get(+m[1]); const el = w && w.deref(); return el && el.isConnected ? el : null; };

  // ---------- rect report for screenshot redaction (ADR 5.4) ----------
  function ancestorsTransformed(el) {
    for (let n = el; n; n = n.parentElement || (n.getRootNode && n.getRootNode().host) || null) {
      let cs; try { cs = getComputedStyle(n); } catch { return true; }
      if ((cs.transform && cs.transform !== 'none') || (cs.perspective && cs.perspective !== 'none') ||
          (cs.rotate && cs.rotate !== 'none') || (cs.scale && cs.scale !== 'none') || (cs.translate && cs.translate !== 'none') ||
          (cs.filter && cs.filter !== 'none') || (cs.zoom && cs.zoom !== '1')) return true;
    }
    return false;
  }
  function report() {
    const t0 = performance.now();
    const rects = []; const iframes = [];
    walkAll(document, (el) => {
      const k = sensitiveKind(el);
      if (k) {
        const b = el.getBoundingClientRect();
        if (b.width > 0 && b.height > 0) rects.push({ id: refOf(el), kind: k, x: b.left, y: b.top, w: b.width, h: b.height });
      }
      if (el.localName === 'iframe' || el.localName === 'frame') {
        const b = el.getBoundingClientRect();
        const cs = getComputedStyle(el);
        const cx = el.clientLeft + parseFloat(cs.paddingLeft || 0), cy = el.clientTop + parseFloat(cs.paddingTop || 0);
        iframes.push({ id: refOf(el), nonce: elNonce.get(el) || null, x: b.left, y: b.top, w: b.width, h: b.height, cx, cy,
          ow: el.offsetWidth, oh: el.offsetHeight, transformed: ancestorsTransformed(el) });
      }
    });
    let anims = 0; try { anims = document.getAnimations().filter((a) => a.playState === 'running').length; } catch {}
    return { url: location.href, origin: location.origin, selfFrameId: frameIdOf(window), dpr: devicePixelRatio, vw: innerWidth, vh: innerHeight,
      sx: scrollX, sy: scrollY, rects, iframes, mut: R.mut, ls: R.ls, anims, ms: performance.now() - t0 };
  }

  // ---------- snapshot (ADR 5.3) ----------
  const ROLE = { a: 'link', button: 'button', select: 'combobox', textarea: 'textbox', img: 'img', ul: 'list', ol: 'list', li: 'listitem',
    form: 'form', nav: 'navigation', main: 'main', header: 'banner', footer: 'contentinfo', table: 'table', tr: 'row', td: 'cell', th: 'columnheader',
    h1: 'heading', h2: 'heading', h3: 'heading', h4: 'heading', h5: 'heading', h6: 'heading', dialog: 'dialog', iframe: 'iframe', label: 'label', summary: 'button' };
  function roleOf(el) {
    const r = el.getAttribute('role'); if (r) return r;
    if (el.isContentEditable && el.getAttribute('contenteditable') !== null && el.getAttribute('contenteditable') !== 'false') return 'textbox';
    if (el.localName === 'input') { const t = el.type; return t === 'checkbox' ? 'checkbox' : t === 'radio' ? 'radio' : t === 'submit' || t === 'button' ? 'button' : 'textbox'; }
    return ROLE[el.localName] || null;
  }
  function nameOf(el) {
    let n = el.getAttribute('aria-label');
    if (!n) { const lb = el.getAttribute('aria-labelledby'); if (lb) n = lb.split(/\s+/).map((i) => (el.getRootNode().getElementById?.(i) || document.getElementById(i))?.textContent || '').join(' '); }
    if (!n && el.labels && el.labels.length) n = el.labels[0].textContent;
    if (!n) n = el.getAttribute('placeholder') || el.getAttribute('title') || el.getAttribute('alt') || '';
    if (!n && (el.localName === 'a' || el.localName === 'button' || /^h[1-6]$/.test(el.localName))) n = el.textContent;
    return (n || '').replace(/\s+/g, ' ').trim().slice(0, 80);
  }
  function snapshot({ cap = 4000, root = null, ignoreAriaHidden = false, ignoreVis = false } = {}) {
    const t0 = performance.now();
    const lines = []; let nodes = 0, visited = 0, truncated = false, masked = 0; const stat = { ariaHidden: 0, invisible: 0, firstHidden: [] };
    const start = root ? elOf(root) : document.body || document.documentElement;
    const rec = (el, depth) => {
      visited++;
      if (nodes >= cap) { truncated = true; return; }
      // prune a subtree only when it is not rendered at all (display:none / content-visibility:hidden). visibility:hidden on a
      // container does not hide visibility:visible descendants, and aria-hidden does not hide anything from a sighted user (S1: both
      // pruning rules removed real login forms on X, Notion, LinkedIn).
      let rendered = true, shown = true;
      if (!ignoreVis) { try { rendered = el.checkVisibility ? el.checkVisibility() : true; if (rendered) shown = el.checkVisibility({ checkVisibilityCSS: true }); } catch {} }
      if (!rendered) { let cs = null; try { cs = getComputedStyle(el); } catch {} if (cs && cs.display === 'contents') { shown = false; rendered = true; } } // display:contents has no box (checkVisibility=false) but renders its children
      if (!rendered) { stat.invisible++; if (stat.firstHidden.length < 5) stat.firstHidden.push(el.localName + '#' + el.id); return; }
      const decorative = el.localName === 'svg' || el.localName === 'script' || el.localName === 'style' || el.localName === 'noscript';
      if (decorative) return;
      const role = roleOf(el); let line = null;
      if (shown && (role || el.localName === 'input' || el.localName === 'select')) {
        const k = el.localName === 'input' || el.localName === 'textarea' || el.isContentEditable ? sensitiveKind(el) : null;
        let s = `${'  '.repeat(Math.min(depth, 12))}- ${role || el.localName}`; const nm = nameOf(el); if (nm) s += ` "${nm}"`;
        if (k) { s += ` [${k} · ${filled.has(el) ? 'filled by Keylet' : (el.value ? 'masked' : 'empty')}]`; masked++; }
        else if (el.localName === 'input' || el.localName === 'textarea' || el.localName === 'select') { if (el.value) s += ` value="${String(el.value).slice(0, 40)}"`; }
        if (el.localName === 'a' && el.href) s += ` href=${/^javascript:/i.test(el.href) ? 'javascript:…' : el.href.slice(0, 100)}`;
        if (el.localName === 'iframe') s += ` frame=${elNonce.get(el) ? 'mapped' : '?'}`;
        if (el.hasAttribute('aria-haspopup') && el.getAttribute('aria-haspopup') !== 'false') s += ' [popup]';
        if (el.hasAttribute('aria-expanded')) s += ` [expanded=${el.getAttribute('aria-expanded')}]`;
        s += ` ${refOf(el)}`; line = s; lines.push(line); nodes++;
      }
      for (let c = el.firstElementChild; c; c = c.nextElementSibling) rec(c, line ? depth + 1 : depth);
      const sr = shadowOf(el); if (sr) for (let c = sr.firstElementChild; c; c = c.nextElementSibling) rec(c, depth + 1);
    };
    if (start) rec(start, 0);
    return { nodes, visited, truncated, masked, stat, lines, ms: performance.now() - t0, bytes: lines.join('\n').length };
  }

  // ---------- actions (synthetic input; ADR 5.7) ----------
  const centre = (el) => { const b = el.getBoundingClientRect(); return { clientX: b.left + b.width / 2, clientY: b.top + b.height / 2 }; };
  const ptr = (el, type, extra = {}) => el.dispatchEvent(new PointerEvent(type, { bubbles: true, cancelable: true, composed: true, pointerId: 1, pointerType: 'mouse', isPrimary: true, ...centre(el), ...extra }));
  const mse = (el, type, extra = {}) => el.dispatchEvent(new MouseEvent(type, { bubbles: true, cancelable: true, composed: true, view: window, ...centre(el), ...extra }));
  function click(el) {
    el.scrollIntoView({ block: 'center', inline: 'center' });
    ptr(el, 'pointerover'); mse(el, 'mouseover'); ptr(el, 'pointermove'); mse(el, 'mousemove');
    ptr(el, 'pointerdown', { buttons: 1 }); mse(el, 'mousedown', { buttons: 1 });
    if (el.focus) el.focus({ preventScroll: true });
    ptr(el, 'pointerup'); mse(el, 'mouseup');
    el.click(); // default action (links, checkbox, submit, label)
  }
  const nativeSet = (el, v) => {
    const proto = el.localName === 'textarea' ? HTMLTextAreaElement.prototype : HTMLInputElement.prototype;
    Object.getOwnPropertyDescriptor(proto, 'value').set.call(el, v);
  };
  function typeA(el, text) { // value setter + InputEvent per char
    el.focus({ preventScroll: true });
    for (const ch of text) {
      el.dispatchEvent(new KeyboardEvent('keydown', { key: ch, bubbles: true, cancelable: true, composed: true }));
      el.dispatchEvent(new KeyboardEvent('keypress', { key: ch, bubbles: true, cancelable: true, composed: true }));
      el.dispatchEvent(new InputEvent('beforeinput', { data: ch, inputType: 'insertText', bubbles: true, cancelable: true, composed: true }));
      nativeSet(el, el.value + ch);
      el.dispatchEvent(new InputEvent('input', { data: ch, inputType: 'insertText', bubbles: true, composed: true }));
      el.dispatchEvent(new KeyboardEvent('keyup', { key: ch, bubbles: true, composed: true }));
    }
    el.dispatchEvent(new Event('change', { bubbles: true }));
  }
  function typeB(el, text) { // execCommand: browser-generated input events
    el.focus({ preventScroll: true });
    if (el.select) el.select(); else { const rg = document.createRange(); rg.selectNodeContents(el); const sl = getSelection(); sl.removeAllRanges(); sl.addRange(rg); }
    const ok = document.execCommand('insertText', false, text);
    return ok;
  }
  function act(m) {
    const el = m.ref ? elOf(m.ref) : null;
    if (m.cmd !== 'press' && m.cmd !== 'scroll' && !el) return { ok: false, error: 'ref_not_found' };
    switch (m.cmd) {
      case 'click': click(el); return { ok: true };
      case 'type': {
        const k = sensitiveKind(el);
        if (k && !m.allowSensitive) return { ok: false, error: 'sensitive_refused', kind: k };
        el.focus({ preventScroll: true });
        if (el.isContentEditable && el.localName !== 'input' && el.localName !== 'textarea') { const ok = typeB(el, m.text); return { ok: true, strategyOk: ok, value: el.textContent }; }
        nativeSet(el, ''); el.dispatchEvent(new Event('input', { bubbles: true }));
        if (m.strategy === 'B') { const ok = typeB(el, m.text); return { ok: true, strategyOk: ok, value: el.value }; }
        typeA(el, m.text); return { ok: true, value: el.value };
      }
      case 'select': { el.value = m.value; el.dispatchEvent(new Event('input', { bubbles: true })); el.dispatchEvent(new Event('change', { bubbles: true })); return { ok: true, value: el.value }; }
      case 'press': {
        const t = (m.ref && elOf(m.ref)) || document.activeElement || document.body;
        const ev = (type) => t.dispatchEvent(new KeyboardEvent(type, { key: m.key, bubbles: true, cancelable: true, composed: true }));
        const notPrevented = ev('keydown'); ev('keyup');
        if (m.key === 'Enter' && notPrevented && t.form) t.form.requestSubmit();
        return { ok: true };
      }
      case 'scroll': { window.scrollBy(m.dx || 0, m.dy || 0); return { ok: true, sy: scrollY }; }
      case 'markFilled': { nativeSet(el, m.value || 'x'); el.dispatchEvent(new InputEvent('input', { bubbles: true })); filled.add(el); return { ok: true }; }
      case 'focus': { el.focus(); return { ok: true, active: document.activeElement === el }; }
    }
    return { ok: false, error: 'unknown_cmd' };
  }

  // ---------- messaging ----------
  R.handle = (m) => {
    try {
      let out;
      switch (m.cmd) {
        case 'ping': out = { ok: true, nonce: R.nonce, url: location.href, origin: location.origin, injections: R.injections,
          bornAt: R.bornAt, lateBy: Date.now() - R.bornAt, top: window === window.top, hasGetFrameId: typeof chrome.runtime.getFrameId, hasDom: typeof chrome.dom?.openOrClosedShadowRoot,
          secure: isSecureContext, subtle: typeof crypto.subtle, randomUUID: typeof crypto.randomUUID, ready: document.readyState, vis: document.visibilityState, nextId, persisted: R.persisted || false, pageshows: R.pageshows || 0 }; break;
        case 'snapshot': out = snapshot(m); break;
        case 'report': pingChildren(); out = report(); break;
        case 'scan': { const st = { roots: 0, elements: 0 }; const found = []; const t0 = performance.now();
          walkAll(document, (el) => { const k = sensitiveKind(el); if (k) found.push({ kind: k, tag: el.localName, id: el.id || null, sr: el.getRootNode() instanceof ShadowRoot ? el.getRootNode().mode : 'light' }); }, st);
          out = { stats: st, found, ms: performance.now() - t0 }; break; }
        case 'iframes': { const l = []; walkAll(document, (el) => { if (el.localName === 'iframe') l.push({ ref: refOf(el), id: el.id || null, nonce: elNonce.get(el) || null, src: (el.getAttribute('src') || (el.hasAttribute('srcdoc') ? 'srcdoc' : '')).slice(0, 40), sandbox: el.getAttribute('sandbox'), inShadow: el.getRootNode() instanceof ShadowRoot ? el.getRootNode().mode : null }); }); out = l; break; }
        case 'markFilledSel': { let n = 0; walkAll(document, (el) => { if (el.id === m.sel && el.localName === 'input') { nativeSet(el, 'filled-by-keylet'); el.dispatchEvent(new InputEvent('input', { bubbles: true })); filled.add(el); n++; } }); out = { ok: true, n }; break; }
        case 'read': { const el = elOf(m.ref); out = el ? { ok: true, value: el.value ?? el.textContent, invalid: el.getAttribute('aria-invalid') === 'true' || (el.validity ? !el.validity.valid : false), focused: document.activeElement === el } : { ok: false, error: 'ref_not_found' }; break; }
        case 'formState': { const el = elOf(m.ref); const f = el && el.form; const b = f ? f.querySelector('button[type=submit],input[type=submit],button:not([type])') : null; out = { ok: true, submitDisabled: b ? (b.disabled || b.getAttribute('aria-disabled') === 'true') : null }; break; }
        case 'botcheck': { const t = (document.title + ' ' + (document.body ? document.body.innerText.slice(0, 3000) : '')); const mm = /just a moment|verify you are human|are you (a )?(robot|human)|captcha|unusual traffic|access denied|checking your browser|press (&|and) hold|security check|attention required/i.exec(t); out = { ok: true, title: document.title.slice(0, 60), hit: mm ? mm[0].toLowerCase() : null }; break; }
        case 'html': out = { html: document.documentElement.outerHTML.length }; break;
        default: out = act(m);
      }
      return out;
    } catch (e) { return { ok: false, error: String(e && e.stack || e) }; }
  };
  // A rect report must describe what the compositor has already presented: wait two animation frames first
  // (S2: captureVisibleTab can return a frame older than the DOM state; a hidden/throttled frame -> fail closed).
  const settle = () => new Promise((res) => { let n = 0; const t = setTimeout(() => res(false), 300); const step = () => { if (++n >= 2) { clearTimeout(t); res(true); } else requestAnimationFrame(step); }; requestAnimationFrame(step); });
  chrome.runtime.onMessage.addListener((m, sender, send) => {
    if (!m || m.spike !== 'agent') return;
    if (m.cmd === 'report' && !m.noSettle) { settle().then((ok) => send(ok ? R.handle(m) : { ok: false, error: 'not_rendering' })); return true; }
    send(R.handle(m)); return false;
  });
  hello(); pingChildren();
  addEventListener('pageshow', (e) => { R.pageshows = (R.pageshows || 0) + 1; if (e.persisted) R.persisted = true; });
  addEventListener('pagehide', (e) => { R.lastPagehidePersisted = e.persisted; });
})();
