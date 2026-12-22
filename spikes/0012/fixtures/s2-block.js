// shared field block: sensitive fields use background #f0f (marker), decoys #0ff (near), far decoy #0f0
window.makeBlock = function (root, tag) {
  const wrap = document.createElement('div'); wrap.className = 'blk'; wrap.style.cssText = 'font:14px sans-serif;width:360px;padding:6px';
  const f = (html) => { const d = document.createElement('div'); d.style.margin = '10px 0'; d.innerHTML = html; wrap.appendChild(d); return d; };
  f('<div>' + (tag || '') + ' password</div><input type=password id=pw value=hunter2hunter2hunter2 style="background:#f0f;width:300px;height:34px;font:20px monospace;color:#000;border:2px solid #000;box-sizing:border-box;caret-color:transparent">');
  f('<div>otp</div>' + [0, 1, 2, 3, 4, 5].map((i) => `<input autocomplete=one-time-code name=otp${i} value=${i} style="background:#f0f;width:36px;height:34px;margin-right:6px;font:20px monospace;text-align:center;box-sizing:border-box;caret-color:transparent">`).join(''));
  f('<div>card</div><input name=cardnumber autocomplete=cc-number value="4111 1111 1111 1111" style="background:#f0f;width:230px;height:30px;box-sizing:border-box"> <input autocomplete=cc-csc value=123 style="background:#f0f;width:50px;height:30px;box-sizing:border-box">');
  f('<div>text-security</div><input type=text value=secret-visible-text style="background:#f0f;width:240px;height:30px;-webkit-text-security:disc;box-sizing:border-box">');
  f('<div>labelled contenteditable</div><div contenteditable aria-label="Password" style="background:#f0f;width:240px;height:26px;border:1px solid #000">abc123</div>');
  f('<div>filled-by-Keylet username (plain text input)</div><input type=text id=filled value=someone@example.com style="background:#f0f;width:240px;height:30px;box-sizing:border-box">');
  f('<div>decoy (not sensitive)</div><input type=text value="visible user" style="background:#0ff;width:240px;height:30px;box-sizing:border-box">');
  root.appendChild(wrap); return wrap;
};
