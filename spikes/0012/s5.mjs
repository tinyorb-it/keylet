// S5: ask Chrome itself (chrome.management.getPermissionWarningsByManifest, Chrome 159) which warning lines each permission adds.
import fs from 'fs'; import { launch } from './lib/harness.mjs';
const keylet = JSON.parse(fs.readFileSync('../../web/extension/manifest.json', 'utf8'));
const h = await launch({}); const { tool } = h; const out = { chrome: await h.ctx.browser()?.version() };
const warn = async (m) => { const r = await tool('warnings', { manifest: JSON.stringify(m) }); return Array.isArray(r) ? r : ['ERR ' + JSON.stringify(r)]; };
const base = JSON.parse(JSON.stringify(keylet)); out.base = await warn(base);
const strip = JSON.parse(JSON.stringify(keylet)); strip.permissions = ['nativeMessaging', 'storage']; out.minimalNoHost = await warn({ ...strip, host_permissions: [] });
const without = (m, p) => { const c = JSON.parse(JSON.stringify(m)); c.permissions = c.permissions.filter((x) => x !== p); return c; };
out.perms = {};
for (const p of ['tabGroups', 'webNavigation', 'browsingData', 'scripting', 'tabs', 'activeTab', 'debugger', 'cookies', 'webRequest', 'management', 'history', 'downloads', 'declarativeNetRequest', 'clipboardRead', 'offscreen', 'sidePanel']) {
  const asPermission = JSON.parse(JSON.stringify(keylet)); asPermission.permissions = [...new Set([...asPermission.permissions, p])];
  const asOptional = JSON.parse(JSON.stringify(keylet)); asOptional.optional_permissions = [p];
  const w = await warn(asPermission); const wo = await warn(asOptional);
  const added = w.filter((x) => !out.base.includes(x)); const removed = out.base.filter((x) => !w.includes(x));
  out.perms[p] = { alreadyInKeylet: keylet.permissions.includes(p), asRequiredAddsLines: added, asRequiredRemovesLines: removed, asOptionalInstallWarnings: wo.filter((x) => !out.base.includes(x)) };
}
// same permissions against a manifest with NO host access at all (no host_permissions, no content_scripts): shows what each permission warns on its own
const clean = (perms) => ({ manifest_version: 3, name: 'x', version: '1', permissions: perms });
out.cleanBase = await warn(clean(['nativeMessaging', 'storage', 'scripting', 'activeTab']));
out.cleanPerms = {};
for (const p of ['tabs', 'tabGroups', 'webNavigation', 'browsingData', 'debugger', 'cookies']) out.cleanPerms[p] = (await warn(clean(['nativeMessaging', 'storage', 'scripting', 'activeTab', p]))).filter((x) => !out.cleanBase.includes(x));
// all three agent permissions together
const all3 = JSON.parse(JSON.stringify(keylet)); all3.permissions = [...new Set([...all3.permissions, 'tabGroups', 'webNavigation', 'browsingData'])]; out.allThreeAdd = (await warn(all3)).filter((x) => !out.base.includes(x));
fs.writeFileSync('out/s5.json', JSON.stringify(out, null, 1)); console.log(JSON.stringify(out, null, 1));
await h.close(); process.exit(0);
