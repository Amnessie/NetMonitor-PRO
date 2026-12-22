// Dashboard test: device names, host names and Wi-Fi names come from other people's devices,
// so none of them may ever reach the page as HTML. Run: node tests/test_page.js [file]
const fs = require('fs'), path = require('path'), vm = require('vm');
const file = process.argv[2] || path.join(__dirname, '..', 'NetMonitor_PRO', 'webpage.h');
const script = /<script>([\s\S]*?)<\/script>/.exec(fs.readFileSync(file, 'utf8'))[1];

const BAD = `<img src=x onerror=alert(1)>"'`, now = Math.floor(Date.now() / 1000), MAC = '84:F3:EB:00:00:01';
const dev = { ip: '192.168.1.9', mac: MAC, name: BAD, host: BAD, vendor: BAD, caps: BAD, ports: BAD, online: true, idle: false, watch: true, isNew: true, first: now, last: now, since: now, learn: 0 };
const reply = {
  '/api/devlist': { devices: [dev, { ...dev, name: '', ip: '192.168.1.10' }], awayMin: 15, autoMin: 5 },
  '/api/events': { events: [`08:00|${BAD}|${BAD}`] },
  '/api/wifienv': { heat: Array.from({ length: 24 }, () => Array(14).fill(1)), cur: 1, best: 6, aps: [{ ssid: BAD, vendor: BAD, b: MAC, ch: 1, rssi: -50, enc: 'WPA2', first: now, last: now, twin: true, home: false, trusted: false }] },
  '/api/wifiscan': { aps: [{ ssid: BAD, vendor: BAD, bssid: BAD, ch: 1, rssi: -50, enc: 'OPEN' }], channels: Array(14).fill(1) },
  '/api/rogue': { home: BAD, impostors: [{ ssid: BAD, bssid: BAD, ch: 1, rssi: -50 }] },
  '/api/svc/list': { svc: [{ host: BAD, port: 80, state: 1, ms: 5 }] },
  '/api/behav': { v: '', learn: 0, aon: 0, slot: 0, probed: now },
  '/api/honeypot': { ok: false, error: BAD },
  '/api/devprobe': { caps: [BAD], ports: [BAD] },
};
const els = {};
const el = k => els[k] = els[k] || { innerHTML: '', textContent: '', value: '', checked: false, style: {}, classList: { add() {}, remove() {}, contains: () => true } };
const ctx = vm.createContext({
  document: { getElementById: id => el('#' + id), querySelector: s => el(s), querySelectorAll: () => [] },
  fetch: async u => ({ ok: true, json: async () => JSON.parse(JSON.stringify(reply[u.split('?')[0]] || {})) }),
  setInterval() {}, setTimeout() {}, addEventListener() {}, confirm: () => true, prompt: () => BAD, location: { hash: '' }, console,
});
ctx.window = ctx;

(async () => {
  vm.runInContext(script, ctx);
  await ctx.devList();
  for (const call of ['feed()', 'envLoad()', 'wifiScan()', 'rogueScan()', 'svcList()', `hpSet('on')`, `behav('${MAC}')`, `probe('192.168.1.9')`, `rename('${MAC}')`]) vm.runInContext(call, ctx);
  await new Promise(r => setTimeout(r, 50));
  let failed = 0;
  // Every one of these screens must show the hostile text, and only as plain text.
  for (const k of ['#devTbl tbody', '#people', '#whoHome', '#feed', '#envTbl tbody', '#apTbl tbody', '#rogueOut', '#svcTbl tbody', '#bBody', '#cap_192_168_1_9', '#console'])
    if (!el(k).innerHTML.includes('&lt;img')) { failed++; console.log(`FAIL ${k}: test text not shown`); }
  for (const k in els) if (/<img/i.test(els[k].innerHTML)) { failed++; console.log(`FAIL ${k}: a hostile name was inserted as HTML`); }
  console.log(failed ? `${failed} problem(s)` : `dashboard: ${Object.keys(els).length} elements checked, all safe`);
  process.exit(failed ? 1 : 0);
})().catch(e => { console.error(e); process.exit(1); });
