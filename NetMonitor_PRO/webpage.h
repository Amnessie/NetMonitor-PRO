// webpage.h - the web dashboard (HTML + JavaScript), stored in flash.
// Kept out of the .ino on purpose: the Arduino IDE scans .ino files for functions
// and mistakes the JavaScript 'function ...' lines in here for C++ functions.
#pragma once
#include <Arduino.h>

const char index_html[] PROGMEM = R"rawliteral(
<!DOCTYPE html><html lang="en"><head>
<meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>NetMonitor PRO</title>
<style>
 :root{--bg:#05080a;--panel:#0d141a;--line:#1c2a33;--fg:#00ff9c;--dim:#4b6b78;--warn:#ff4d4d;--amber:#ffb000;}
 *{box-sizing:border-box;} body{margin:0;background:var(--bg);color:var(--fg);font-family:'Courier New',monospace;font-size:13px;
  background-image:repeating-linear-gradient(0deg,rgba(0,255,156,0.03) 0 1px,transparent 1px 3px);}
 header{padding:14px 16px;border-bottom:1px solid var(--line);display:flex;gap:10px;align-items:center;flex-wrap:wrap;}
 header h1{margin:0;font-size:18px;letter-spacing:3px;text-shadow:0 0 10px var(--fg);}
 .pill{font-size:10px;border:1px solid var(--line);padding:2px 7px;color:var(--dim);border-radius:10px;}
 #banner{display:none;background:var(--warn);color:#fff;padding:8px 16px;font-weight:bold;box-shadow:0 0 18px var(--warn);}
 nav{display:flex;flex-wrap:wrap;gap:4px;padding:10px 12px;border-bottom:1px solid var(--line);}
 nav button{background:var(--panel);color:var(--dim);border:1px solid var(--line);padding:7px 11px;cursor:pointer;font-family:inherit;font-size:11px;text-transform:uppercase;letter-spacing:1px;}
 nav button.active{color:var(--bg);background:var(--fg);border-color:var(--fg);box-shadow:0 0 10px var(--fg);}
 main{padding:14px 16px 60px;} .tab{display:none;} .tab.show{display:block;}
 h2{font-size:13px;color:var(--dim);text-transform:uppercase;letter-spacing:2px;margin:0 0 10px;}
 .grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(140px,1fr));gap:10px;margin-bottom:16px;}
 .card{background:var(--panel);border:1px solid var(--line);padding:12px;}
 .card .k{color:var(--dim);font-size:10px;text-transform:uppercase;letter-spacing:1px;} .card .v{font-size:20px;margin-top:4px;text-shadow:0 0 8px var(--fg);word-break:break-all;}
 button.act{background:var(--panel);color:var(--fg);border:1px solid var(--line);padding:8px 14px;cursor:pointer;font-family:inherit;text-transform:uppercase;font-size:11px;letter-spacing:1px;margin:2px 0;}
 button.act:hover{background:var(--fg);color:var(--bg);box-shadow:0 0 10px var(--fg);}
 button.sm{padding:3px 8px;font-size:10px;}
 input{background:#000;border:1px solid var(--line);color:var(--fg);padding:7px;font-family:inherit;width:130px;}
 table{width:100%;border-collapse:collapse;font-size:12px;margin-top:8px;} th,td{text-align:left;padding:5px 7px;border-bottom:1px solid var(--line);vertical-align:top;}
 th{color:var(--dim);text-transform:uppercase;font-size:10px;letter-spacing:1px;}
 .bar{height:14px;background:var(--fg);box-shadow:0 0 6px var(--fg);} .chrow{display:flex;align-items:center;gap:8px;margin:3px 0;} .chrow .lbl{width:52px;color:var(--dim);}
 .up{color:var(--fg);} .down{color:var(--warn);} .flag,.alert{color:var(--warn);text-shadow:0 0 8px var(--warn);} .ok{color:var(--fg);} .new{color:var(--amber);text-shadow:0 0 8px var(--amber);}
 .log{background:#000;border:1px solid var(--line);height:220px;overflow-y:auto;padding:8px;white-space:pre-wrap;color:#9fe;font-size:11px;line-height:1.5;margin-top:8px;}
 .hint{color:var(--dim);font-size:11px;margin:6px 0;} canvas{background:#000;border:1px solid var(--line);width:100%;height:50px;display:block;margin-top:4px;}
 .hero{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:12px;margin-bottom:18px;}
 .hero .card{padding:16px;} .hero .v{font-size:28px;} .hero .sub{color:var(--dim);font-size:11px;margin-top:6px;}
 .card.bad{border-color:var(--warn);box-shadow:0 0 12px rgba(255,77,77,.35);} .card.bad .v{color:var(--warn);text-shadow:0 0 8px var(--warn);}
 .people{display:grid;grid-template-columns:repeat(auto-fill,minmax(190px,1fr));gap:10px;margin-bottom:18px;}
 .person{background:var(--panel);border:1px solid var(--line);border-left:4px solid var(--fg);padding:12px;}
 .person.away{border-left-color:var(--warn);opacity:.75;} .person .n{font-size:15px;margin-bottom:4px;}
 .person .s{font-size:12px;} .person.away .s{color:var(--warn);}
 .feed{background:#000;border:1px solid var(--line);padding:6px 10px;margin-bottom:18px;max-height:260px;overflow-y:auto;}
 .feed div{padding:4px 0;border-bottom:1px solid #0c1419;font-size:12px;} .feed div:last-child{border:none;}
 .feed .t{color:var(--dim);margin-right:8px;} .tag{display:inline-block;min-width:74px;font-size:10px;letter-spacing:1px;margin-right:6px;}
 .tag.PRESENCE{color:#6cf;} .tag.DEVICE{color:var(--amber);} .tag.ALERT,.tag.HONEYPOT,.tag.INTERNET{color:var(--warn);} .tag.SYS{color:var(--dim);}
 .mini .v{font-size:14px;} .panel{background:var(--panel);border:1px solid var(--line);padding:10px 12px;margin-bottom:10px;}
 tr.off td{opacity:.45;} tr.off td:last-child{opacity:1;} .dot{display:inline-block;width:8px;height:8px;border-radius:50%;margin-right:6px;background:var(--dim);}
 .dot.on{background:var(--fg);box-shadow:0 0 6px var(--fg);} .dot.idle{background:var(--amber);box-shadow:0 0 6px var(--amber);} .dot.off{background:var(--warn);} .sum{font-size:12px;margin:10px 0 0;}
 .badge{display:inline-block;font-size:9px;padding:0 5px;margin-left:6px;border:1px solid var(--line);border-radius:3px;letter-spacing:1px;vertical-align:middle;}
 .badge.warn{color:var(--amber);border-color:var(--amber);text-shadow:0 0 6px var(--amber);} .badge.lrn{color:var(--dim);} .badge.bad{color:var(--warn);border-color:var(--warn);}
 a.nm{color:inherit;text-decoration:none;border-bottom:1px dotted var(--dim);cursor:pointer;}
 .heat{display:grid;gap:2px;font-size:9px;color:var(--dim);margin:8px 0 14px;} .heat div{min-height:13px;line-height:13px;} .heat .cur{outline:1px solid var(--amber);}
 .modal{position:fixed;inset:0;background:rgba(0,0,0,.78);display:none;align-items:center;justify-content:center;z-index:9;} .modal.show{display:flex;}
 .modal .box{background:var(--panel);border:1px solid var(--line);padding:16px;max-width:820px;width:95%;max-height:90vh;overflow:auto;box-shadow:0 0 24px rgba(0,255,156,.15);}
 .tag.BEHAVIOR{color:#c9f;} .tag.PORTS{color:var(--warn);} .tag.WIFI{color:#6cf;} .tag.SUMMARY{color:var(--dim);}
 .cap{display:inline-block;background:#07221a;border:1px solid var(--line);color:var(--fg);padding:1px 6px;margin:1px;font-size:10px;border-radius:3px;}
</style></head><body>
<header><h1>&#9741; NETMONITOR PRO</h1>
 <span class="pill" id="pillIp">--</span><span class="pill">netmonitor.local</span><span class="pill" id="pillClk">--:--:--</span></header>
<div id="banner"></div>
<nav>
 <button class="active" data-tab="dash" onclick="tab('dash',this)">Dashboard</button>
 <button data-tab="dev" onclick="tab('dev',this)">Devices</button>
 <button data-tab="wifi" onclick="tab('wifi',this)">WiFi</button>
 <button data-tab="rogue" onclick="tab('rogue',this)">Rogue AP</button>
 <button data-tab="svc" onclick="tab('svc',this)">Services</button>
 <button data-tab="hp" onclick="tab('hp',this)">Honeypot</button>
 <button data-tab="events" onclick="tab('events',this)">Events</button>
 <button data-tab="sys" onclick="tab('sys',this)">System</button>
</nav>
<main>
 <section class="tab show" id="dash">
  <div class="hero">
   <div class="card" id="cNet"><div class="k">Internet</div><div class="v" id="dNet">--</div><div class="sub" id="dNetSub">checked every 30s</div></div>
   <div class="card"><div class="k">Devices online</div><div class="v" id="dDev">--</div><div class="sub" id="dDevSub">--</div></div>
   <div class="card"><div class="k">Who's home</div><div class="v" id="dHome">--</div><div class="sub" id="dHomeSub">press WATCH on a device</div></div>
   <div class="card" id="cAlert"><div class="k">Alerts</div><div class="v" id="dAlert">none</div><div class="sub" id="dAlertSub">ARP / rogue AP / honeypot</div></div>
  </div>
  <h2>People &amp; watched devices</h2>
  <div class="people" id="people"><div class="hint">No watched devices yet. Go to Devices and press WATCH on your phones.</div></div>
  <h2>Recent activity</h2>
  <div class="feed" id="feed"><div class="hint">loading...</div></div>
  <h2>Network</h2>
  <div class="grid mini">
   <div class="card"><div class="k">SSID</div><div class="v" id="dSsid">--</div></div>
   <div class="card"><div class="k">Signal</div><div class="v" id="dRssi">--</div></div>
   <div class="card"><div class="k">Channel</div><div class="v" id="dCh">--</div></div>
   <div class="card"><div class="k">IP</div><div class="v" id="dIp">--</div></div>
   <div class="card"><div class="k">Gateway</div><div class="v" id="dGw">--</div></div>
   <div class="card"><div class="k">Subnet</div><div class="v" id="dMask">--</div></div>
   <div class="card"><div class="k">DNS</div><div class="v" id="dDns">--</div></div>
   <div class="card"><div class="k">Router BSSID</div><div class="v" id="dBssid">--</div></div>
   <div class="card"><div class="k">My MAC</div><div class="v" id="dMac">--</div></div>
   <div class="card"><div class="k">Uptime</div><div class="v" id="dUp">--</div></div>
   <div class="card"><div class="k">Free RAM</div><div class="v" id="dHeap">--</div></div>
   <div class="card"><div class="k">Honeypot hits</div><div class="v" id="dHp">--</div></div>
   <div class="card"><div class="k">Services up</div><div class="v" id="dSvc">--</div></div>
  </div>
  <h2>Signal (RSSI)</h2><canvas id="cRssi" width="600" height="50"></canvas>
 </section>

 <section class="tab" id="dev">
  <h2>LAN Device Inventory</h2>
  <div class="panel">
   First:<input id="dStart" value="1" style="width:55px"> Last:<input id="dEnd" value="254" style="width:55px">
   <button class="act" onclick="devScan()">Scan Network</button><button class="act" onclick="devForget()">Forget All</button><a href="/download/devices.csv" target="_blank"><button class="act">Export CSV</button></a>
   <div class="hint">Last scanned: <span id="devUpdated">never</span> <span id="devStat"></span></div>
  </div>
  <div class="panel">
   <div class="hint">Auto-watch: sweep every <input id="aMin" value="5" style="width:45px"> min (0=off), range .<input id="aStart" value="1" style="width:45px">-.<input id="aEnd" value="254" style="width:45px"> <button class="act sm" onclick="autoSet()">Apply</button> <span id="aState"></span></div>
   <div class="hint">Presence: a device counts as offline/away after <input id="awayMin" value="15" style="width:45px"> min unseen <button class="act sm" onclick="setAway()">Set</button>. Not seen in the last sweeps = <span class="new">idle</span> (amber), not seen for this long = <span class="down">offline</span> (red). WATCH a device to get Discord LEFT/ARRIVED alerts. <span id="presWarn" class="down"></span></div>
   <div class="hint">Behavior: every device learns its normal hours for 7 days, then unusual activity is flagged. Open ports are re-checked every 6 h. Click a device name to see its weekly pattern.</div>
   <div class="hint">Auto-fingerprint on scan: <button class="act sm" onclick="setProbe(1)">ON</button><button class="act sm" onclick="setProbe(0)">OFF</button> <span id="probeState"></span></div>
  </div>
  <div id="whoHome" class="hint"></div>
  <div style="display:flex;gap:14px;align-items:center;flex-wrap:wrap">Filter: <input id="devFilter" placeholder="ip / mac / name / vendor" style="width:220px" oninput="renderDev(lastDevices)">
   <label class="hint"><input type="checkbox" id="hideOff" style="width:auto" onchange="renderDev(lastDevices)"> hide offline</label><span id="devSum" class="sum"></span></div>
  <table id="devTbl"><thead><tr><th>Name</th><th>IP</th><th>MAC</th><th>Vendor</th><th>Status</th><th>Capabilities</th><th></th></tr></thead><tbody></tbody></table>
 </section>

 <section class="tab" id="wifi">
  <h2>WiFi / Channel Analyzer</h2>
  <button class="act" onclick="wifiScan()">Scan Networks</button>
  <div id="chGraph"></div>
  <table id="apTbl"><thead><tr><th>SSID</th><th>Ch</th><th>RSSI</th><th>Sec</th><th>Vendor</th><th>BSSID</th></tr></thead><tbody></tbody></table>
  <h2 style="margin-top:24px">Wi-Fi Environment Log</h2>
  <div class="panel"><div class="hint">Listens to the air every <input id="envMin" value="10" style="width:45px"> min (0 = off) <button class="act sm" onclick="envSet()">Set</button>
   and remembers every network around you: new ones, ones that disappear, channel crowding per hour, and evil twins of your own network.
   2.4 GHz only (the ESP8266 can't hear 5 GHz).</div><div id="envBest" class="hint"></div></div>
  <h2>Channel crowding by hour of day</h2><div class="hint">Brighter = more networks on that channel at that hour (learned over time).</div><div id="envHeat"></div>
  <h2>Networks around you <span id="envCount" style="color:var(--dim)"></span></h2>
  <table id="envTbl"><thead><tr><th>SSID</th><th>Ch</th><th>Signal</th><th>Sec</th><th>Vendor</th><th>First seen</th><th>Last seen</th><th></th></tr></thead><tbody></tbody></table>
 </section>

 <section class="tab" id="rogue">
  <h2>Rogue AP / Evil-Twin Detector</h2>
  <div>Baseline: <b id="homeInfo">--</b> <button class="act" onclick="setHome()">Set current</button></div>
  <button class="act" onclick="rogueScan()">Scan for Impostors</button><div id="rogueOut"></div>
  <h2 style="margin-top:22px">ARP / MITM Watch</h2>
  <div class="hint">Watches the ARP table for man-in-the-middle signs: the gateway's MAC changing, or one IP answered by two MACs. Checked on every device scan.</div>
  <div>Gateway MAC baseline: <b id="arpGw">--</b> <button class="act sm" onclick="arpReset()">Reset baseline</button></div>
  <div id="arpStatus" style="margin-top:8px"></div>
 </section>

 <section class="tab" id="svc">
  <h2>Service / Uptime Monitor</h2>
  Host:<input id="sHost" placeholder="192.168.1.1" onkeydown="if(event.key==='Enter')svcAdd()"> Port:<input id="sPort" value="80" style="width:65px" onkeydown="if(event.key==='Enter')svcAdd()">
  <button class="act" onclick="svcAdd()">Add</button><button class="act" onclick="svcClear()">Clear</button>
  <table id="svcTbl"><thead><tr><th>Host</th><th>Port</th><th>Status</th><th>Latency</th></tr></thead><tbody></tbody></table>
 </section>

 <section class="tab" id="hp">
  <h2>Honeypot</h2>
  Port:<input id="hpPort" value="2323" style="width:75px">
  <button class="act" onclick="hpSet('on')">Start</button><button class="act" onclick="hpSet('off')">Stop</button><span id="hpState">--</span>
  <div class="hint">Probes are logged in the Events tab, repeats are grouped per minute. Stays on after a restart.</div>
 </section>

 <section class="tab" id="events">
  <h2>Event Log</h2>
  <button class="act" onclick="loadEvents()">Refresh</button><a href="/download/log" target="_blank"><button class="act">Download Log</button></a><button class="act" onclick="clearLog()">Clear</button>
  <div class="log" id="evOut"></div>
 </section>

 <section class="tab" id="sys">
  <h2>System</h2>
  <div class="card" style="margin-bottom:12px"><div class="k">LED</div><br><button class="act" onclick="led('on')">On</button><button class="act" onclick="led('off')">Off</button></div>
  <div class="card" style="margin-bottom:12px"><div class="k">Clock UTC offset (hrs)</div><br><input id="tz" value="0" style="width:60px"><button class="act" onclick="setTz()">Apply</button></div>
  <div class="card" style="margin-bottom:12px"><div class="k">Daily Discord summary <span id="sumState" style="color:var(--dim)"></span></div>
   <div class="hint">One message a day: new devices, who was home and for how long, unusual activity, port changes, Wi-Fi news and honeypot hits.</div>
   Send at <input id="sumHour" value="8" style="width:45px">:00 <button class="act" onclick="sumSet(1)">Enable &amp; Save</button><button class="act" onclick="sumSet(0)">Disable</button><button class="act" onclick="sumPrev()">Preview</button><button class="act" onclick="sumSend()">Send now</button>
   <div class="hint">"Send now" sends the summary so far and starts a new 24 h period.</div>
   <div class="log" id="sumOut" style="height:auto;max-height:300px;display:none"></div></div>
  <div class="card" style="margin-bottom:12px"><div class="k">Router Link (device names) <span id="rlinkState" style="color:var(--dim)"></span></div>
   <div class="hint">Pulls real device names from your router's lease endpoint and fills the Name column. Fetched on each scan.</div>
   Host:<input id="rlHost" value="192.168.1.1" style="width:120px"> Port:<input id="rlPort" value="8081" style="width:60px"> Path:<input id="rlPath" value="/cgi-bin/leases" style="width:140px"><br>
   <button class="act" onclick="rlinkSave(1)">Enable &amp; Save</button><button class="act" onclick="rlinkSave(0)">Disable</button></div>
  <div class="card" style="margin-bottom:12px"><div class="k">Discord Alerts <span id="dcState" style="color:var(--dim)"></span></div>
   <div class="hint">Discord channel &rarr; Edit Channel &rarr; Integrations &rarr; Webhooks &rarr; New Webhook &rarr; Copy Webhook URL. Saving sends a test message.</div>
   Webhook URL:<input id="dcUrl" type="password" style="width:60%" placeholder="https://discord.com/api/webhooks/..." autocomplete="off"><button class="act" onclick="dcSave()">Save &amp; Test</button><br>
   <button class="act" onclick="dcTest()">Send test message</button><button class="act" onclick="dcClear()">Remove webhook</button>
   <div class="hint">Safest: put the webhook in secrets.h - a webhook typed here travels over plain HTTP on your LAN. A webhook in secrets.h always wins after a reboot.</div></div>
  <div class="card"><div class="k">Device</div><br><button class="act" onclick="reboot()">Reboot</button><div class="hint">OTA: pick the "netmonitor" network port in Arduino IDE to update over WiFi.</div></div>
 </section>
 <div class="log" id="console"></div>
</main>
<div class="modal" id="bModal" onclick="if(event.target===this)this.classList.remove('show')"><div class="box">
 <h2 id="bTitle">Weekly pattern</h2><div id="bBody"></div>
 <button class="act" onclick="document.getElementById('bModal').classList.remove('show')">Close</button></div></div>
<script>
let rssiHist=[];
function log(m){let c=document.getElementById('console');c.innerHTML+='<span style="color:#466">['+new Date().toLocaleTimeString()+']</span> '+esc(m)+'<br>';c.scrollTop=c.scrollHeight;}
let curTab='dash';
function showTab(id){let el=document.getElementById(id);if(!el)return;curTab=id;document.querySelectorAll('.tab').forEach(t=>t.classList.remove('show'));el.classList.add('show');document.querySelectorAll('nav button').forEach(x=>x.classList.remove('active'));let btn=document.querySelector('nav button[data-tab="'+id+'"]');if(btn)btn.classList.add('active');if(id==='events')loadEvents();if(id==='dev')devList();if(id==='wifi')envLoad();}
function tab(id,b){if(location.hash!=='#'+id)location.hash=id;else showTab(id);}
window.addEventListener('hashchange',()=>showTab((location.hash||'#dash').slice(1)));
function getJ(u){return fetch(u,{headers:{'X-NM':'1'},credentials:'same-origin'}).then(r=>{if(!r.ok)throw new Error('HTTP '+r.status);return r.json();});}
function seen(ts){if(!ts||ts<100000)return '-';let d=new Date(ts*1000);return d.toLocaleTimeString();}
function spark(cid,arr,col){let c=document.getElementById(cid);if(!c)return;let x=c.getContext('2d'),w=c.width,h=c.height;x.clearRect(0,0,w,h);if(arr.length<2)return;let mx=Math.max.apply(null,arr),mn=Math.min.apply(null,arr);if(mx===mn){mx++;mn--;}x.strokeStyle=col;x.lineWidth=2;x.shadowColor=col;x.shadowBlur=6;x.beginPath();arr.forEach((v,i)=>{let px=i/(arr.length-1)*w,py=h-((v-mn)/(mx-mn))*(h-6)-3;i?x.lineTo(px,py):x.moveTo(px,py);});x.stroke();}

function refresh(){getJ('/api/status?v='+curTab).then(d=>{
 document.getElementById('pillIp').textContent=d.ip;document.getElementById('pillClk').textContent=d.time;
 document.getElementById('dSsid').textContent=d.ssid;document.getElementById('dIp').textContent=d.ip;
 document.getElementById('dRssi').textContent=d.rssi+' dBm';document.getElementById('dCh').textContent=d.channel;
 document.getElementById('dGw').textContent=d.gw;document.getElementById('dMask').textContent=d.mask;document.getElementById('dDns').textContent=d.dns;document.getElementById('dBssid').textContent=d.bssid;document.getElementById('dMac').textContent=d.mac;
 document.getElementById('dDev').textContent=d.devOnline+' / '+d.devCount;document.getElementById('dDevSub').textContent=(d.devIdle?d.devIdle+' idle \u00b7 ':'')+(d.devCount-d.devOnline-(d.devIdle||0))+' offline'+(d.autoMin>0?' \u00b7 auto-scan every '+d.autoMin+' min':' \u00b7 auto-scan OFF');
 document.getElementById('dUp').textContent=d.uptime;
 let ca=document.getElementById('cAlert'),al=d.arpAlert?('ARP: '+d.arpMsg):(d.alarm?d.lastAlert:'');document.getElementById('dAlert').textContent=al?'ALERT':'none';document.getElementById('dAlertSub').textContent=al||'ARP / rogue AP / honeypot';ca.className='card'+(al?' bad':'');document.getElementById('dHeap').textContent=(d.heap/1024).toFixed(1)+' KB'+(d.maxBlk?(' (largest '+(d.maxBlk/1024).toFixed(1)+')'):'');
 document.getElementById('dHp').textContent=d.hpHits;
 document.getElementById('dSvc').textContent=d.svcUp+'/'+d.svcTotal;
 document.getElementById('hpState').textContent=d.hpEnabled?('RUNNING :'+d.hpPort):'stopped';
 document.getElementById('homeInfo').textContent=d.homeSsid?(d.homeSsid+' / '+d.homeBssid):'(not set)';
 let du=document.getElementById('devUpdated');if(du)du.textContent=d.lastScan>100000?new Date(d.lastScan*1000).toLocaleString():'never';
 let as=document.getElementById('aState');if(as&&as.textContent===''){as.textContent=d.autoMin>0?('ON - every '+d.autoMin+' min'):'off';document.getElementById('aMin').value=d.autoMin;}
 let dn=document.getElementById('dNet');if(dn){dn.textContent=d.netUp?'UP':'DOWN';document.getElementById('cNet').className='card'+(d.netUp?'':' bad');}
 let ss=document.getElementById('sumState');if(ss&&ss.textContent===''){ss.textContent=d.sumOn?('(on, '+d.sumHour+':00)'):'(off)';document.getElementById('sumHour').value=d.sumHour;document.getElementById('envMin').value=d.envMin;}
 let ps=document.getElementById('probeState');if(ps&&ps.textContent==='')ps.textContent=d.autoProbe?'ON':'OFF';
 let ag=document.getElementById('arpGw');if(ag)ag.textContent=d.gwMac||'(not set)';
 let ast=document.getElementById('arpStatus');if(ast)ast.innerHTML=d.arpAlert?('<span class="alert">&#9888; ALERT: '+esc(d.arpMsg)+'</span>'):'<span class="ok">&#10003; No ARP anomalies</span>';
 let rl=document.getElementById('rlinkState');if(rl)rl.textContent=d.rLink?'(on)':'(off)';
 let dc=document.getElementById('dcState');if(dc)dc.textContent=d.dcSrc==='secrets'?'(set in secrets.h)':(d.dcSet?'(set from dashboard)':'(not set)');
 let b=document.getElementById('banner');if(d.alarm){b.style.display='block';b.textContent='\u26A0 '+d.lastAlert;}else b.style.display='none';
 rssiHist.push(d.rssi);if(rssiHist.length>60)rssiHist.shift();spark('cRssi',rssiHist,'#00ff9c');

}).catch(()=>{});}

function devScan(){let s=document.getElementById('dStart').value,e=document.getElementById('dEnd').value;document.getElementById('devStat').textContent='Scanning .'+s+'-.'+e+' (ARP sweep)...';log('Device scan...');getJ('/api/devscan?start='+s+'&end='+e).then(d=>{document.getElementById('devStat').textContent=' \u00b7 found '+d.devices.length+' device(s), resolving names...';renderDev(d.devices);presHdr(d);log('Scan done: '+d.devices.length+' devices. Resolving names...');let n=0;let t=setInterval(()=>{devList();if(++n>=15)clearInterval(t);},4000);});}
function devList(){return getJ('/api/devlist').then(d=>{renderDev(d.devices);presHdr(d);people(d.devices);return d;});}
function esc(t){return String(t==null?'':t).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'})[c]);}
function nmOf(x){return x.name||x.host||x.ip;}
function people(ds){let w=ds.filter(x=>x.watch),el=document.getElementById('people');
 let home=w.filter(x=>x.online||x.idle);document.getElementById('dHome').textContent=w.length?(home.length+' / '+w.length):'--';
 document.getElementById('dHomeSub').textContent=w.length?(home.length?home.map(nmOf).join(', '):'nobody home'):'press WATCH on a device';
 if(!w.length){el.innerHTML='<div class="hint">No watched devices yet. Go to Devices and press WATCH on your phones.</div>';return;}
 el.innerHTML=w.map(x=>'<div class="person'+(x.online||x.idle?'':' away')+'"><div class="n">'+esc(nmOf(x))+'</div><div class="s">'+(x.idle?('&#9679; HOME <span class="new">(idle, seen '+agoStr(x.last)+')</span>'):x.online?('&#9679; HOME'+(x.since>100000?' since '+seen(x.since):'')):('&#9675; AWAY \u00b7 last seen '+agoStr(x.last)))+'</div><div class="hint">'+x.ip+'</div></div>').join('');}
function feed(){getJ('/api/events').then(d=>{let el=document.getElementById('feed');if(!d.events.length){el.innerHTML='<div class="hint">(no events yet)</div>';return;}
 el.innerHTML=d.events.slice(0,12).map(e=>{let p=e.split('|');return '<div><span class="t">'+esc(p[0])+'</span><span class="tag '+esc(p[1]||'')+'">'+esc(p[1]||'')+'</span>'+esc(p.slice(2).join('|'))+'</div>';}).join('');});}
function behav(mac){getJ('/api/behav?mac='+encodeURIComponent(mac)).then(b=>{let d=lastDevices.find(x=>x.mac===mac)||{mac:mac,ip:''};
 document.getElementById('bTitle').textContent='Weekly pattern: '+nmOf(d);
 let days=['Sun','Mon','Tue','Wed','Thu','Fri','Sat'],order=[1,2,3,4,5,6,0],col=['#0a1a14','rgba(0,255,156,.22)','rgba(0,255,156,.5)','rgba(0,255,156,.9)'];
 let h='<div class="hint">'+(b.learn>0?('Still learning: '+b.learn+' day(s) to go. Unusual-activity alerts start after 7 days.'):('Learned. Brighter = more reliably online in that hour. Coming online in a dark area, or an always-on device going offline, is flagged.'+(b.aon>=150?' This device counts as <b>always on</b>.':'')))+'</div>';
 h+='<div class="heat" style="grid-template-columns:34px repeat(24,1fr)"><div></div>';for(let i=0;i<24;i++)h+='<div style="text-align:center">'+(i%3?'':i)+'</div>';
 order.forEach(dw=>{h+='<div>'+days[dw]+'</div>';for(let hr=0;hr<24;hr++){let sl=dw*24+hr,v=0;if(b.v){let by=parseInt(b.v.substr((sl>>2)*2,2),16);v=(by>>((sl&3)*2))&3;}
  h+='<div class="'+(sl===b.slot?'cur':'')+'" style="background:'+col[v]+'" title="'+days[dw]+' '+hr+':00 score '+v+'/3"></div>';}});
 h+='</div><div class="hint">Outlined cell = now. '+esc(d.ip||'')+' &middot; '+esc(d.vendor||'')+'</div>';
 h+='<h2 style="margin-top:12px">Open ports</h2>'+(capChips(d.caps,d.ports)||'<span class="dim">none found</span>')+'<div class="hint">'+(b.probed>100000?('Last checked '+agoStr(b.probed)+', re-checked every 6 h. New ports trigger an alert.'):'Not checked since boot yet.')+'</div>';
 document.getElementById('bBody').innerHTML=h;document.getElementById('bModal').classList.add('show');});}
function envSet(){let m=document.getElementById('envMin').value;getJ('/api/envset?min='+m).then(()=>{log('Wi-Fi log: every '+m+' min');setTimeout(envLoad,6000);});}
function trustAp(b,on){getJ('/api/wifitrust?bssid='+encodeURIComponent(b)+'&on='+on).then(()=>{log((on?'Trusted ':'Untrusted ')+b);envLoad();});}
function envLoad(){getJ('/api/wifienv').then(e=>{let mx=1;e.heat.forEach(r=>r.forEach(v=>{if(v>mx)mx=v;}));
 let h='<div class="heat" style="grid-template-columns:40px repeat(24,1fr)"><div></div>';for(let i=0;i<24;i++)h+='<div style="text-align:center">'+(i%3?'':i)+'</div>';
 for(let c=0;c<13;c++){h+='<div'+(c+1===e.cur?' style="color:var(--amber)"':'')+'>ch '+(c+1)+'</div>';for(let hr=0;hr<24;hr++){let v=e.heat[hr][c];h+='<div style="background:'+(v?'rgba(0,255,156,'+(0.12+0.85*v/mx).toFixed(2)+')':'#0a1a14')+'" title="ch '+(c+1)+' @ '+hr+':00 ~'+(v/4).toFixed(1)+' networks"></div>';}}
 document.getElementById('envHeat').innerHTML=h+'</div>';
 document.getElementById('envBest').innerHTML=e.best?('Quietest of 1/6/11 over the whole day: <b class="ok">channel '+e.best+'</b> &middot; you are on channel '+e.cur+(e.best!==e.cur?' (consider switching the 2.4 GHz band in your router)':' (good choice)')):'Collecting data...';
 let now=Math.floor(Date.now()/1000),rows=e.aps.slice().sort((a,b)=>(b.twin-a.twin)||(b.home-a.home)||(b.rssi-a.rssi));document.getElementById('envCount').textContent='('+rows.length+')';
 document.querySelector('#envTbl tbody').innerHTML=rows.map(a=>{let fresh=a.first>100000&&now-a.first<86400,stale=a.last>100000&&now-a.last>3600;
  let st=a.home?'<span class="badge">YOURS</span>':(a.twin?(a.trusted?'<span class="badge">trusted</span> <button class="act sm" onclick="trustAp(\''+a.b+'\',0)">Untrust</button>':'<span class="badge bad">EVIL TWIN?</span> <button class="act sm" onclick="trustAp(\''+a.b+'\',1)">Trust</button>'):(fresh?'<span class="badge warn">NEW</span>':''));
  return '<tr class="'+(a.twin&&!a.trusted?'flag':'')+(stale?' off':'')+'"><td>'+(a.ssid?esc(a.ssid):'<i class="dim">(hidden)</i>')+'</td><td>'+a.ch+'</td><td>'+(a.rssi?a.rssi+' dBm':'-')+'</td><td>'+a.enc+'</td><td>'+esc(a.vendor)+'</td><td>'+(a.first>100000?new Date(a.first*1000).toLocaleString():'-')+'</td><td>'+agoStr(a.last)+'</td><td style="white-space:nowrap">'+st+'</td></tr>';}).join('');});}
function sumSet(on){let h=document.getElementById('sumHour').value;getJ('/api/sumset?on='+on+'&hour='+h).then(()=>{log('Daily summary '+(on?'ON at '+h+':00':'OFF'));document.getElementById('sumState').textContent=on?('(on, '+h+':00)'):'(off)';});}
function sumPrev(){getJ('/api/sumnow').then(d=>{let o=document.getElementById('sumOut');o.style.display='block';o.textContent=d.text;});}
function sumSend(){if(!confirm('Send the summary now? This starts a new 24 h period.'))return;getJ('/api/sumnow?send=1').then(d=>log(d.ok?'Summary sent to Discord.':'Summary send failed (will retry in 5 min).'));}
let dashTick=0;
setInterval(()=>{if(curTab!=='dash')return;if(dashTick%2===0)devList();if(dashTick%4===0)feed();dashTick++;},2500);
let awaySet=false;
function presHdr(d){let w=d.devices.filter(x=>x.watch);let nm=x=>esc(x.name||x.host||x.ip);
 let el=document.getElementById('whoHome');el.innerHTML=w.length?('<span class="up">Home:</span> '+(w.filter(x=>x.online||x.idle).map(nm).join(', ')||'nobody')+' &nbsp; <span class="down">Away:</span> '+(w.filter(x=>!x.online&&!x.idle).map(nm).join(', ')||'nobody')):'';
 if(!awaySet&&d.awayMin){document.getElementById('awayMin').value=d.awayMin;awaySet=true;}
 document.getElementById('presWarn').textContent=(w.length&&!(d.autoMin>0))?'Auto-watch is off - presence needs it ON (e.g. every 2-5 min)':'';}
function setAway(){let m=document.getElementById('awayMin').value;getJ('/api/awaymin?min='+m).then(()=>log('Away threshold: '+m+' min'));}
function watch(mac,on){getJ('/api/devwatch?mac='+encodeURIComponent(mac)+'&on='+on).then(()=>{log((on?'Watching ':'Unwatched ')+mac);devList();});}
function devForget(){if(confirm('Forget all known devices?'))getJ('/api/devforget').then(()=>{log('Device memory cleared.');devList();});}
function autoSet(){let m=document.getElementById('aMin').value,s=document.getElementById('aStart').value,e=document.getElementById('aEnd').value;getJ('/api/autoscan?min='+m+'&start='+s+'&end='+e).then(()=>{log('Auto-watch: every '+m+' min');document.getElementById('aState').textContent=m>0?('ON - every '+m+' min'):'off';});}
let lastDevices=[];
function agoStr(ts){if(!ts||ts<100000)return '-';let s=Math.floor(Date.now()/1000)-ts;if(s<0)s=0;if(s<60)return s+'s ago';if(s<3600)return Math.floor(s/60)+'m ago';if(s<86400)return Math.floor(s/3600)+'h ago';return Math.floor(s/86400)+'d ago';}
function presence(ts){if(!ts||ts<100000)return '<span class="dim">-</span>';let s=Math.floor(Date.now()/1000)-ts;return (s<600?'<span class="up">\u25CF online</span>':'<span class="down">\u25CB</span>')+' <span class="dim">'+agoStr(ts)+'</span>';}
function capChips(s,ports){if(!s&&!ports)return '';let h=s?s.split(',').map(c=>'<span class="cap">'+esc(c)+'</span>').join(''):'';if(ports)h+='<div class="hint">ports: '+esc(ports)+'</div>';return h;}
function ipNum(ip){return ip.split('.').reduce((a,b)=>a*256+(+b),0);}
function renderDev(ds){lastDevices=ds;let f=(document.getElementById('devFilter').value||'').toLowerCase(),hide=document.getElementById('hideOff').checked;let tb=document.querySelector('#devTbl tbody');let on=ds.filter(d=>d.online).length,idl=ds.filter(d=>d.idle).length;document.getElementById('devSum').innerHTML='<span class="up">'+on+' online</span> &middot; <span class="new">'+idl+' idle</span> &middot; <span class="down">'+(ds.length-on-idl)+' offline</span> &middot; '+ds.filter(d=>d.watch).length+' watched';
 let rows=ds.slice().sort((a,b)=>(b.watch-a.watch)||((b.online*2+b.idle)-(a.online*2+a.idle))||(ipNum(a.ip)-ipNum(b.ip)));let h='';
 rows.forEach(d=>{let shown=d.name||d.host||'';let hay=(d.ip+' '+d.mac+' '+shown+' '+d.vendor).toLowerCase();if(f&&hay.indexOf(f)<0)return;if(hide&&!d.online&&!d.idle)return;
 let fresh=d.isNew&&d.first>100000&&(Math.floor(Date.now()/1000)-d.first<300);
 let nm=(d.watch?'<span class="up">&#9733;</span> ':'')+'<a class="nm" onclick="behav(\''+esc(d.mac)+'\')">'+(d.name?esc(d.name):(d.host?('<span class="ok">'+esc(d.host)+'</span>'):'<span class="dim">(unnamed)</span>'))+'</a>'+(d.unusual?'<span class="badge warn">UNUSUAL</span>':(d.learn>0?'<span class="badge lrn">learning '+d.learn+'d</span>':''));
 let st=d.online?('<span class="dot on"></span><span class="up">online</span> <span class="dim">'+agoStr(d.last)+'</span>'):d.idle?('<span class="dot idle"></span><span class="new">idle</span> <span class="dim">seen '+agoStr(d.last)+'</span>'):('<span class="dot off"></span><span class="down">'+(d.watch?'away':'offline')+'</span> <span class="dim">'+agoStr(d.last)+'</span>');
 h+='<tr class="'+(fresh?'new':'')+(d.online||d.idle?'':' off')+'"><td>'+nm+'</td><td>'+d.ip+'</td><td>'+d.mac+'</td><td>'+esc(d.vendor)+(fresh?' <b>NEW</b>':'')+'</td><td style="white-space:nowrap">'+st+'</td><td id="cap_'+d.ip.replace(/\./g,'_')+'">'+capChips(d.caps,d.ports)+'</td><td style="white-space:nowrap"><button class="act sm" onclick="probe(\''+d.ip+'\')">Probe</button> <button class="act sm" onclick="rename(\''+d.mac+'\')">Rename</button> <button class="act sm" onclick="wol(\''+d.mac+'\')">Wake</button> <button class="act sm" onclick="watch(\''+d.mac+'\','+(d.watch?0:1)+')">'+(d.watch?'Unwatch':'Watch')+'</button></td></tr>';});tb.innerHTML=h;}
function rename(mac){let n=prompt('Name for '+mac+':');if(n===null)return;getJ('/api/devname?mac='+encodeURIComponent(mac)+'&name='+encodeURIComponent(n)).then(()=>{log('Renamed '+mac);devList();});}
function wol(mac){getJ('/api/wol?mac='+encodeURIComponent(mac)).then(d=>log(d.ok?('Wake packet sent to '+mac):('WoL error: '+(d.error||'?'))));}
function setProbe(on){getJ('/api/autoprobe?on='+on).then(()=>{log('Auto-fingerprint '+(on?'ON':'OFF'));document.getElementById('probeState').textContent=on?'ON':'OFF';});}
function probe(ip){let cell=document.getElementById('cap_'+ip.replace(/\./g,'_'));cell.textContent='...';getJ('/api/devprobe?ip='+ip).then(d=>{if(!d.caps.length&&!d.ports.length){cell.innerHTML='<span class="dim">no open ports</span>';return;}let h=d.caps.map(c=>'<span class="cap">'+esc(c)+'</span>').join('');h+='<div class="hint">ports: '+esc(d.ports.join(', '))+'</div>';cell.innerHTML=h;log(ip+': '+d.caps.join(', '));});}

function wifiScan(){log('Scanning WiFi...');getJ('/api/wifiscan').then(d=>{let tb=document.querySelector('#apTbl tbody');tb.innerHTML='';d.aps.forEach(a=>{let weak=(a.enc==='OPEN'||a.enc==='WEP');tb.innerHTML+='<tr class="'+(weak?'flag':'')+'"><td>'+(a.ssid?esc(a.ssid):'<i>(hidden)</i>')+'</td><td>'+a.ch+'</td><td>'+a.rssi+'</td><td>'+esc(a.enc)+(weak?' &#9888;':'')+'</td><td>'+esc(a.vendor)+'</td><td>'+esc(a.bssid)+'</td></tr>';});let mx=1;d.channels.forEach(c=>{if(c>mx)mx=c;});let g='';for(let i=1;i<=14;i++){let w=Math.round(d.channels[i-1]/mx*100);g+='<div class="chrow"><span class="lbl">ch '+i+'</span><div class="bar" style="width:'+w+'%"></div><span>'+d.channels[i-1]+'</span></div>';}let best=1,bestN=1e9;[1,6,11].forEach(ch=>{if(d.channels[ch-1]<bestN){bestN=d.channels[ch-1];best=ch;}});document.getElementById('chGraph').innerHTML='<div class="hint">Recommended channel (least busy of 1/6/11): <b class="ok">'+best+'</b></div>'+g;log('Found '+d.aps.length+' nets.');});}
function setHome(){getJ('/api/rogue/sethome').then(d=>{log('Baseline: '+d.ssid);refresh();});}
function rogueScan(){log('Hunting evil twins...');getJ('/api/rogue').then(d=>{if(!d.home){document.getElementById('rogueOut').innerHTML='<p class="hint">Set baseline first.</p>';return;}let o='<p>Baseline: <b>'+esc(d.home)+'</b></p>';if(!d.impostors.length)o+='<p class="ok">&#10003; No impostors.</p>';else{o+='<p class="alert">&#9888; '+d.impostors.length+' EVIL TWIN(S)</p><table><thead><tr><th>SSID</th><th>BSSID</th><th>Ch</th><th>RSSI</th></tr></thead><tbody>';d.impostors.forEach(a=>o+='<tr class="flag"><td>'+esc(a.ssid)+'</td><td>'+esc(a.bssid)+'</td><td>'+a.ch+'</td><td>'+a.rssi+'</td></tr>');o+='</tbody></table>';}document.getElementById('rogueOut').innerHTML=o;});}
function svcAdd(){let h=document.getElementById('sHost').value,p=document.getElementById('sPort').value;if(!h)return;getJ('/api/svc/add?host='+encodeURIComponent(h)+'&port='+p).then(d=>{if(d.full){log('Service list is FULL (16 max) - remove one first.');}else{log('Added '+h);}svcList();});}
function svcClear(){getJ('/api/svc/clear').then(svcList);}
function svcList(){getJ('/api/svc/list').then(d=>{let tb=document.querySelector('#svcTbl tbody');tb.innerHTML='';d.svc.forEach(s=>tb.innerHTML+='<tr><td>'+esc(s.host)+'</td><td>'+s.port+'</td><td class="'+(s.state==1?'up':'down')+'">'+(s.state==1?'UP':(s.state==0?'DOWN':'...'))+'</td><td>'+(s.ms>=0?s.ms+' ms':'-')+'</td></tr>');});}
function hpSet(s){let p=document.getElementById('hpPort').value;getJ('/api/honeypot?state='+s+'&port='+p).then(d=>{log(d.ok?'Honeypot '+s:'Honeypot not started: '+d.error);refresh();});}

function loadEvents(){getJ('/api/events').then(d=>document.getElementById('evOut').textContent=d.events.length?d.events.join('\n'):'(no events)');}
function clearLog(){getJ('/api/log/clear').then(()=>{log('Cleared');loadEvents();});}
function led(s){getJ('/api/led?state='+s).then(()=>log('LED '+s));}
function setTz(){let h=document.getElementById('tz').value;getJ('/api/tz?h='+h).then(()=>log('TZ set'));}
function dcSave(){let el=document.getElementById('dcUrl'),u=el.value.trim();if(!u){log('Paste the webhook URL first.');return;}getJ('/api/discord?url='+encodeURIComponent(u)).then(d=>{el.value='';log(d.ok?'Discord saved - test message sent.':('Discord: '+(d.error||'failed')));refresh();});}
function dcTest(){log('Sending Discord test...');getJ('/api/discord?test=1').then(d=>log(d.ok?'Test message sent - check your channel.':('Discord test failed: '+(d.error||'?'))));}
function dcClear(){if(!confirm('Remove the saved Discord webhook from the board?'))return;getJ('/api/discord?clear=1').then(()=>{log('Discord webhook removed.');refresh();});}
function arpReset(){getJ('/api/arpreset').then(()=>log('ARP baseline reset.'));}
function rlinkSave(en){let h=document.getElementById('rlHost').value,p=document.getElementById('rlPort').value,pa=document.getElementById('rlPath').value;getJ('/api/rlink?en='+en+'&host='+encodeURIComponent(h)+'&port='+p+'&path='+encodeURIComponent(pa)).then(()=>{log('Router Link '+(en?'enabled':'disabled')+'.');if(en){log('Run a scan to pull names.');}});}
function reboot(){if(confirm('Reboot?'))getJ('/api/reboot').then(()=>log('Rebooting'));}
setInterval(refresh,2000);
setInterval(()=>{if(document.getElementById('svc').classList.contains('show'))svcList();},4000);
window.onload=()=>{showTab((location.hash||'#dash').slice(1));refresh();devList();feed();log('NetMonitor PRO online.');};
</script></body></html>
)rawliteral";
