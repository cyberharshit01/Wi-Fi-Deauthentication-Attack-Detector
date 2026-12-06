/*
  ESP32 Deauth Detector - App-style dashboard (passive / detection only)

  1. Upload this sketch.
  2. Connect phone to Wi-Fi "DeauthDetector" (password in AP_PASS).
  3. Open http://192.168.4.1 and use "Add to Home Screen" for an app-like icon.

  Threshold, home channel and Auto-scan are changed from the app's Settings tab (saved on the ESP32).
  AUTO-SCAN: the detector stays on its home channel (where the dashboard Wi-Fi runs),
  then briefly sweeps every other channel (1-13) so it can catch attacks on any channel.
  Green LED heartbeat = monitoring; red LED + buzzer = suspected event.
  Serial: 115200 baud
*/

#include <WiFi.h>
#include <WebServer.h>
#include <Preferences.h>
#include "esp_wifi.h"

// ---------- Settings ----------
#define RED_LED_PIN      4
#define GREEN_LED_PIN    2
#define BUZZER_PIN       18
#define AP_SSID          "DeauthDetector"
#define AP_PASS          "detector123"   // min 8 characters
#define DEFAULT_CHANNEL  6               // can be changed later in the app
#define DEFAULT_THR      8               // can be changed later in the app
#define WINDOW_MS        1000
#define ALERT_HOLD_MS    30000
#define HIST_LEN         60
#define LOG_LEN          30
#define SRC_LEN          12
#define DEFAULT_SCAN     1               // 1 = scan all channels (toggle in the app)
#define HOME_MS          2000            // time on the home channel between sweeps
#define SCAN_DWELL_MS    100             // time spent listening on each other channel
// ------------------------------

typedef struct {
  uint16_t frame_ctrl, duration;
  uint8_t addr1[6], addr2[6], addr3[6];
  uint16_t seq_ctrl;
} wifi_mgmt_hdr_t;

struct SourceEntry {
  uint8_t mac[6];
  uint32_t count;
  int8_t rssi;
  uint8_t ch;
  unsigned long lastSeen;
  bool used;
};

struct LogEntry {
  uint32_t t;
  uint16_t deauth, disassoc;
  int8_t rssi;
  uint8_t src[6], dst[6], bssid[6];
  bool alert;
  uint8_t ch;
};

WebServer server(80);
Preferences prefs;
portMUX_TYPE mux = portMUX_INITIALIZER_UNLOCKED;

int thr = DEFAULT_THR, chan = DEFAULT_CHANNEL;
bool applyCh = false;
bool autoScan = DEFAULT_SCAN;
enum Phase { PH_HOME, PH_SWEEP };
Phase phase = PH_HOME;
int scanCh = 0;
unsigned long phaseAt = 0, winAt = 0;
volatile uint8_t cChan = 1;
uint32_t chCount[13] = {0};
unsigned long chAlertAt[13] = {0};
uint8_t lastAttackChan = 0;
uint32_t secTotal = 0, secRssiN = 0;
int32_t secRssiSum = 0;
unsigned long applyAt = 0;

volatile uint32_t cDeauth = 0, cDisassoc = 0, rssiN = 0;
volatile int32_t rssiSum = 0;
uint8_t cSrc[6], cDst[6], cBssid[6];

uint16_t histFrames[HIST_LEN];
int8_t histRssi[HIST_LEN];
int histHead = 0, histFilled = 0;
LogEntry logBuf[LOG_LEN];
SourceEntry sources[SRC_LEN];
int logHead = 0, logCount = 0;

unsigned long windowStart = 0, lastAlertTime = 0;
bool alertActive = false, hasAttackRssi = false, buzzerMuted = false;
uint32_t totalAlerts = 0, totalFrames = 0;
float attackRssi = 0;

void IRAM_ATTR trackSource(const uint8_t *mac, int8_t rssi, uint8_t channel) {
  int slot = -1, oldest = 0;
  unsigned long oldestSeen = 0xFFFFFFFFUL;
  for (int i = 0; i < SRC_LEN; i++) {
    if (sources[i].used && memcmp(sources[i].mac, mac, 6) == 0) { slot = i; break; }
    if (!sources[i].used) { slot = i; break; }
    if (sources[i].lastSeen < oldestSeen) { oldestSeen = sources[i].lastSeen; oldest = i; }
  }
  if (slot < 0) slot = oldest;
  if (!sources[slot].used || memcmp(sources[slot].mac, mac, 6) != 0) {
    memcpy(sources[slot].mac, mac, 6);
    sources[slot].count = 0;
    sources[slot].used = true;
  }
  sources[slot].count++;
  sources[slot].rssi = rssi;
  sources[slot].ch = channel;
  sources[slot].lastSeen = millis();
}

void IRAM_ATTR snifferCallback(void *buf, wifi_promiscuous_pkt_type_t type) {
  if (type != WIFI_PKT_MGMT) return;
  const wifi_promiscuous_pkt_t *pkt = (wifi_promiscuous_pkt_t *)buf;
  const wifi_mgmt_hdr_t *hdr = (const wifi_mgmt_hdr_t *)pkt->payload;
  uint8_t ftype = (hdr->frame_ctrl >> 2) & 0x03;
  uint8_t sub = (hdr->frame_ctrl >> 4) & 0x0F;
  if (ftype != 0 || (sub != 0x0C && sub != 0x0A)) return;  // deauth / disassoc

  portENTER_CRITICAL_ISR(&mux);
  if (sub == 0x0C) cDeauth++; else cDisassoc++;
  rssiSum += pkt->rx_ctrl.rssi;
  rssiN++;
  cChan = pkt->rx_ctrl.channel;
  memcpy(cDst, hdr->addr1, 6);
  memcpy(cSrc, hdr->addr2, 6);
  memcpy(cBssid, hdr->addr3, 6);
  trackSource(hdr->addr2, pkt->rx_ctrl.rssi, pkt->rx_ctrl.channel);
  portEXIT_CRITICAL_ISR(&mux);
}

String macStr(const uint8_t *m) {
  char b[18];
  snprintf(b, sizeof(b), "%02X:%02X:%02X:%02X:%02X:%02X", m[0], m[1], m[2], m[3], m[4], m[5]);
  return String(b);
}

void closeWindow(unsigned long now, uint32_t minFrames) {
  uint32_t d, a, n;
  int32_t sum;
  uint8_t ch, src[6], dst[6], bssid[6];
  portENTER_CRITICAL(&mux);
  d = cDeauth; a = cDisassoc; n = rssiN; sum = rssiSum; ch = cChan;
  memcpy(src, cSrc, 6); memcpy(dst, cDst, 6); memcpy(bssid, cBssid, 6);
  cDeauth = 0; cDisassoc = 0; rssiN = 0; rssiSum = 0;
  portEXIT_CRITICAL(&mux);

  uint32_t total = d + a;
  int8_t avg = n ? (int8_t)(sum / (int32_t)n) : 0;
  secTotal += total; secRssiSum += sum; secRssiN += n;
  if (total == 0) return;

  totalFrames += total;
  if (ch >= 1 && ch <= 13) chCount[ch - 1] += total;
  bool isAlert = total >= minFrames;
  LogEntry &e = logBuf[logHead];
  e.t = now; e.deauth = d; e.disassoc = a; e.rssi = avg; e.alert = isAlert; e.ch = ch;
  memcpy(e.src, src, 6); memcpy(e.dst, dst, 6); memcpy(e.bssid, bssid, 6);
  logHead = (logHead + 1) % LOG_LEN;
  if (logCount < LOG_LEN) logCount++;

  if (isAlert) {
    alertActive = true;
    lastAlertTime = now;
    lastAttackChan = ch;
    if (ch >= 1 && ch <= 13) chAlertAt[ch - 1] = now;
    totalAlerts++;
    attackRssi = hasAttackRssi ? (0.7f * attackRssi + 0.3f * avg) : avg;
    hasAttackRssi = true;
    Serial.printf("ATTACK on channel %u: deauth %u, disassoc %u, RSSI %d dBm, BSSID %s\n", ch, d, a, avg, macStr(bssid).c_str());
  }
}

// ---------- Web app ----------
const char PAGE[] PROGMEM = R"rawliteral(
<!DOCTYPE html><html><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<meta name="theme-color" content="#0f1419">
<meta name="apple-mobile-web-app-capable" content="yes">
<meta name="mobile-web-app-capable" content="yes">
<meta name="apple-mobile-web-app-title" content="Deauth">
<link rel="manifest" href="/manifest.json"><link rel="icon" href="/icon.svg">
<title>Deauth Detector</title>
<style>
*{box-sizing:border-box}
:root{--bg:#070d18;--panel:#0d1625;--panel2:#101c2d;--line:#1b2a40;--text:#e8eef8;--muted:#8b9ab0;--blue:#2878ee;--red:#ef4444;--green:#22c55e;--orange:#f59e0b;--purple:#8b5cf6}
body{font-family:Inter,system-ui,-apple-system,sans-serif;background:var(--bg);color:var(--text);margin:0;padding:0 22px 28px 242px;-webkit-tap-highlight-color:transparent;min-height:100vh}
#sidebar{position:fixed;left:0;top:0;bottom:0;width:218px;background:#091321;border-right:1px solid #17253a;padding:20px 14px;z-index:8;display:flex;flex-direction:column}
.brand{font-size:19px;font-weight:800;letter-spacing:.5px;padding:0 13px 28px;color:#f2f5ff}.brand i{display:inline-grid;place-items:center;background:#6d4be8;border-radius:9px;width:29px;height:29px;margin-right:9px;font-style:normal}
#sidebar nav{display:flex;flex-direction:column;gap:7px;position:static;background:transparent;border:0;padding:0}
#sidebar nav button{flex:none;width:100%;display:flex;flex-direction:row;justify-content:flex-start;align-items:center;gap:13px;text-align:left;padding:13px 12px;border:0;border-radius:9px;background:transparent;color:#9aa9bd;font-size:13px;font-weight:600}
#sidebar nav button span{font-size:17px;width:22px;text-align:center}
#sidebar nav button.on{background:#29205a;color:#c7baff}
.sidefoot{margin-top:auto;border:1px solid #1b2a40;background:#0d1928;border-radius:10px;padding:13px;font-size:12px;color:#8b9ab0}.sidefoot b{color:#4ade80;display:block;margin-top:6px}
.topbar{height:58px;display:flex;align-items:center;justify-content:space-between;border-bottom:1px solid #17253a;margin:0 0 20px;color:#9aa9bd;font-size:13px}
.topbar .search{background:#0c1727;border:1px solid #1b2a40;border-radius:9px;padding:9px 14px;min-width:220px}
h1{font-size:23px;letter-spacing:-.4px;margin:0 0 18px;font-weight:750;color:#f0f4fc}
#status{margin:0 0 14px;padding:9px 13px;border-radius:8px;font-weight:700;font-size:12px;background:#263246;color:#dbeafe}
.ok{background:#103b2a!important;color:#86efac!important}.bad{background:#651c27!important;color:#fecaca!important;animation:p 1s infinite}
@keyframes p{50%{opacity:.7}}
.card,.t{background:var(--panel);border:1px solid #17263b;border-radius:11px;padding:16px;margin:0;box-shadow:0 8px 22px #0002}
h2{font-size:14px;margin:0 0 14px;color:#dce6f5;display:flex;justify-content:space-between;align-items:center;font-weight:650}
.grid{display:grid;grid-template-columns:repeat(5,minmax(0,1fr));gap:12px;margin:0 0 14px}
.t{min-height:112px;position:relative;overflow:hidden}.k{font-size:12px;color:#9aa9bd;margin-bottom:10px}.v{font-size:25px;font-weight:750;letter-spacing:-.5px}
#p-home{display:grid;grid-template-columns:minmax(0,1.65fr) minmax(280px,1fr);gap:14px}
#p-home>.grid{grid-column:1/-1}
#p-home>.card:nth-of-type(1){grid-column:1/-1}
#p-home>.card:nth-of-type(2){grid-column:1}
#p-home>.card:nth-of-type(3){grid-column:2}
#p-home>.card:nth-of-type(4){grid-column:1}
#p-home>.card:nth-of-type(5){grid-column:2}
canvas{width:100%;height:170px;display:block}
#rad{height:190px}
small{color:var(--muted);font-size:11px}
button.b{background:#1c2c43;color:#e6eef9;border:1px solid #263a56;border-radius:7px;padding:9px 13px;margin:5px 5px 0 0;font-size:13px}
button.r{background:#70202b;border-color:#8b2935}
.chip{background:#15243a;color:#aebbd0;border:1px solid #243651;border-radius:7px;padding:7px 11px;margin-right:5px}
.chip.on{background:#1e56a6;color:white;border-color:#347de0}
.lg{background:#101d2e;border:1px solid #1c2c43;border-radius:8px;padding:11px;margin-bottom:8px;border-left:3px solid var(--orange)}
.lg.al{border-left-color:var(--red)}.lg span{display:block;color:var(--muted);font-size:11px;margin-top:5px}
.more{display:none;margin-top:8px;font-size:12px;font-family:monospace;line-height:1.6}.lg.open .more{display:block}
.row{display:flex;justify-content:space-between;align-items:center;margin:12px 0 5px;gap:12px}
input[type=range]{width:100%;accent-color:var(--blue)}select{background:#15243a;color:#e6eef9;border:1px solid #263a56;border-radius:7px;padding:8px}
#p-log,#p-set{max-width:1100px}
#conn{position:fixed;top:0;left:218px;right:0;z-index:12;background:#92400e;text-align:center;padding:5px;font-size:12px}
[hidden]{display:none!important}
@media(max-width:1100px){body{padding-left:230px;padding-right:14px}.grid{grid-template-columns:repeat(3,minmax(0,1fr))}#p-home{grid-template-columns:1fr 1fr}}
@media(max-width:700px){body{padding:0 12px 84px}.topbar{height:50px;margin-bottom:15px}.topbar .search{display:none}h1{font-size:20px}.grid{grid-template-columns:repeat(2,minmax(0,1fr));gap:8px}.t{min-height:95px;padding:12px}.v{font-size:22px}#p-home{display:block}#p-home>.card{margin-bottom:10px}#sidebar{top:auto;bottom:0;width:100%;height:67px;padding:5px 4px calc(5px + env(safe-area-inset-bottom));border-right:0;border-top:1px solid #1b2a40}#sidebar .brand,#sidebar .sidefoot{display:none}#sidebar nav{height:100%;flex-direction:row;justify-content:space-around;gap:0}#sidebar nav button{width:auto;flex:1;flex-direction:column;justify-content:center;gap:2px;padding:4px 0;font-size:10px}#sidebar nav button span{font-size:17px}#conn{left:0}canvas{height:145px}}
</style></head><body>
<aside id="sidebar">
 <div class="brand"><i>◆</i>NIDS</div>
 <nav>
  <button data-p="home" class="on"><span>▦</span>Dashboard</button>
  <button data-p="log"><span>♧</span>Alerts & Reports</button>
  <button data-p="set"><span>⚙</span>Settings</button>
 </nav>
 <div class="sidefoot">● System Status<b>Monitoring service active</b><small>ESP32 · Local mode</small></div>
</aside>
<div class="topbar"><span>☰　 <span class="search">⌕　 Search dashboard...</span></span><span>ESP32 SECURITY　　● Admin</span></div>
<h1>Network Intrusion Detection System</h1>
<div id="conn" hidden>Reconnecting to detector...</div>
<div id="status">Connecting...</div>

<section id="p-home">
 <div class="grid">
  <div class="t"><div class="k">Monitoring Uptime</div><div class="v" id="up">-</div></div>
  <div class="t"><div class="k">Active Channel</div><div class="v" id="ch">-</div></div>
  <div class="t"><div class="k">Suspected Events</div><div class="v" id="al">-</div></div>
  <div class="t"><div class="k">Deauth / Disassoc Frames</div><div class="v" id="tf">-</div></div>
  <div class="t"><div class="k">Unique Source MACs</div><div class="v" id="sm">-</div></div>
 </div>
 <div class="card"><h2>Signal Strength Analysis</h2>
  <canvas id="rad"></canvas>
  <div class="v" id="dist">No attack data yet</div><small id="dinfo">RSSI indicates received signal strength only; distance and identity are unknown.</small></div>
 <div class="card"><h2>Traffic Overview · Frames per second <button class="chip" id="pz">Pause</button></h2>
  <canvas id="c1"></canvas><small>Orange line = alert threshold</small></div>
 <div class="card"><h2>Recent Source MACs · Device Activity</h2><div id="sources"><small>No source addresses observed yet.</small></div></div>
 <div class="card"><h2>RSSI Trend</h2>
  <canvas id="c2"></canvas><small>RSSI is signal strength; it does not prove distance or identity.</small></div>
 <div class="card"><h2>Channel Activity Overview</h2>
  <canvas id="c3"></canvas><small>Bad frames seen per channel. Red = attack in the last 30 s. White number = home channel.</small></div>
</section>

<section id="p-log" hidden>
 <div style="margin-bottom:10px"><button class="chip on" data-f="all">All</button><button class="chip" data-f="al">Attacks only</button></div>
 <div id="loglist"></div>
 <button class="b" onclick="csv()">Export CSV</button>
</section>

<section id="p-set" hidden>
 <div class="card"><h2>Detection</h2>
  <div class="row"><span>Alert threshold (frames/sec)</span><b id="thrv">-</b></div>
  <input type="range" id="thr" min="1" max="50" value="8">
  <div class="row"><span>Channel to monitor</span><select id="chsel"></select></div>
  <small>Home channel: the detector Wi-Fi runs here. Changing it restarts the Wi-Fi.</small>
  <div class="row"><span>Auto-scan all channels</span><input type="checkbox" id="scan"></div>
  <small>Briefly checks every channel for attacks. The app may freeze for about 1 s during each sweep.</small></div>
 <div class="card"><h2>Phone alerts</h2>
  <div class="row"><span>Sound</span><input type="checkbox" id="snd"></div>
  <div class="row"><span>Vibration (Android)</span><input type="checkbox" id="vib"></div>
  <button class="b" id="test">Test alert</button>
  <small><br>Alerts only work while this page is open and the screen is on.</small></div>
 <div class="card"><h2>Physical alert</h2><button class="b" id="mute">Silence buzzer</button><small id="mutestate">Buzzer state unknown</small><p><small>Green LED = monitoring; red LED and buzzer = suspected burst. A suspected event is not proof of an attack.</small></p></div>
 <div class="card"><h2>Data</h2>
  <button class="b r" id="clr">Clear log and counters</button></div>
</section>


<script>
const $=id=>document.getElementById(id),Q=s=>document.querySelectorAll(s),TAU=6.2832;
let D=null,paused=false,filt='all',was=false,ac=null,inited=false,open=new Set();
let S={snd:0,vib:1};
try{Object.assign(S,JSON.parse(localStorage.getItem('s')||'{}'))}catch(e){}
const save=()=>{try{localStorage.setItem('s',JSON.stringify(S))}catch(e){}};
const fmt=ms=>Math.floor(ms/60000)+"m "+(Math.floor(ms/1000)%60)+"s";
const label=m=>m<3?"Very close (same room)":m<10?"Close (nearby room)":m<30?"Nearby (next door / same building)":"Far away";

function beep(force){if(!S.snd&&!force)return;try{ac=ac||new(window.AudioContext||window.webkitAudioContext)();
 const o=ac.createOscillator(),g=ac.createGain();o.connect(g);g.connect(ac.destination);o.frequency.value=880;g.gain.value=.2;o.start();o.stop(ac.currentTime+.4)}catch(e){}}
function alarm(force){if((S.vib||force)&&navigator.vibrate)navigator.vibrate([300,100,300]);beep(force)}

function draw(cv,data,t,color,fm){
 const r=devicePixelRatio||1,w=cv.clientWidth,h=cv.clientHeight;if(!w)return;
 cv.width=w*r;cv.height=h*r;const c=cv.getContext('2d');c.scale(r,r);
 if(!data.length)return;
 const max=fm||Math.max(t||0,...data,1)*1.1,bw=w/data.length;
 c.fillStyle=color;
 data.forEach((v,i)=>{const bh=v/max*(h-4);c.fillRect(i*bw+1,h-bh,Math.max(bw-2,1),bh)});
 if(t){const y=h-t/max*(h-4);c.strokeStyle='#f59e0b';c.setLineDash([4,3]);c.beginPath();c.moveTo(0,y);c.lineTo(w,y);c.stroke()}
}

function radar(){
 const cv=$('rad'),r=devicePixelRatio||1,w=cv.clientWidth,h=cv.clientHeight;
 if(!w||$('p-home').hidden)return;
 cv.width=w*r;cv.height=h*r;const c=cv.getContext('2d');c.scale(r,r);
 const cx=w/2,cy=h/2,R=Math.min(w,h)/2-12;
 [0.33,0.66,1].forEach((v,i)=>{c.strokeStyle='#2a3340';c.beginPath();c.arc(cx,cy,R*v,0,TAU);c.stroke();c.fillStyle='#6b7785';c.font='10px sans-serif';c.fillText(['Weak','Medium','Strong'][i],cx+R*v-28,cy-3)});
 if(D&&D.rssi!=null){const strength=Math.max(0.08,Math.min(1,(D.rssi+95)/50));c.strokeStyle='#38bdf8';c.lineWidth=5;c.beginPath();c.arc(cx,cy,R*strength,0,TAU);c.stroke();c.fillStyle='#e6e6e6';c.font='12px sans-serif';c.textAlign='center';c.fillText(D.rssi+' dBm',cx,cy+4)}
}
(function loop(){radar();requestAnimationFrame(loop)})();


function render(){
 if(!D)return;
 const s=$('status');s.textContent=D.active?"ATTACK DETECTED"+(D.ach?" on channel "+D.ach:""):(D.scan?"No attack - scanning all channels":"No attack - monitoring channel "+D.ch);s.className=D.active?"bad":"ok";
 $('up').textContent=fmt(D.up);$('ch').textContent=D.scan?'Auto':D.ch;$('al').textContent=D.alerts;$('tf').textContent=D.frames;$('sm').textContent=D.sources.length;
 if(!inited){inited=true;$('thr').value=D.thr;$('thrv').textContent=D.thr;$('chsel').value=D.ch;$('scan').checked=D.scan}
 if(D.rssi!=null){
  $('dist').textContent=(D.rssi>=-55?'Strong':D.rssi>=-70?'Medium':'Weak')+" signal ("+D.rssi.toFixed(0)+" dBm)";
  $('dinfo').textContent="Last suspected event "+Math.round(D.since/1000)+"s ago. RSSI cannot reliably establish distance or direction.";
 }
 if(!paused){draw($('c1'),D.hist,D.thr,'#ef4444');draw($('c2'),D.hrssi.map(v=>v?v+100:0),0,'#38bdf8',60)}
 drawCh();
 $('sources').innerHTML=D.sources.map(e=>`<div class="lg"><b>${e.m}</b><span>${e.n} captured frames | ch ${e.c} | ${e.r} dBm | ${Math.round((D.up-e.t)/1000)}s ago | ${e.r>=-55?'Strong':e.r>=-70?'Medium':'Weak'} signal</span></div>`).join('')||'<small>No source addresses observed yet.</small>';
 $('mutestate').textContent=D.muted?'Buzzer silenced':'Buzzer enabled';
 $('mute').textContent=D.muted?'Enable buzzer':'Silence buzzer';
 if(!$('p-log').hidden){
  const rows=D.log.filter(e=>filt=='all'||e.al);
  $('loglist').innerHTML=rows.map(e=>`<div class="lg ${e.al?'al':''} ${open.has(e.t)?'open':''}" onclick="tg(${e.t})"><b>${e.al?'&#128680;':'&#9888;'} ${e.d} deauth / ${e.a} disassoc</b><span>${Math.round((D.up-e.t)/1000)}s ago | ch ${e.c} | ${e.r} dBm | ${signalLabel(e.r)}</span><div class="more">Source: ${e.s}<br>Target: ${e.x}<br>BSSID: ${e.b}</div></div>`).join('')||'<p><small>No frames logged yet.</small></p>';
 }
}
function drawCh(){
 const cv=$('c3'),r=devicePixelRatio||1,w=cv.clientWidth,h=cv.clientHeight;if(!w)return;
 cv.width=w*r;cv.height=h*r;const c=cv.getContext('2d');c.scale(r,r);
 const max=Math.max(...D.chs,1),bw=w/13;c.font='10px sans-serif';c.textAlign='center';
 D.chs.forEach((v,i)=>{
  const bh=v/max*(h-34),hot=D.chal[i]>=0&&D.chal[i]<30000;
  c.fillStyle=hot?'#ef4444':'#38bdf8';c.fillRect(i*bw+3,h-16-bh,bw-6,bh);
  c.fillStyle=(i+1==D.ch)?'#ffffff':'#6b7785';c.fillText(i+1,i*bw+bw/2,h-4);
  if(v){c.fillStyle='#e6e6e6';c.fillText(v,i*bw+bw/2,h-20-bh)}
 });
}
function tg(t){open.has(t)?open.delete(t):open.add(t);render()}
function csv(){if(!D)return;let t='ms_ago,deauth,disassoc,rssi,source,target,bssid\n';
 D.log.forEach(e=>t+=[D.up-e.t,e.d,e.a,e.r,e.s,e.x,e.b].join(',')+'\n');
 const a=document.createElement('a');a.href=URL.createObjectURL(new Blob([t],{type:'text/csv'}));a.download='deauth_log.csv';a.click()}

async function poll(){
 try{D=await(await fetch('/data',{cache:'no-store'})).json();
  if(D.active&&!was)alarm();was=D.active;$('conn').hidden=true;render()}
 catch(e){$('conn').hidden=false}
}

Q('nav button').forEach(b=>b.onclick=()=>{Q('nav button').forEach(x=>x.classList.toggle('on',x==b));
 Q('section').forEach(s=>s.hidden=s.id!='p-'+b.dataset.p);scrollTo(0,0);render()});
Q('[data-f]').forEach(b=>b.onclick=()=>{filt=b.dataset.f;Q('[data-f]').forEach(x=>x.classList.toggle('on',x==b));render()});
$('pz').onclick=()=>{paused=!paused;$('pz').textContent=paused?'Resume':'Pause';$('pz').classList.toggle('on',paused)};

for(let i=1;i<=13;i++)$('chsel').add(new Option('Channel '+i,i));
$('thr').oninput=e=>$('thrv').textContent=e.target.value;
$('thr').onchange=e=>fetch('/set?thr='+e.target.value);
$('chsel').onchange=e=>{if(confirm('Detector Wi-Fi will restart on channel '+e.target.value+'. Your phone may disconnect briefly. Continue?'))fetch('/set?ch='+e.target.value);else $('chsel').value=D.ch};
$('snd').checked=!!S.snd;$('vib').checked=!!S.vib;
$('snd').onchange=e=>{S.snd=e.target.checked?1:0;save();if(S.snd)beep(true)};
$('vib').onchange=e=>{S.vib=e.target.checked?1:0;save()};
$('scan').onchange=e=>fetch('/set?scan='+(e.target.checked?1:0));
$('test').onclick=()=>alarm(true);
$('clr').onclick=()=>{if(confirm('Clear all logs and counters?'))fetch('/clear').then(poll)};
$('mute').onclick=()=>fetch('/mute?set='+(D&&D.muted?0:1)).then(poll);
setInterval(poll,1000);poll();
</script></body></html>
)rawliteral";

void handleData() {
  String j;
  j.reserve(6000);
  bool active = alertActive && (millis() - lastAlertTime < ALERT_HOLD_MS);
  j += "{\"up\":" + String(millis());
  j += ",\"ch\":" + String(chan);
  j += ",\"thr\":" + String(thr);
  j += ",\"alerts\":" + String(totalAlerts);
  j += ",\"frames\":" + String(totalFrames);
  j += ",\"active\":" + String(active ? "true" : "false");
  j += ",\"scan\":" + String(autoScan ? "true" : "false");
  j += ",\"ach\":" + String(totalAlerts ? (int)lastAttackChan : 0);
  j += ",\"muted\":" + String(buzzerMuted ? "true" : "false");
  j += ",\"chs\":[";
  for (int i = 0; i < 13; i++) { if (i) j += ","; j += String(chCount[i]); }
  j += "],\"chal\":[";
  for (int i = 0; i < 13; i++) { if (i) j += ","; j += chAlertAt[i] ? String((long)(millis() - chAlertAt[i])) : String("-1"); }
  j += "],\"sources\":[";
  bool firstSource = true;
  for (int i = 0; i < SRC_LEN; i++) {
    if (!sources[i].used) continue;
    if (!firstSource) j += ",";
    firstSource = false;
    j += "{\"m\":\"" + macStr(sources[i].mac) + "\",\"n\":" + String(sources[i].count);
    j += ",\"r\":" + String(sources[i].rssi) + ",\"c\":" + String(sources[i].ch);
    j += ",\"t\":" + String(sources[i].lastSeen) + "}";
  }
  j += "]";
  j += ",\"rssi\":" + (hasAttackRssi ? String(attackRssi, 1) : String("null"));
  j += ",\"since\":" + String(hasAttackRssi ? (long)(millis() - lastAlertTime) : -1L);
  j += ",\"hist\":[";
  for (int i = 0; i < histFilled; i++) {
    int idx = (histHead - histFilled + i + HIST_LEN) % HIST_LEN;
    if (i) j += ",";
    j += String(histFrames[idx]);
  }
  j += "],\"hrssi\":[";
  for (int i = 0; i < histFilled; i++) {
    int idx = (histHead - histFilled + i + HIST_LEN) % HIST_LEN;
    if (i) j += ",";
    j += String(histRssi[idx]);
  }
  j += "],\"log\":[";
  for (int i = 0; i < logCount; i++) {
    int idx = (logHead - 1 - i + LOG_LEN * 2) % LOG_LEN;
    const LogEntry &e = logBuf[idx];
    if (i) j += ",";
    j += "{\"t\":" + String(e.t) + ",\"d\":" + String(e.deauth) + ",\"a\":" + String(e.disassoc);
    j += ",\"r\":" + String(e.rssi) + ",\"al\":" + String(e.alert ? "true" : "false") + ",\"c\":" + String(e.ch);
    j += ",\"s\":\"" + macStr(e.src) + "\",\"x\":\"" + macStr(e.dst) + "\",\"b\":\"" + macStr(e.bssid) + "\"}";
  }
  j += "]}";
  server.send(200, "application/json", j);
}

void handleMute() {
  if (server.hasArg("set")) buzzerMuted = server.arg("set").toInt() != 0;
  server.send(200, "text/plain", buzzerMuted ? "muted" : "enabled");
}

void handleClear() {
  histFilled = 0; histHead = 0; logCount = 0; logHead = 0;
  totalAlerts = 0; totalFrames = 0; hasAttackRssi = false; alertActive = false;
  memset(chCount, 0, sizeof(chCount)); memset(chAlertAt, 0, sizeof(chAlertAt)); memset(sources, 0, sizeof(sources));
  server.send(200, "text/plain", "ok");
}

void handleSet() {
  if (server.hasArg("thr")) {
    int v = server.arg("thr").toInt();
    if (v >= 1 && v <= 100) { thr = v; prefs.putInt("thr", v); }
  }
  if (server.hasArg("scan")) {
    autoScan = server.arg("scan").toInt() != 0;
    prefs.putInt("scan", autoScan ? 1 : 0);
    phase = PH_HOME; phaseAt = millis(); winAt = millis(); setCh(chan);
  }
  if (server.hasArg("ch")) {
    int v = server.arg("ch").toInt();
    if (v >= 1 && v <= 13 && v != chan) {
      chan = v;
      prefs.putInt("ch", v);
      applyCh = true;
      applyAt = millis();
    }
  }
  server.send(200, "text/plain", "ok");
}

void setCh(int c) { esp_wifi_set_channel(c, WIFI_SECOND_CHAN_NONE); }

// In scan mode each channel is only heard for ~100 ms, so the trigger is lower
uint32_t scanMin() { uint32_t m = (thr + 1) / 2; return m < 4 ? 4 : m; }

// Store one 1-second sample for the graphs
void pushSecond() {
  uint32_t t = secTotal, n = secRssiN;
  int32_t s = secRssiSum;
  secTotal = 0; secRssiSum = 0; secRssiN = 0;
  histFrames[histHead] = t > 65535 ? 65535 : t;
  histRssi[histHead] = n ? (int8_t)(s / (int32_t)n) : 0;
  histHead = (histHead + 1) % HIST_LEN;
  if (histFilled < HIST_LEN) histFilled++;
}

// Move to the next channel of the sweep (skipping the home channel), or back home
void nextScan(unsigned long now) {
  do { scanCh++; } while (scanCh == chan);
  if (scanCh > 13) { phase = PH_HOME; scanCh = 0; setCh(chan); phaseAt = now; }
  else setCh(scanCh);
}

void startAP() {
  WiFi.softAP(AP_SSID, AP_PASS, chan);
  esp_wifi_set_channel(chan, WIFI_SECOND_CHAN_NONE);
}

void setup() {
  Serial.begin(115200);
  pinMode(RED_LED_PIN, OUTPUT);
  pinMode(GREEN_LED_PIN, OUTPUT);
  pinMode(BUZZER_PIN, OUTPUT);
  digitalWrite(RED_LED_PIN, LOW); digitalWrite(GREEN_LED_PIN, LOW); digitalWrite(BUZZER_PIN, LOW);

  prefs.begin("deauth", false);
  thr = prefs.getInt("thr", DEFAULT_THR);
  chan = prefs.getInt("ch", DEFAULT_CHANNEL);
  autoScan = prefs.getInt("scan", DEFAULT_SCAN) != 0;

  WiFi.mode(WIFI_AP);
  startAP();
  delay(300);

  esp_wifi_set_promiscuous_rx_cb(&snifferCallback);
  wifi_promiscuous_filter_t filter = { .filter_mask = WIFI_PROMIS_FILTER_MASK_MGMT };
  esp_wifi_set_promiscuous_filter(&filter);
  esp_wifi_set_promiscuous(true);

  server.on("/", []() { server.send_P(200, "text/html", PAGE); });
  server.on("/data", handleData);
  server.on("/clear", handleClear);
  server.on("/mute", handleMute);
  server.on("/set", handleSet);
  server.on("/manifest.json", []() {
    server.send(200, "application/manifest+json",
      "{\"name\":\"Deauth Detector\",\"short_name\":\"Deauth\",\"start_url\":\"/\",\"display\":\"standalone\","
      "\"background_color\":\"#0f1419\",\"theme_color\":\"#0f1419\","
      "\"icons\":[{\"src\":\"/icon.svg\",\"sizes\":\"any\",\"type\":\"image/svg+xml\"}]}");
  });
  server.on("/icon.svg", []() {
    server.send(200, "image/svg+xml",
      "<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 100 100'><rect width='100' height='100' rx='22' fill='#0f1419'/>"
      "<circle cx='50' cy='62' r='6' fill='#38bdf8'/>"
      "<path d='M38 54a18 18 0 0 1 24 0M28 44a32 32 0 0 1 44 0M18 32a48 48 0 0 1 64 0' stroke='#ef4444' stroke-width='6' fill='none' stroke-linecap='round'/></svg>");
  });
  server.begin();

  Serial.printf("Detector running. Wi-Fi \"%s\", channel %d, threshold %d\n", AP_SSID, chan, thr);
  Serial.print("Open http://");
  Serial.println(WiFi.softAPIP());
  windowStart = millis();
}

void loop() {
  server.handleClient();
  unsigned long now = millis();

  if (applyCh && now - applyAt > 600) {   // let the "ok" reply reach the phone first
    applyCh = false;
    startAP();
    phase = PH_HOME; phaseAt = now; winAt = now;
  }

  if (now - windowStart >= WINDOW_MS) {   // 1-second graph sample
    pushSecond();
    windowStart = now;
  }

  if (!autoScan) {
    if (now - winAt >= WINDOW_MS) { closeWindow(now, thr); winAt = now; }
  } else if (phase == PH_HOME) {
    if (now - winAt >= WINDOW_MS) { closeWindow(now, thr); winAt = now; }
    if (now - phaseAt >= HOME_MS) {
      closeWindow(now, thr);
      phase = PH_SWEEP; scanCh = 0; nextScan(now); winAt = now;
    }
  } else if (now - winAt >= SCAN_DWELL_MS) {
    closeWindow(now, scanMin());
    nextScan(now);
    winAt = now;
  }

  if (alertActive && (now - lastAlertTime < ALERT_HOLD_MS)) {
    digitalWrite(RED_LED_PIN, (now / 150) % 2);
    digitalWrite(GREEN_LED_PIN, LOW);
    digitalWrite(BUZZER_PIN, (!buzzerMuted && (now / 250) % 2) ? HIGH : LOW);
  } else {
    alertActive = false;
    digitalWrite(RED_LED_PIN, LOW);
    digitalWrite(BUZZER_PIN, LOW);
    digitalWrite(GREEN_LED_PIN, (now % 2000) < 80);
  }
}
