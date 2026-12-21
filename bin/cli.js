#!/usr/bin/env node
// backdoor-watch: read-only scan for remote-access holes, backdoors and spying on macOS, Linux and Windows.
// No dependencies. Never changes the system it scans (except its own schedule entry when asked).
'use strict';
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');

const VERSION = require('../package.json').version;
const HOME = os.homedir();
const STATE = process.env.BACKDOOR_WATCH_HOME || path.join(HOME, '.backdoor-watch');
const REPORTS = path.join(STATE, 'reports');
const ACC = path.join(STATE, 'accepted.txt');
const LAST = path.join(STATE, 'last.json');
const CONFIG = path.join(STATE, 'config.json');
const APP = path.join(STATE, 'app');
const PKG_ROOT = path.resolve(__dirname, '..');
const PLAT = process.platform; // darwin | linux | win32
const SEVS = ['EXTERNAL', 'LAN', 'LOCAL'];
const SEV_TEXT = {
  EXTERNAL: 'something OUTSIDE your network has, or had, a path in',
  LAN: 'reachable only from devices on your own network',
  LOCAL: 'on this machine only, no network exposure',
};

const mkdirp = (d) => fs.mkdirSync(d, { recursive: true });
const readLines = (f) => (fs.existsSync(f) ? fs.readFileSync(f, 'utf8').split(/\r?\n/).filter(Boolean) : []);
const loadConfig = () => { try { return JSON.parse(fs.readFileSync(CONFIG, 'utf8')); } catch { return {}; } };
const saveConfig = (c) => { mkdirp(STATE); fs.writeFileSync(CONFIG, JSON.stringify(c, null, 2)); };
const stamp = () => { const d = new Date(), p = (n) => String(n).padStart(2, '0'); return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}_${p(d.getHours())}${p(d.getMinutes())}`; };

function args() {
  const a = process.argv.slice(2), o = { _: [] };
  for (let i = 0; i < a.length; i++) {
    if (a[i].startsWith('--')) { const [k, v] = a[i].slice(2).split('='); o[k] = v !== undefined ? v : (a[i + 1] && !a[i + 1].startsWith('--') ? a[++i] : true); }
    else o._.push(a[i]);
  }
  return o;
}

// ------------------------------------------------------------------ scanning
function runScanner(opts) {
  const env = { ...process.env, BW_WINDOW_HOURS: String(opts.hours || loadConfig().hours || 6) };
  if (opts['no-lan']) env.BW_NO_LAN = '1';
  const dir = path.join(PKG_ROOT, 'scanners');
  let r;
  if (PLAT === 'win32') r = spawnSync('powershell.exe', ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', path.join(dir, 'windows.ps1')], { env, encoding: 'utf8', maxBuffer: 64 << 20, windowsHide: true });
  else if (PLAT === 'darwin') r = runDetachedMac(path.join(dir, 'macos.sh'), env);
  else if (PLAT === 'linux') r = spawnSync('/bin/bash', [path.join(dir, 'linux.sh')], { env, encoding: 'utf8', maxBuffer: 64 << 20 });
  else { console.error(`Unsupported platform: ${PLAT}`); process.exit(3); }
  if (r.error) { console.error('Scanner failed to start:', r.error.message); process.exit(3); }
  const findings = new Map(), context = [];
  for (const line of (r.stdout || '').split(/\r?\n/)) {
    const i = line.indexOf('|'), j = line.indexOf('|', i + 1);
    if (i < 0 || j < 0) continue;
    const sev = line.slice(0, i), key = line.slice(i + 1, j), msg = line.slice(j + 1).trim();
    if (sev === 'CTX') context.push({ section: key, text: msg });
    else if (SEVS.includes(sev) && !findings.has(key)) findings.set(key, { severity: sev, key, message: msg });
  }
  return { findings: [...findings.values()], context };
}

// macOS: a process started by Node inherits Node's missing "Local Network" permission, which hides every
// TCP socket from netstat and blocks the LAN sweep. Run the scanner as its own launchd job instead.
function runDetachedMac(script, env) {
  mkdirp(STATE);
  const id = `bw.scan.${process.pid}.${Date.now()}`;
  const out = path.join(STATE, `.${id}.out`), done = out + '.done';
  const q = (v) => "'" + String(v).replace(/'/g, "'\\''") + "'";
  const vars = ['BW_WINDOW_HOURS', 'BW_NO_LAN'].filter((k) => env[k]).map((k) => `${k}=${q(env[k])}`).join(' ');
  // launchd restarts submitted jobs when they exit, so write atomically and then idle until removed.
  const cmd = `${vars} HOME=${q(HOME)} /bin/bash ${q(script)} > ${q(out + '.tmp')} 2>/dev/null; mv ${q(out + '.tmp')} ${q(out)}; touch ${q(done)}; exec /bin/sleep 3600`;
  const sub = spawnSync('launchctl', ['submit', '-l', id, '--', '/bin/bash', '-c', cmd], { encoding: 'utf8' });
  const cleanup = () => { spawnSync('launchctl', ['remove', id]); for (const f of [out, done, out + '.tmp']) fs.rmSync(f, { force: true }); };
  if (sub.status !== 0) { cleanup(); return spawnSync('/bin/bash', [script], { env, encoding: 'utf8', maxBuffer: 64 << 20 }); }
  const deadline = Date.now() + 10 * 60 * 1000;
  while (!fs.existsSync(done) && Date.now() < deadline) spawnSync('/bin/sleep', ['1']);
  const stdout = fs.existsSync(out) ? fs.readFileSync(out, 'utf8') : '';
  cleanup();
  return { stdout, status: 0 };
}

function scan(opts) {
  mkdirp(REPORTS);
  const started = Date.now();
  const { findings, context } = runScanner(opts);
  const accepted = new Set(readLines(ACC));
  for (const f of findings) f.new = !accepted.has(f.key);
  const counts = {}; for (const s of SEVS) counts[s] = { total: 0, new: 0 };
  for (const f of findings) { counts[f.severity].total++; if (f.new) counts[f.severity].new++; }
  const result = { tool: 'backdoor-watch', version: VERSION, host: os.hostname(), platform: PLAT, time: new Date().toISOString(), seconds: Math.round((Date.now() - started) / 1000), counts, findings, context };

  const text = renderReport(result);
  const file = path.join(REPORTS, `${stamp()}.txt`);
  fs.writeFileSync(file, text);
  fs.writeFileSync(path.join(STATE, 'latest.txt'), text);
  fs.writeFileSync(LAST, JSON.stringify(result, null, 2));
  fs.appendFileSync(path.join(STATE, 'scan.log'), `${result.time} external_new=${counts.EXTERNAL.new} lan_new=${counts.LAN.new} local_new=${counts.LOCAL.new} ${file}\n`);
  const old = fs.readdirSync(REPORTS).filter((f) => f.endsWith('.txt')).sort().reverse().slice(120);
  for (const f of old) fs.unlinkSync(path.join(REPORTS, f));

  if (opts.cron || opts.notify) notify(result);
  if (opts.json) process.stdout.write(JSON.stringify(result, null, 2) + '\n');
  else if (!opts.cron) process.stdout.write(text);
  process.exitCode = counts.EXTERNAL.new ? 2 : (counts.LAN.new || counts.LOCAL.new) ? 1 : 0;
}

function renderReport(r) {
  const L = [];
  L.push(`backdoor-watch ${r.version}  ${r.time}  host ${r.host} (${r.platform})  scan ${r.seconds}s`);
  L.push('Severity: EXTERNAL = outside network has/had a path in · LAN = reachable from your network only · LOCAL = this machine only');
  L.push('★ = new (not yet acknowledged). Acknowledge everything with: backdoor-watch accept   (or: accept <key>)');
  for (const s of SEVS) {
    const list = r.findings.filter((f) => f.severity === s).sort((a, b) => (b.new - a.new) || a.message.localeCompare(b.message));
    L.push('', `=== ${s} (${list.length}, ${r.counts[s].new} new): ${SEV_TEXT[s]} ===`);
    for (const f of list) L.push(`${f.new ? '  ★ ' : '    '}${f.message}    [${f.key}]`);
  }
  const notes = r.context.filter((c) => c.section === 'note'), out = r.context.filter((c) => c.section === 'outbound');
  if (out.length) { L.push('', '=== Outbound internet connections right now (context) ==='); for (const c of out) L.push('    ' + c.text); }
  if (notes.length) { L.push('', '=== Notes ==='); for (const c of notes) L.push('    ' + c.text); }
  L.push('', `SUMMARY  new EXTERNAL: ${r.counts.EXTERNAL.new}   new LAN: ${r.counts.LAN.new}   new LOCAL: ${r.counts.LOCAL.new}`, '');
  return L.join('\n');
}

// ------------------------------------------------------------------ notifications
function notify(r) {
  const cfg = loadConfig();
  const ext = r.counts.EXTERNAL.new, lan = r.counts.LAN.new, loc = r.counts.LOCAL.new;
  if (!ext && !lan && !loc) return;
  if (cfg.notify === 'external' && !ext) return;
  const title = ext ? 'backdoor-watch: OUTSIDE ACCESS found' : 'backdoor-watch';
  const top = r.findings.filter((f) => f.new).sort((a, b) => SEVS.indexOf(a.severity) - SEVS.indexOf(b.severity)).slice(0, 3).map((f) => `${f.severity}: ${f.message}`);
  const body = `${ext} new EXTERNAL, ${lan} new LAN, ${loc} new LOCAL. Report: ${path.join(STATE, 'latest.txt')}`;
  try {
    if (PLAT === 'darwin') {
      const esc = (s) => s.replace(/\\/g, '\\\\').replace(/"/g, '\\"');
      spawnSync('osascript', ['-e', `display notification "${esc(body)}" with title "${esc(title)}" sound name "${ext ? 'Basso' : 'Pop'}"`]);
      if (ext) spawnSync('osascript', ['-e', `display alert "${esc(title)}" message "${esc(top.join('\n\n') + '\n\n' + body)}" as critical giving up after 3600`], { detached: true, stdio: 'ignore' });
    } else if (PLAT === 'linux') {
      const uid = process.getuid ? process.getuid() : 1000;
      const env = { ...process.env, DISPLAY: process.env.DISPLAY || ':0', DBUS_SESSION_BUS_ADDRESS: process.env.DBUS_SESSION_BUS_ADDRESS || `unix:path=/run/user/${uid}/bus` };
      spawnSync('notify-send', ['-u', ext ? 'critical' : 'normal', title, `${top.join('\n')}\n${body}`], { env });
      spawnSync('logger', ['-t', 'backdoor-watch', `${title}: ${body}`]);
    } else if (PLAT === 'win32') {
      const ps = `
[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime] | Out-Null
$x = [Windows.UI.Notifications.ToastNotificationManager]::GetTemplateContent([Windows.UI.Notifications.ToastTemplateType]::ToastText02)
$t = $x.GetElementsByTagName('text'); $t.Item(0).AppendChild($x.CreateTextNode($env:BW_T)) | Out-Null; $t.Item(1).AppendChild($x.CreateTextNode($env:BW_B)) | Out-Null
[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier('{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\\WindowsPowerShell\\v1.0\\powershell.exe').Show([Windows.UI.Notifications.ToastNotification]::new($x))`;
      const env = { ...process.env, BW_T: title, BW_B: (top[0] ? top[0] + '\n' : '') + body };
      const t = spawnSync('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', ps], { env, windowsHide: true });
      if (t.status !== 0 && ext) spawnSync('msg.exe', ['*', `${title}\n${body}`], { windowsHide: true });
    }
  } catch { /* notification is best effort */ }
  if (cfg.webhook) {
    const payload = JSON.stringify({ text: `*${title}* on ${r.host}\n${top.join('\n')}\n${body}`, content: `**${title}** on ${r.host}\n${top.join('\n')}\n${body}` });
    try {
      const u = new URL(cfg.webhook);
      const mod = require(u.protocol === 'http:' ? 'http' : 'https');
      const req = mod.request(u, { method: 'POST', headers: { 'content-type': 'application/json', 'content-length': Buffer.byteLength(payload) }, timeout: 10000 });
      req.on('error', () => {}); req.end(payload);
    } catch { /* ignore bad URL */ }
  }
}

// ------------------------------------------------------------------ acknowledgements
function accept(keys) {
  mkdirp(STATE);
  if (!fs.existsSync(LAST)) { console.error('No scan yet. Run: backdoor-watch scan'); process.exit(1); }
  const last = JSON.parse(fs.readFileSync(LAST, 'utf8'));
  const acc = new Set(readLines(ACC));
  let add;
  if (keys.length) {
    add = last.findings.filter((f) => keys.some((k) => f.key === k || f.key.startsWith(k) || f.severity === k.toUpperCase()));
    if (!add.length) { console.error('No finding in the last scan matches: ' + keys.join(', ')); process.exit(1); }
  } else add = last.findings;
  for (const f of add) acc.add(f.key);
  fs.writeFileSync(ACC, [...acc].sort().join('\n') + '\n');
  console.log(`Acknowledged ${add.length} finding(s). They stay in reports but no longer alert.`);
  for (const f of add.slice(0, 50)) console.log(`  ${f.severity}  ${f.message}`);
}

// ------------------------------------------------------------------ scheduling
const MARK = '# backdoor-watch';
function installApp() {
  // Copy the package to a stable place so the schedule survives npx cache clean-ups.
  if (path.resolve(PKG_ROOT) === path.resolve(APP)) return path.join(APP, 'bin', 'cli.js');
  fs.rmSync(APP, { recursive: true, force: true });
  for (const d of ['bin', 'scanners']) { mkdirp(path.join(APP, d)); for (const f of fs.readdirSync(path.join(PKG_ROOT, d))) fs.copyFileSync(path.join(PKG_ROOT, d, f), path.join(APP, d, f)); }
  fs.copyFileSync(path.join(PKG_ROOT, 'package.json'), path.join(APP, 'package.json'));
  return path.join(APP, 'bin', 'cli.js');
}
function schedule(opts) {
  const hours = Math.max(1, Math.min(24, parseInt(opts.every || opts.hours || 6, 10)));
  const cfg = loadConfig(); cfg.hours = hours;
  if (opts.webhook) cfg.webhook = opts.webhook;
  if (opts.notify) cfg.notify = opts.notify; // all | external
  saveConfig(cfg);
  const cli = installApp();
  // Prefer the stable `node` on PATH (e.g. /opt/homebrew/bin/node) over a versioned Cellar path that breaks on upgrade.
  let node = process.execPath;
  if (PLAT !== 'win32') { const w = spawnSync('/bin/sh', ['-c', 'command -v node'], { encoding: 'utf8' }); const p = (w.stdout || '').trim(); if (p && p.startsWith('/')) node = p; }
  if (PLAT === 'win32') {
    // Run through a hidden wscript launcher so no console window flashes on the desktop every N hours.
    const vbs = path.join(APP, 'run-hidden.vbs');
    fs.writeFileSync(vbs, `CreateObject("WScript.Shell").Run """${node}"" ""${cli}"" scan --cron", 0, True\r\n`);
    const tr = `wscript.exe //B //Nologo "${vbs}"`;
    const r = spawnSync('schtasks.exe', ['/Create', '/F', '/SC', 'HOURLY', '/MO', String(hours), '/TN', 'backdoor-watch', '/TR', tr], { encoding: 'utf8' });
    if (r.status !== 0) { console.error(r.stderr || r.stdout); process.exit(1); }
    console.log(`Scheduled task "backdoor-watch" runs every ${hours}h as ${os.userInfo().username}.`);
  } else {
    const cur = spawnSync('crontab', ['-l'], { encoding: 'utf8' });
    const lines = (cur.status === 0 ? cur.stdout : '').split('\n').filter((l) => l && !l.includes(MARK));
    const minute = Math.floor(Math.random() * 60);
    lines.push(`${minute} */${hours} * * * "${node}" "${cli}" scan --cron >/dev/null 2>&1 ${MARK}`);
    const w = spawnSync('crontab', ['-'], { input: lines.join('\n') + '\n', encoding: 'utf8' });
    if (w.status !== 0) { console.error(w.stderr); process.exit(1); }
    console.log(`Cron job added: every ${hours}h at minute ${minute}.`);
    if (PLAT === 'darwin') console.log('Tip: to let scheduled scans read camera/mic permissions, give /usr/sbin/cron Full Disk Access (System Settings > Privacy & Security), then reboot.');
  }
  console.log(`Reports: ${path.join(STATE, 'latest.txt')}${cfg.webhook ? '   Webhook: on' : ''}`);
}
function unschedule() {
  if (PLAT === 'win32') { spawnSync('schtasks.exe', ['/Delete', '/F', '/TN', 'backdoor-watch'], { stdio: 'inherit' }); }
  else {
    const cur = spawnSync('crontab', ['-l'], { encoding: 'utf8' });
    if (cur.status === 0) spawnSync('crontab', ['-'], { input: cur.stdout.split('\n').filter((l) => !l.includes(MARK)).join('\n'), encoding: 'utf8' });
  }
  console.log('Schedule removed. Reports and acknowledgements are kept in ' + STATE);
}
function status() {
  let sched = 'none';
  if (PLAT === 'win32') { const r = spawnSync('schtasks.exe', ['/Query', '/TN', 'backdoor-watch'], { encoding: 'utf8' }); if (r.status === 0) sched = 'Windows Task Scheduler: backdoor-watch'; }
  else { const r = spawnSync('crontab', ['-l'], { encoding: 'utf8' }); const l = (r.stdout || '').split('\n').find((x) => x.includes(MARK)); if (l) sched = 'cron: ' + l.split(' ').slice(0, 5).join(' '); }
  console.log(`backdoor-watch ${VERSION}\nschedule:  ${sched}\nstate dir: ${STATE}\naccepted:  ${readLines(ACC).length} keys\nconfig:    ${JSON.stringify(loadConfig())}`);
  const log = readLines(path.join(STATE, 'scan.log')).slice(-5);
  if (log.length) console.log('last scans:\n  ' + log.join('\n  '));
}
function installSkill() {
  const dest = path.join(HOME, '.claude', 'skills', 'backdoor-watch');
  mkdirp(dest);
  fs.copyFileSync(path.join(PKG_ROOT, 'skills', 'backdoor-watch', 'SKILL.md'), path.join(dest, 'SKILL.md'));
  console.log('Claude Code skill installed: ' + dest);
}

const HELP = `backdoor-watch ${VERSION}: read-only scan for remote-access holes, backdoors and spying (camera/mic/screen).

Usage: backdoor-watch <command> [options]

  scan                 run a scan now and print the report
      --json           machine-readable output (for agents / CI)
      --no-lan         skip scanning devices on the local network
      --notify         also send a desktop notification
  accept [key|sev...]  acknowledge findings from the last scan (all if none given)
  reset                forget all acknowledgements
  schedule             scan automatically (cron / Task Scheduler)
      --every <h>      hours between scans (default 6)
      --webhook <url>  also POST alerts to Slack / Discord / ntfy-style webhook
      --notify external  only notify for EXTERNAL findings
  unschedule           remove the automatic scan
  status               show schedule and recent scans
  report               print the latest report
  install-skill        install the Claude Code skill into ~/.claude/skills

Severity: EXTERNAL (outside network can reach in) > LAN (your network only) > LOCAL (this machine only).
Exit code of scan: 2 = new EXTERNAL, 1 = other new findings, 0 = nothing new.
State: ${STATE}`;

const o = args(); const cmd = o._[0] || (o.version || o.v ? 'version' : 'help');
switch (cmd) {
  case 'scan': scan(o); break;
  case 'accept': case 'ack': accept(o._.slice(1)); break;
  case 'reset': fs.rmSync(ACC, { force: true }); console.log('Acknowledgements cleared.'); break;
  case 'schedule': case 'install': schedule(o); break;
  case 'unschedule': case 'uninstall': unschedule(); break;
  case 'status': status(); break;
  case 'report': process.stdout.write(fs.existsSync(path.join(STATE, 'latest.txt')) ? fs.readFileSync(path.join(STATE, 'latest.txt'), 'utf8') : 'No report yet.\n'); break;
  case 'install-skill': installSkill(); break;
  case '-v': case '--version': case 'version': console.log(VERSION); break;
  default: console.log(HELP);
}
