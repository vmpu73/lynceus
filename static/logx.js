'use strict';
/* Lynceus LogX: a vRLI-style (Aria Operations for Logs "Explore Logs") explorer for Live Logs.
 *
 * Core (no DOM, unit-tested with node: tests/logx/):
 *   LogX.parse(line)             -> record {r raw, t ms, s severity 0..3, m message, f {field: value}, p parser id}
 *   LogX.compile(query, known)   -> {base(rec), sev[4], win, err[]}   filter engine
 *   LogX.parseText(text, known)  -> filter rows from the smart free-text box
 *   LogX.mask(msg)               -> event-type signature (numbers, hex, UUID, IP, MAC masked)
 *   LogX.Store                   -> ring buffer of parsed records (cap 100k by default)
 * UI:
 *   LogX.mount(container, streamApi) -> controller {start, stop, push(lines, source), clear, pause(b), save(), destroy()}
 *   LogX.appStream(device, opts)     -> streamApi built from the app globals (WebSocket /api/tail, socks, unlock)
 * streamApi = {key, title, logs:[[key,name]], catalog(): Promise<list>, open(logKey, {onLines, onError, onOpen, onClose}) -> {close()}, login?(), user?}
 * Parsers are data: PARSERS (one per line format) then POST (field extractors on the message). Add a format by adding an entry.
 */
(function (root) {
  // ───────────────────────── severity
  const SEV = ['ERROR', 'WARN', 'INFO', 'DEBUG'];
  const LV = { emerg: 0, emergency: 0, alert: 0, crit: 0, critical: 0, fatal: 0, severe: 0, err: 0, error: 0, failure: 0,
    warn: 1, warning: 1, notice: 2, info: 2, information: 2, informational: 2, debug: 3, trace: 3, verbose: 3, trivia: 3, fine: 3, finer: 3, finest: 3 };
  const ESXSEV = { Em: 0, Al: 0, Cr: 0, Er: 0, Wa: 1, No: 2, In: 2, Db: 3, Vb: 3 };
  const lvOf = v => { if (v == null) return -1; const k = String(v).toLowerCase(); return k in LV ? LV[k] : -1; };
  const priSev = p => { const n = +p & 7; return n <= 3 ? 0 : n === 4 ? 1 : n <= 6 ? 2 : 3; };

  // ───────────────────────── line parsers
  // Format ids follow .devtools-recovered/LOG-FORMATS.md. parse(line, src, fmt) tries the parsers named by FMT[fmt] first, then all in order.
  const TS = '(\\d{4}-\\d\\d-\\d\\d[T ]\\d\\d:\\d\\d:\\d\\d(?:[.,]\\d+)?(?:Z|[+-]\\d\\d:?\\d\\d)?)';
  const LVW = '(FATAL|CRITICAL|ERROR|WARNING|WARN|INFO|DEBUG|TRACE)';
  const MON = { Jan: 0, Feb: 1, Mar: 2, Apr: 3, May: 4, Jun: 5, Jul: 6, Aug: 7, Sep: 8, Oct: 9, Nov: 10, Dec: 11 };
  // ISO-like stamp -> ms. A stamp without a zone is read as UTC (NSX appliances and ESX log in UTC).
  function tsp(s) { s = s.replace(',', '.').replace(' ', 'T'); if (!/(Z|[+-]\d\d:?\d\d)$/.test(s)) s += 'Z'; return Date.parse(s); }
  const ESXH = (r, m) => { r.t = tsp(m[1]); r.s = ESXSEV[m[2]]; r.f.pri = m[3]; };
  // Each parser: id, re, set(rec, match) fills t / f / m / s; returning false means "not this format".
  const PARSERS = [
    { id: 'json', re: /^\s*\{.*\}\s*$/, set(r) {
      let o; try { o = JSON.parse(r.r); } catch (e) { return false; }
      flat(r.f, o, ''); const ts = o.timestamp || o['@timestamp'] || o.time || o.ts; if (ts) r.t = typeof ts === 'number' ? (ts < 1e12 ? ts * 1000 : ts) : tsp(String(ts));
      r.m = String(o.message || o.msg || (o.alert && o.alert.signature) || r.r);
      const lv = o.level || o.severity || o.loglevel; if (lv != null && lvOf(lv) >= 0) r.s = lvOf(lv);
      if (o.event_type === 'alert' && o.alert) r.s = +o.alert.severity <= 1 ? 0 : +o.alert.severity === 2 ? 1 : 2;
      return true; } },
    // esx8 / esxdfw: "TS In(182) vmkernel: cpu5:…" · "TS In(166) Hostd[2099876]: [Originator@6876 …] …" · "TS No(13) FIREWALL-PKTLOG[526239]: 9d78ae32 INET …"
    { id: 'esx8', re: new RegExp('^' + TS + '\\s+(Em|Al|Cr|Er|Wa|No|In|Db|Vb)\\((\\d+)\\)(?:\\[\\+\\])?\\s+([\\w.-]+?)(?:\\[(\\d+)\\])?:\\s*(.*)$'), set(r, m) {
      ESXH(r, m); r.f.app = m[4]; if (m[5]) r.f.pid = m[5]; r.m = m[6]; return true; } },
    // vmx (per-VM vmware.log): "TS In(05) vmx - GuestInfo: …"
    { id: 'vmx', re: new RegExp('^' + TS + '\\s+(Em|Al|Cr|Er|Wa|No|In|Db|Vb)\\((\\d+)\\)\\s+([\\w.-]+)\\s+-\\s(.*)$'), set(r, m) { ESXH(r, m); r.f.app = 'vmx'; r.f.thread = m[4]; r.m = m[5]; return true; } },
    // ESX 6.x/7.0 vmkernel without severity: "TS cpu5:2097152)Subcomp: msg"
    { id: 'vmk', re: new RegExp('^' + TS + '\\s+(cpu\\d+:\\d+.*)$'), set(r, m) { r.t = tsp(m[1]); r.f.app = 'vmkernel'; r.m = m[2]; return true; } },
    // vpxd (vCenter) and ESX 7 hostd/vpxa/fdm: "TS info vpxd[07560] [Originator@6876 sub=… opID=…] msg"
    { id: 'vpxd', re: new RegExp('^' + TS + '\\s+(info|warning|error|verbose|trivia|critical|panic|alert)\\s+([\\w.-]+)\\[(\\w+)\\]\\s?(.*)$', 'i'), set(r, m) {
      r.t = tsp(m[1]); r.f.level = m[2]; r.s = /panic|alert/i.test(m[2]) ? 0 : lvOf(m[2]); r.f.app = m[3]; r.f.pid = m[4]; r.m = m[5]; return true; } },
    // java (NSX Manager nsxapi.log, cbm, corfu …): "TS  LEVEL THREAD CLASS PID (MSGID [SD] )?MSG"
    { id: 'java', re: new RegExp('^' + TS + '\\s{1,2}' + LVW + '\\s+(\\S+)\\s+([\\w.$]+)\\s+(\\d+)\\s+(?:(\\S+)\\s+(?=\\[))?(.*)$'), set(r, m) {
      r.t = tsp(m[1]); r.f.level = m[2]; r.s = lvOf(m[2]); r.f.thread = m[3]; r.f.logger = m[4]; r.f.pid = m[5]; if (m[6] && m[6] !== '-') r.f.msgid = m[6]; r.m = m[7]; return true; } },
    // Java without PID: "TS LEVEL [thread] Logger - msg"
    { id: 'java2', re: new RegExp('^' + TS + '\\s+' + LVW + '\\s+(?:\\[?([^\\s\\]]+)\\]?\\s+)?([\\w.$]+)\\s+-\\s(.*)$'), set(r, m) {
      r.t = tsp(m[1]); r.f.level = m[2]; r.s = lvOf(m[2]); if (m[3]) r.f.thread = m[3]; r.f.logger = m[4]; r.m = m[5]; return true; } },
    // Edge nvpapi access: "TS INFO admin 'GET /api/v1/…' 200 230 "" "agent" "192.0.2.11" 0.003172"
    { id: 'nvpapi', re: new RegExp('^' + TS + '\\s+' + LVW + "\\s+(\\S+)\\s+'(\\w+)\\s+(\\S+)'\\s+(\\d{3})\\s+(\\d+)\\s+\"([^\"]*)\"\\s+\"([^\"]*)\"\\s+\"([^\"]*)\"\\s+([\\d.]+)"), set(r, m) {
      r.t = tsp(m[1]); Object.assign(r.f, { app: 'nvpapi', level: m[2], user: m[3], method: m[4], path: m[5], status: m[6], bytes: m[7], agent: m[9], client: m[10], latency: m[11] }); if (m[8]) r.f.referer = m[8];
      r.s = +m[6] >= 500 ? 0 : +m[6] >= 400 ? 1 : lvOf(m[2]); r.m = m[4] + ' ' + m[5] + ' ' + m[6]; return true; } },
    // pylog (Edge dns, lb conf, nsxcli, napi): "2026-12-04 17:22:26,300 748136 dns.dns_cli_utils INFO msg" · "TS napi.root.node ERROR msg"
    { id: 'pylog', re: new RegExp('^' + TS + '\\s+(?:(\\d+)\\s+)?([A-Za-z_][\\w.]*)\\s+' + LVW + '\\s+(.*)$'), set(r, m) {
      r.t = tsp(m[1]); if (m[2]) r.f.pid = m[2]; r.f.logger = m[3]; r.f.level = m[4]; r.s = lvOf(m[4]); r.m = m[5]; return true; } },
    // ESX dfwpktlogs.log without an esx8 header: "TS 28290 INET match PASS 1003 OUT 60 TCP a/1->b/2 S"
    { id: 'pktlog', re: new RegExp('^' + TS + '\\s+([^\\[]*?)\\s*(INET6?\\s+[\\w-]+\\s.*)$'), set(r, m) {
      r.t = tsp(m[1]); const k = m[2].split(/\s+/).filter(Boolean); r.f.app = 'dfwpktlogs'; let tag = '';
      for (const z of k) { if (/^dfwpktlogs:?$/.test(z)) continue; if (/^[0-9a-f]{4,}$/i.test(z) || /^\d+$/.test(z)) tag = z; else if (!r.f.host) r.f.host = z.replace(/:$/, ''); }
      if (k.length > 3) return false; r.m = (tag ? tag + ' ' : '') + m[3]; return true; } },
    // nsx5424 / nsx5424pri / nsxgfw / nsxlbacc: "[<PRI>][1 ]TS HOST APP PROCID MSGID (SD|-) MSG"
    { id: 'nsx5424', re: new RegExp('^(?:<(\\d+)>)?(?:1\\s)?' + TS + '\\s+(\\S+)\\s+(\\S+)\\s+(\\S+)\\s+(\\S+)\\s(.*)$'), set(r, m) {
      r.t = tsp(m[2]); if (m[1]) { r.f.pri = m[1]; r.s = priSev(m[1]); } r.f.host = m[3]; r.f.app = m[4]; if (m[5] !== '-') r.f.pid = m[5]; if (m[6] !== '-') r.f.msgid = m[6];
      let x = m[7]; if (x.startsWith('- ')) x = x.slice(2); else if (x === '-') x = ''; r.m = x.replace(/^\s+/, ''); return true; } },
    // nginxerr: "2026/12/04 11:54:16 [debug] 32409#0: *11258672 msg"
    { id: 'nginxerr', re: /^(\d{4}\/\d\d\/\d\d \d\d:\d\d:\d\d)\s+\[(\w+)\]\s+(\d+)#(\d+):\s+(?:\*(\d+)\s+)?(.*)$/, set(r, m) {
      r.t = tsp(m[1].replace(/\//g, '-')); r.f.app = 'nginx'; r.f.level = m[2]; r.s = lvOf(m[2]) >= 0 ? lvOf(m[2]) : 2; r.f.pid = m[3]; r.f.tid = m[4]; if (m[5]) r.f.cid = m[5]; r.m = m[6]; return true; } },
    // frr: "2026/12/04 17:31:01.570883 BGP: [XXXX-YYYY] msg" — no level (INFO), error words = WARN
    { id: 'frr', re: /^(\d{4}\/\d\d\/\d\d \d\d:\d\d:\d\d(?:\.\d+)?)\s+([\w-]+):\s(?:\[([\w-]+)\]\s)?(.*)$/, set(r, m) {
      r.t = tsp(m[1].replace(/\//g, '-')); r.f.app = m[2]; if (m[3]) r.f.msgid = m[3]; r.m = m[4]; r.s = /\b(error|fail\w*)\b/i.test(m[4]) ? 1 : 2; return true; } },
    // nginx (Edge lb/access.log, Manager nginx/access.log) without a syslog header
    { id: 'nginx', re: /^(unix:|\d{1,3}(?:\.\d{1,3}){3}|[\da-fA-F:]{3,}[\da-fA-F])(?::(\d+))?\s+\S+\s+\S+\s+\[([^\]]+)\]\s+"/, set(r, m) {
      r.f.app = 'nginx'; const t = /^(\d\d)\/(\w{3})\/(\d{4}):(\d\d):(\d\d):(\d\d)(?:\s+([+-]\d\d)(\d\d))?/.exec(m[3]);
      if (t) r.t = Date.UTC(+t[3], MON[t[2]], +t[1], +t[4], +t[5], +t[6]) - (t[7] ? (+t[7] * 60 + (t[7][0] === '-' ? -1 : 1) * +t[8]) * 60000 : 0);
      r.m = r.r; return true; } },
    // auditd: "type=PROCTITLE msg=audit(1796405830.226:27667000): proctitle=…"
    { id: 'auditd', re: /^type=(\S+)\s+msg=audit\((\d+)\.(\d+):(\d+)\):\s?(.*)$/, set(r, m) {
      r.t = +m[2] * 1000 + +m[3]; r.f.app = 'auditd'; r.f.type = m[1]; r.f.audit_seq = m[4]; r.m = m[5]; let k; KV.lastIndex = 0; while ((k = KV.exec(m[5]))) if (!(k[1] in r.f)) r.f[k[1]] = unq(k[2]); r.s = 2; return true; } },
    // Suricata fast.log (IDS)
    { id: 'idsfast', re: /^(\d\d)\/(\d\d)\/(\d{4})-(\d\d:\d\d:\d\d(?:\.\d+)?)\s+\[\*\*\]\s+\[(\d+):(\d+):(\d+)\]\s+(.*?)\s+\[\*\*\]\s+(?:\[Classification:\s*([^\]]*)\]\s+)?(?:\[Priority:\s*(\d+)\]\s+)?\{(\w+)\}\s+([\da-fA-F.:]+?):(\d+)\s+->\s+([\da-fA-F.:]+?):(\d+)/, set(r, m) {
      r.t = tsp(m[3] + '-' + m[1] + '-' + m[2] + 'T' + m[4]); Object.assign(r.f, { app: 'ids', gid: m[5], sid: m[6], rev: m[7], signature: m[8], proto: m[11], src: m[12], sport: m[13], dst: m[14], dport: m[15] });
      if (m[9]) r.f.classification = m[9]; if (m[10]) { r.f.priority = m[10]; r.s = +m[10] <= 1 ? 0 : +m[10] === 2 ? 1 : 2; } r.m = m[8]; return true; } },
    // RFC 3164: "Dec  4 05:01:02 host app[pid]: msg"
    { id: 'bsd', re: /^(?:<(\d+)>)?([A-Z][a-z]{2})\s+(\d+)\s(\d\d):(\d\d):(\d\d)\s+(\S+)\s+([\w./-]+?)(?:\[(\d+)\])?:\s?(.*)$/, set(r, m) {
      if (!(m[2] in MON)) return false; const y = new Date().getUTCFullYear(); r.t = Date.UTC(y, MON[m[2]], +m[3], +m[4], +m[5], +m[6]);
      if (m[1]) { r.f.pri = m[1]; r.s = priSev(m[1]); } r.f.host = m[7]; r.f.app = m[8]; if (m[9]) r.f.pid = m[9]; r.m = m[10]; return true; } },
    // plain: time from the first ISO-like stamp anywhere in the line (suricata.msg "[1809276 - ] 2026-11-03 06:07:08 Warning: …")
    { id: 'plain', re: new RegExp(TS), set(r, m) { r.t = tsp(m[1]); const i = m.index + m[0].length; r.m = m.index === 0 ? r.r.slice(i).replace(/^\s+/, '') : r.r; return true; } },
  ];
  const FMT = { nsx5424: ['nsx5424'], nsx5424pri: ['nsx5424'], nsxgfw: ['nsx5424'], nsxlbacc: ['nsx5424'], nginx: ['nginx'], nginxerr: ['nginxerr'], esx8: ['esx8'], esxdfw: ['esx8', 'pktlog'], vmx: ['vmx', 'esx8'],
    java: ['java', 'java2'], pylog: ['pylog'], frr: ['frr'], vpxd: ['vpxd'], auditd: ['auditd'], plain: [] };      // plain: auto-detect (nvpapi access lines are listed as plain)
  const BYID = {}; for (const P of PARSERS) BYID[P.id] = P;
  function flat(f, x, pre) { for (const k in x) { const v = x[k]; if (v && typeof v === 'object' && !Array.isArray(v)) flat(f, v, pre + k + '.'); else if (v != null && !((pre + k) in f)) f[pre + k] = Array.isArray(v) ? v.join(',') : String(v); } }

  // ───────────────────────── message field extractors (every one that matches runs, in order)
  const KV = /([A-Za-z_][\w.-]*)=("(?:[^"\\]|\\.)*"|[^\s\]",]+)/g;
  const unq = v => v[0] === '"' ? v.slice(1, -1).replace(/\\(.)/g, '$1') : v;
  // packet logs (ESX DFW, Edge gateway firewall): field names as in LOG-FORMATS.md
  const PKT = /(?:<(\d+)-?\s*([0-9a-f]+:[0-9a-f]+)>\s+)?\b(INET6?)\s+([\w-]+)\s+(?:(PASS|DROP|REJECT|NAT|RDR|PBR|LB|PUNT|SNAT|DNAT|BYPASS)\s+)?(?:([\w-]+)\/)?(\d+)\s+(IN|OUT)\s+(?:(\d+)\s+)?(TCP|UDP|ICMP|ICMPV6|PROTO\s+\d+|[A-Z]{2,})(?:\s+([A-Z]{1,6}))?\s+(?:([\da-fA-F:.]+)\/(\d+)-OR\s+)?([\da-fA-F:.]+)\/(\d+)->([\da-fA-F:.]+)\/(\d+)(?:\s+(?!\d+\/\d+)([A-Z]{1,8}))?(?:\s+(\d+)\/(\d+)\s+(\d+)\/(\d+))?(?:\s+(\S+))?/;
  // nginx combined, optionally after the LB "[LB_UUID][VS_UUID|(null)] " prefix
  const CLF = /^(?:\[([0-9a-f-]{36})\]\[([0-9a-f-]{36}|\(null\))\]\s+)?(unix:|\d{1,3}(?:\.\d{1,3}){3}|[\da-fA-F:]{3,}[\da-fA-F])(?::(\d+))?\s+\S+\s+(\S+)\s+\[([^\]]+)\]\s+"(\w+)\s+(\S+)(?:\s+(HTTP\/[\d.]+))?"\s+(\d{3})\s+(\d+|-)(?:\s+"([^"]*)"\s+"([^"]*)")?(.*)$/;
  const POST = [
    // nsx-syslog on ESX: "NSX 1051119 - [nsx@6876 …] msg" after the esx8 header — drop the inner header so the SD block is read
    { id: 'nsxinner', test: r => r.m.charCodeAt(0) === 78 && /^NSX \d+ \S+ \[/.test(r.m), run(r) { const e = /^NSX (\d+) (\S+) /.exec(r.m); if (e[2] !== '-') r.f.msgid = e[2]; r.m = r.m.slice(e[0].length); } },
    // RFC 5424 structured data at the start of the message: [nsx@6876 comp="…" level="ERROR" errorCode="…"] and [Originator@6876 sub=… opID=…]
    { id: 'sd', test: r => r.m.charCodeAt(0) === 91, run(r) {
      let x = r.m, n = 0;
      while (x[0] === '[' && n++ < 4) {
        const e = /^\[([\w.-]+@\d+)((?:\s+[\w.-]+=(?:"(?:[^"\\]|\\.)*"|[^\s\]]*))*)\s*\]\s?/.exec(x); if (!e) break;
        r.f.sdid = e[1].split('@')[0]; let k; KV.lastIndex = 0; while ((k = KV.exec(e[2]))) r.f[k[1]] = unq(k[2]); x = x.slice(e[0].length);
      }
      r.m = x; if (r.f.level != null && lvOf(r.f.level) >= 0) r.s = lvOf(r.f.level);
    } },
    // vmkernel / vmkwarning: "cpu5:18047701 opID=4d1c)WARNING: VisorFS: 1104: msg"
    { id: 'vmkpfx', test: r => r.m.charCodeAt(0) === 99 && r.m.startsWith('cpu'), run(r) {
      const e = /^cpu(\d+):(\d+)(?:\s+opID=(\S+?))?\)(?:(WARNING|ALERT|ERROR|NOTICE):\s)?(?:([A-Za-z][\w.-]{0,40}):\s?(?:(\d+):\s)?)?/.exec(r.m); if (!e) return;
      r.f.cpu = e[1]; r.f.world = e[2]; if (e[3]) r.f.opID = e[3]; if (e[5]) { r.f.module = e[5]; r.f.subcomp = e[5]; }
      if (e[4]) r.s = e[4] === 'WARNING' ? 1 : e[4] === 'NOTICE' ? 2 : 0; r.m = r.m.slice(e[0].length);
    } },
    // vobd: "[UserLevelCorrelator] 2738471131029us: [esx.audit.ssh.session.opened] text"
    { id: 'vob', test: r => r.m.charCodeAt(0) === 91 && /us: \[/.test(r.m.slice(0, 80)), run(r) {
      const e = /^\[(\w+)\]\s+(\d+)us:\s+\[([\w.]+)\]\s?/.exec(r.m); if (!e) return; r.f.correlator = e[1]; r.f.vob = e[3]; r.m = r.m.slice(e[0].length);
    } },
    // packet logs
    { id: 'pkt', test: r => r.m.indexOf('INET') >= 0, run(r) {
      const e = PKT.exec(r.m); if (!e) return; const f = r.f;
      if (e[1]) { f.vrf = e[1]; f.ifid = e[2]; } f.af = e[3]; f.reason = e[4]; if (e[5]) f.action = e[5]; if (e[6]) f.ruleset = e[6]; f.rule = e[7]; f.dir = e[8]; if (e[9]) f.len = e[9];
      f.proto = e[10].replace(/\s+/, ' '); if (e[11]) f.flags = e[11]; if (e[12]) { f.xsrc = e[12]; f.xsport = e[13]; } f.src = e[14]; f.sport = e[15]; f.dst = e[16]; f.dport = e[17];
      if (e[18]) f.flags = f.flags ? f.flags + ' ' + e[18] : e[18]; if (e[19] != null) { f.pkts_in = e[19]; f.pkts_out = e[20]; f.bytes_in = e[21]; f.bytes_out = e[22]; } if (e[23]) f.rule_tag = e[23];
      const pre = r.m.slice(0, e.index).trim().split(/\s+/).pop(); if (pre && /^[0-9a-f]{8}$/i.test(pre)) f.filter_hash = pre;
    } },
    // LB / nginx access: client, method, path, status, bytes, lb, vs, pool member, latency
    { id: 'access', test: r => r.m.indexOf('" ') > 0 && r.m.indexOf(' [') >= 0 && r.m.indexOf('"') > 0, run(r) {
      const e = CLF.exec(r.m); if (!e) return; const f = r.f;
      if (e[1]) { f.lb = e[1]; if (e[2] !== '(null)') f.vs = e[2]; } f.client = e[3]; if (e[4]) f.client_port = e[4]; if (e[5] !== '-') f.user = e[5]; f.method = e[7]; f.path = e[8]; if (e[9]) f.http_ver = e[9];
      f.status = e[10]; if (e[11] !== '-') f.bytes = e[11]; if (e[12] != null) { f.referer = e[12]; f.agent = e[13]; }
      const rest = e[14] || ''; let k; KV.lastIndex = 0; while ((k = KV.exec(rest))) if (!(k[1] in f)) f[k[1]] = unq(k[2]);
      if (!f.pool_member) { const u = /\b(\d{1,3}(?:\.\d{1,3}){3}:\d+)\b/.exec(rest); if (u) f.pool_member = u[1]; else if (f.upstream_addr) f.pool_member = f.upstream_addr; }
      if (!f.latency) { const t = f.request_time || f.upstream_response_time || ((/(?:^|\s)(\d+\.\d{3,6})(?=\s|$)/.exec(rest) || [])[1]); if (t) f.latency = t; }
      if (f.client === 'unix:' && /^\/lb_table\?source=/.test(f.path)) f.lb_internal = 'true';
      if (!r.f.level || lvOf(r.f.level) !== 0) r.s = +f.status >= 500 ? 0 : +f.status >= 400 ? 1 : 2;
    } },
    // IKE / IPsec (charon): "10[IKE] <vpn-1|7> IKE_SA vpn-1[7] established"
    { id: 'ike', test: r => /^(charon|iked|ipsec|strongswan|swanctl)/i.test(r.f.app || '') || /^\d+\[[A-Z]{2,4}\]\s/.test(r.m), run(r) {
      const e = /^(\d+)\[([A-Z]{2,4})\]\s(?:<([^|>]+)(?:\|(\d+))?>\s)?/.exec(r.m); if (!e) return; r.f.thread = e[1]; r.f.ike_sub = e[2]; if (e[3]) r.f.vpn_conn = e[3]; if (e[4]) r.f.ike_sa = e[4];
      if (/\b(failed|error|no proposal|AUTHENTICATION_FAILED)\b/i.test(r.m)) r.s = 0; else if (/\bdeleting\b/i.test(r.m)) r.s = 1;
    } },
    // sshd / sudo (auth.log)
    { id: 'auth', test: r => /^(sshd|sudo|login|su|passwd)$/.test(r.f.app || ''), run(r) {
      let e = /^(Accepted|Failed|Invalid user)\s+(?:(\w+)\s+for\s+)?(?:invalid user\s+)?(\S+)\s+from\s+(\S+)(?:\s+port\s+(\d+))?/.exec(r.m);
      if (e) { r.f.auth = e[1] === 'Accepted' ? 'success' : 'failure'; if (e[2]) r.f.auth_method = e[2]; r.f.user = e[3]; r.f.src = e[4]; if (e[5]) r.f.sport = e[5]; if (r.f.auth === 'failure') r.s = 1; return; }
      e = /^\s*(\S+)\s+:\s.*?USER=(\S+)\s*;\s*COMMAND=(.*)$/.exec(r.m); if (e) { r.f.user = e[1]; r.f.run_as = e[2]; r.f.command = e[3]; }
    } },
    // JSON body after the header (Edge nsx-event.log)
    { id: 'jsonbody', test: r => r.p !== 'json' && r.m.charCodeAt(0) === 123 && r.m.endsWith('}'), run(r) { try { flat(r.f, JSON.parse(r.m), ''); } catch (e) { } } },
    // key="value" pairs (NSX audit: UserName="admin", Src="…", ModuleName="Policy", Operation status="success") — two or more
    { id: 'kv', test: r => r.m.indexOf('="') > 0, run(r) {
      const re = /\b([A-Za-z][\w.]{0,40}(?: (?:status|value))?)="([^"]*)"/g; let k, n = 0; const o = {};
      while ((k = re.exec(r.m)) && n < 30) { o[k[1].replace(' ', '_')] = k[2]; n++; }
      if (n >= 2) for (const a in o) if (!(a in r.f)) r.f[a] = o[a];
    } },
  ];
  const LEVELWORD = /\b(FATAL|CRITICAL|ERROR|SEVERE|WARN(?:ING)?|NOTICE|INFO|DEBUG|TRACE)\b|\b(Error|Warning|Notice|Info|Debug|Critical|Fatal):/;
  const ERRWORD = /\b(error|failed|failure|critical|fatal|panic|denied|exception)\b/i, WARNWORD = /\bwarn(ing)?\b/i;
  const CONT = { esx8: /^--> /, vpxd: /^--> /, java: /^\s+at |^Caused by:|^\s+\.\.\. \d+ more/ };

  // parse one line. src = source name (merged logs), fmt = catalogue format id (hint), prev = previous record of the same source (continuations)
  function parse(line, src, fmt, prev) {
    const r = { r: line, t: NaN, s: -1, m: line, f: {}, p: '', i: 0 };
    const order = FMT[fmt] ? FMT[fmt].map(k => BYID[k]).concat(PARSERS) : PARSERS;
    for (const P of order) { const m = line.length ? P.re.exec(line) : null; if (m) { if (P.set(r, m) !== false) { r.p = P.id; break; } r.f = {}; r.m = line; r.s = -1; r.t = NaN; } }
    // continuation lines (esx8/vpxd "--> …", java stack traces) inherit the previous record's fields and severity
    if (prev && ((r.p === 'esx8' || r.p === 'vpxd') && CONT.esx8.test(r.m) || !r.p && CONT.java.test(line))) {
      r.f = Object.assign({}, prev.f, r.f.pri ? { pri: r.f.pri } : {}); r.f.cont = 'true'; r.s = prev.s; if (isNaN(r.t)) r.t = prev.t; if (src) r.f.source = src; r.k = prev.k; return r;
    }
    for (const X of POST) if (r.m && X.test(r)) X.run(r);
    if (r.s < 0) { const w = LEVELWORD.exec(r.m.slice(0, 160)); if (w) r.s = lvOf(w[1] || w[2]); }
    if (r.s < 0) r.s = ERRWORD.test(r.m) ? 0 : WARNWORD.test(r.m) ? 1 : 2;
    const raw = r.f.level; r.f.level = SEV[r.s]; if (raw && String(raw).toUpperCase() !== SEV[r.s]) r.f.level_raw = raw;      // level = the severity bucket used by the chips; the device's own word stays in level_raw
    if (src) r.f.source = src;
    if (fmt) r.f.fmt = fmt;
    return r;
  }

  // ───────────────────────── event types: mask what changes between lines of the same shape
  const MASKS = [
    [/\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b/gi, '‹uuid›'],
    [/\b(?:[0-9a-f]{2}[:-]){5}[0-9a-f]{2}\b/gi, '‹mac›'],
    [/\b\d{1,3}(?:\.\d{1,3}){3}(?:[:\/]\d+)?\b/g, '‹ip›'],
    [/\b(?:[0-9a-f]{1,4}:){2,7}[0-9a-f]{1,4}\b/gi, '‹ip6›'],
    [/\b0x[0-9a-f]+\b/gi, '‹hex›'],
    [/\b(?=[0-9a-f]*\d)(?=[0-9a-f]*[a-f])[0-9a-f]{8,}\b/gi, '‹hex›'],
    [/\d+(?:\.\d+)*/g, '#'],
  ];
  function mask(s) { s = String(s).slice(0, 400); for (const [re, to] of MASKS) s = s.replace(re, to); return s.replace(/\s+/g, ' ').trim().slice(0, 220); }
  const sig = r => r.k !== undefined ? r.k : (r.k = (r.f.app || '') + ' ' + mask(r.m));

  // ───────────────────────── filter engine
  const OPS = ['contains', 'notcontains', 'eq', 'ne', 'starts', 'regex', 'exists', 'notexists', 'gt', 'lt', 'ge', 'le'];
  const NOVAL = { exists: 1, notexists: 1 }, NUMOP = { gt: 1, lt: 1, ge: 1, le: 1 };
  const esc = s => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const getter = f => f === 'text' ? r => r.r : f === 'message' ? r => r.m : r => r.f[f];
  const vals = v => String(v == null ? '' : v).split(',').map(z => z.trim()).filter(Boolean);
  const glob = v => esc(v).replace(/\\\*/g, '.*').replace(/\\\?/g, '.');
  // One row -> predicate. Comma-separated values in one row are OR (vRLI); for negative operators none may match.
  function rowFn(row, errs) {
    const g = getter(row.f || 'text'), op = row.op || 'contains', v = row.v == null ? '' : String(row.v);
    if (op === 'exists') return r => { const x = g(r); return x != null && x !== ''; };
    if (op === 'notexists') return r => { const x = g(r); return x == null || x === ''; };
    if (NUMOP[op]) {
      const n = parseFloat(v); if (isNaN(n)) { errs.push({ row, e: 'Enter a number' }); return null; }
      const c = op === 'gt' ? (a => a > n) : op === 'lt' ? (a => a < n) : op === 'ge' ? (a => a >= n) : (a => a <= n);
      return r => { const x = g(r); if (x == null || x === '') return false; const a = parseFloat(x); return !isNaN(a) && c(a); };
    }
    if (op === 'regex') { let re; try { re = new RegExp(v, 'i'); } catch (e) { errs.push({ row, e: 'Invalid regular expression' }); return null; } if (!v) return null; return r => { const x = g(r); return x != null && re.test(x); }; }
    const L = vals(v); if (!L.length) return null;
    if (op === 'contains' || op === 'notcontains') {
      const re = new RegExp(L.map(z => /[*?]/.test(z) ? glob(z) : esc(z)).join('|'), 'i');
      return op === 'contains' ? r => { const x = g(r); return x != null && re.test(x); } : r => { const x = g(r); return x == null || !re.test(x); };
    }
    if (op === 'starts') { const re = new RegExp('^(?:' + L.map(z => glob(z)).join('|') + ')', 'i'); return r => { const x = g(r); return x != null && re.test(x); }; }
    if (op === 'eq' || op === 'ne') {
      const wild = L.some(z => /[*?]/.test(z));
      const re = wild ? new RegExp('^(?:' + L.map(glob).join('|') + ')$', 'i') : null, S = new Set(L.map(z => z.toLowerCase())), N = L.map(parseFloat);
      const hit = x => { if (x == null) return false; const s = String(x); if (re) return re.test(s); if (S.has(s.toLowerCase())) return true; const a = parseFloat(s); return !isNaN(a) && /^-?[\d.]+$/.test(s) && N.some(n => n === a); };
      return op === 'eq' ? r => hit(g(r)) : r => !hit(g(r));
    }
    errs.push({ row, e: 'Unknown operator' }); return null;
  }
  // Smart free-text box: "quoted phrase", -exclude, field:value, field:"a b", -field:value, field>=10, field!=x, field:val* (glob)
  const TOK = /(-)?(?:([A-Za-z_][\w.@-]*)(:|>=|<=|!=|>|<|=))?("([^"]*)"?|[^\s]*)/g;
  function parseText(text, known) {
    const rows = []; let m; TOK.lastIndex = 0; text = String(text || '');
    while ((m = TOK.exec(text))) {
      if (!m[0]) { TOK.lastIndex++; if (TOK.lastIndex > text.length) break; continue; }
      const neg = !!m[1]; let f = m[2], op = m[3]; const quoted = m[4][0] === '"'; const v = quoted ? m[5] : m[4];
      if (m[0] === '-' || (!v && !f)) continue;
      if (f && !(known && (known.has ? known.has(f) : known[f])) && !STD.includes(f)) { // not a field: treat the whole token as text
        rows.push({ f: 'text', op: neg ? 'notcontains' : 'contains', v: (f + op + v), raw: 1 }); continue; }
      if (!f) { if (v) rows.push({ f: 'text', op: neg ? 'notcontains' : 'contains', v, phrase: quoted }); continue; }
      if (!v && op === ':') { rows.push({ f, op: neg ? 'notexists' : 'exists' }); continue; }
      const o = op === '>' ? 'gt' : op === '<' ? 'lt' : op === '>=' ? 'ge' : op === '<=' ? 'le' : op === '!=' ? 'ne' : 'eq';
      rows.push({ f, op: neg ? ({ eq: 'ne', ne: 'eq', gt: 'le', lt: 'ge', ge: 'lt', le: 'gt' })[o] : o, v });
    }
    return rows;
  }
  const STD = ['text', 'message', 'host', 'app', 'pid', 'level', 'source'];
  // query = {text, rows:[row | {any:[row…]}], match:'all'|'any', sev:[bool×4], win:[t0,t1]|null, type:signature|null}
  function compile(q, known) {
    const errs = [], tests = [];
    for (const r of parseText(q.text, known)) { const fn = rowFn(r, errs); if (fn) tests.push(fn); }
    const one = row => { if (row.off) return null; if (row.any) { const fs = row.any.filter(z => !z.off).map(z => rowFn(z, errs)).filter(Boolean); return fs.length ? (r => { for (const f of fs) if (f(r)) return true; return false; }) : null; } return rowFn(row, errs); };
    // rows with qk (quick chips such as DROP / REJECT) always narrow the result: they are ANDed whatever Match all/any says
    const rows = (q.rows || []).filter(Boolean), fs = rows.filter(r => !r.qk).map(one).filter(Boolean), qs = rows.filter(r => r.qk).map(one).filter(Boolean);
    if (fs.length) { if (q.match === 'any') tests.push(r => { for (const f of fs) if (f(r)) return true; return false; }); else tests.push(...fs); }
    tests.push(...qs);
    if (q.type) { const k = q.type; tests.push(r => sig(r) === k); }
    const n = tests.length, t0 = tests[0], t1 = tests[1];
    const base = n === 0 ? () => true : n === 1 ? t0 : n === 2 ? r => t0(r) && t1(r) : r => { for (let i = 0; i < n; i++) if (!tests[i](r)) return false; return true; };
    const sev = q.sev && q.sev.length === 4 ? q.sev.map(Boolean) : [true, true, true, true];
    return { base, sev, win: q.win || null, err: errs };
  }

  // ───────────────────────── ring buffer
  // Lynceus 자신이 읽느라 장비가 남긴 줄(NSX Manager 로그를 NSX API로 읽을 때마다 node-mgmt · platform-client · mpa-client에 몇 줄씩 생긴다).
  // 실측(NSX 4.2.3 syslog): 'GET /api/v1/node/logs/…' 접근 줄(python-requests) + 같은 pid · tid에서 그 요청을 받은 줄부터 응답을 보낸 줄까지(correlationId로 묶임)
  const SELF_A = /(?:'GET |invoking GET )\/api\/v1\/(?:cluster\/[\w-]+\/)?node\/logs\b/, SELF_UA = /python-requests\/|\[ProcessApiRequest\] invoking GET/;
  const SELF_K = /\bNSX (\d+) - \[[^\]]*?\btid="(\d+)"/, SELF_C = /corr?elationId[:\s(]*([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})/i;
  function selfMark(st, R, base, r) {
    const kk = SELF_K.exec(r.r), k = kk && kk[1] + '/' + kk[2], cm = SELF_C.exec(r.r), c = cm && cm[1], set = z => { if (!z.self) { z.self = 1; st.n++; return true; } return false; };
    if (SELF_A.test(r.r) && SELF_UA.test(r.r)) {
      set(r);
      if (k && /invoking GET/.test(r.r)) {      // 요청을 받은 줄(MpaRpcMsgHandler … correlationId)까지 같은 pid · tid를 거슬러 올라간다
        for (let j = r.i - base - 1, n = 0; j >= 0 && n < 12; j--) { const z = R[j]; if (r.t - z.t > 3000) break; const zk = SELF_K.exec(z.r); if (!zk || zk[1] + '/' + zk[2] !== k) continue; n++; if (set(z)) st.retro = true; const zc = SELF_C.exec(z.r); if (zc) { st.c.add(zc[1]); if (/MpaRpcMsgHandler/.test(z.r)) break; } }
        st.open.set(k, r.t);
      }
      return;
    }
    if (c && st.c.has(c)) { set(r); if (k && /RespondMsg : Sent response/.test(r.r)) st.open.set(k, -r.t); return; }      // 응답을 보낸 뒤에는 같은 스레드의 마무리 줄(rx-callback took) 하나만 더 본다
    if (k && st.open.has(k)) { const t0 = st.open.get(k); if (t0 < 0) { if (/rx-callback took/.test(r.r) && r.t + t0 < 2000) set(r); st.open.delete(k); } else if (r.t - t0 < 5000) set(r); else st.open.delete(k); }
    if (st.c.size > 400) st.c = new Set([...st.c].slice(-200));
  }
  class Store {
    constructor(cap) { this.cap = cap || 100000; this.R = []; this.base = 0; this.seq = 0; this.fields = new Map(); this.lastT = NaN; this.dropped = 0; this.prev = new Map(); this.me = { c: new Set(), open: new Map(), n: 0, retro: false }; }
    push(lines, src, fmt) {
      const out = [], now = Date.now(), pk = src || '';
      for (const l of lines) {
        if (l == null || l === '') continue; const r = parse(l, src, fmt, this.prev.get(pk)); r.i = this.seq++; this.prev.set(pk, r);
        if (isNaN(r.t)) r.t = isNaN(this.lastT) ? now : this.lastT; else this.lastT = r.t;
        for (const k in r.f) this.fields.set(k, (this.fields.get(k) || 0) + 1);
        this.R.push(r); out.push(r); selfMark(this.me, this.R, this.base, r);
      }
      if (!this.hold && this.R.length > this.cap * 1.1) this.trim();
      return out;
    }
    trim() { if (this.R.length <= this.cap) return; const d = this.R.length - this.cap; this.R = this.R.slice(d); this.base += d; this.dropped += d; }
    // add older lines (history) for several sources: drop lines already present, order everything by time, renumber, trim to the cap
    merge(groups) {
      const have = new Set(this.R.map(r => (r.f.source || '') + '\u0000' + r.r)); this.hold = true; const prev = this.prev; let n = 0;
      try { for (const g of groups) { this.prev = new Map(); const L = g.lines.filter(l => l && !have.has((g.src || '') + '\u0000' + l)); n += this.push(L, g.src, g.fmt).length; } } finally { this.hold = false; this.prev = prev; }
      this.R.sort((a, b) => a.t - b.t || a.i - b.i); const b0 = this.base; this.R.forEach((r, i) => { r.i = b0 + i; }); this.seq = b0 + this.R.length; this.trim(); return n;
    }
    clear() { this.base = this.seq; this.R = []; this.fields = new Map(); this.lastT = NaN; this.prev = new Map(); this.me = { c: new Set(), open: new Map(), n: 0, retro: false }; }
  }
  // first index in a seq-sorted record array with r.i >= seq
  function lbSeq(a, seq) { let lo = 0, hi = a.length; while (lo < hi) { const m = (lo + hi) >> 1; if (a[m].i < seq) lo = m + 1; else hi = m; } return lo; }

  // ───────────────────────── highlight palette (accessible on the light and the dark log background)
  // Mid-tone backgrounds with luminance 0.13..0.30: contrast >= 3:1 against both #ffffff and #0b1726, and text in black or white >= 4.5:1.
  const HPAL = ['#2f7ed8', '#e8743b', '#0f9b8e', '#9f6bdb', '#d65f9b', '#5a9e2f', '#c99a1e', '#3f5fc0', '#1ba3d0', '#b45309', '#7a7f00', '#c2417a'];
  function lum(hex) { const c = [1, 3, 5].map(i => parseInt(hex.slice(i, i + 2), 16) / 255).map(v => v <= 0.03928 ? v / 12.92 : Math.pow((v + 0.055) / 1.055, 2.4)); return 0.2126 * c[0] + 0.7152 * c[1] + 0.0722 * c[2]; }
  const contrast = (a, b) => { const x = lum(a), y = lum(b); return (Math.max(x, y) + 0.05) / (Math.min(x, y) + 0.05); };
  const inkOn = bg => contrast(bg, '#000000') >= contrast(bg, '#ffffff') ? '#000000' : '#ffffff';
  // compile one highlight term -> RegExp (global) or {error}
  function hlRe(h) {
    if (!h || !h.t) return null;
    try { return new RegExp(h.re ? h.t : esc(h.t), h.cs ? 'g' : 'gi'); } catch (e) { return { error: String(e.message || e) }; }
  }

  const Core = { SEV, PARSERS, POST, FMT, parse, tsp, mask, sig, compile, parseText, rowFn, Store, lbSeq, OPS, HPAL, contrast, inkOn, hlRe, lum };
  if (typeof module !== 'undefined' && module.exports) { module.exports = Core; }
  if (typeof document === 'undefined') return;
  root.LogX = Object.assign(root.LogX || {}, Core);
})(typeof window !== 'undefined' ? window : globalThis);

/* ═════════════════════════ UI ═════════════════════════
 * Log text is always written with innerHTML (escaped) or into .raw elements: in Korean mode app.js translates textContent.
 */
(function (root) {
  if (typeof document === 'undefined' || !root.LogX) return;
  const X = root.LogX, SEV = X.SEV, H = 20;
  // Korean strings (source of truth for these keys: tools/i18n/ko_ov.json). Merged into KO.x for keys the app does not have yet, like search.js.
  const LKO = {"+ Any of": "+ 하나라도 일치", "+ Filter": "+ 필터", "+ Highlight (Enter)": "+ 강조(Enter)", "+ Row": "+ 행", "Add a filter row: field, operator and value": "필터 행(필드, 연산자, 값)을 추가합니다", "Add a group whose rows are combined with OR: a line passes when any row matches": "행을 OR로 묶는 그룹을 추가합니다. 행 중 하나라도 일치하면 해당 줄이 표시됩니다", "All terms must match (case-insensitive). \"quoted phrase\" matches exactly. -word excludes. field:value filters a field (level:ERROR, comp:nsx-edge, errorCode:MPA*). field>N compares numbers.": "모든 단어가 일치해야 합니다(대소문자 무시). \"따옴표 구문\"은 그대로 일치하는 줄을 찾고, -단어는 제외합니다. 필드:값은 필드를 거릅니다(level:ERROR, comp:nsx-edge, errorCode:MPA*). 필드>N은 숫자를 비교합니다.", "Any of these (OR)": "다음 중 하나라도 일치(OR)", "Change colour": "색 변경", "Choose the logs to stream. Several logs of this device can be merged into one list": "실시간으로 볼 로그를 선택합니다. 이 장비의 로그 여러 개를 한 목록으로 합칠 수 있습니다", "Clear all filters": "모든 필터 지우기", "Click to show or hide. Shift-click shows only this level": "클릭하면 표시 여부를 전환합니다. Shift 클릭은 이 수준만 표시합니다", "Click: filter on this value. Click again: exclude it. Third click: remove": "클릭: 이 값으로 필터링, 다시 클릭: 제외, 세 번째 클릭: 필터 해제", "Click: filter on this value. Shift-click: exclude it": "클릭: 이 값으로 필터링, Shift 클릭: 이 값 제외", "Click: next match. Shift-click: previous match. Double-click: edit": "클릭: 다음 일치 항목, Shift 클릭: 이전 일치 항목, 두 번 클릭: 편집", "Click: this interval. Drag: a time window": "클릭: 이 구간 선택, 끌기: 시간 범위 지정", "Copy line": "줄 복사", "Copy the last 5,000 lines": "마지막 5,000줄 복사", "Event count over time appears here": "시간별 이벤트 수가 여기에 표시됩니다", "Event type": "이벤트 유형", "Event types": "이벤트 유형", "Events per {1}": "{1}당 이벤트", "Export as .log (raw lines)": ".log로 내보내기(원문 줄)", "Export as .csv (parsed fields)": ".csv로 내보내기(추출 필드)", "Field": "필드", "Field: Text is the whole line; Message is the line without the header; the rest are extracted fields": "필드: 텍스트는 줄 전체, 메시지는 머리글을 제외한 본문이며, 나머지는 추출 필드입니다", "Fields appear when lines arrive.": "줄이 들어오면 필드가 표시됩니다.", "Find a field": "필드 찾기", "Find a log": "로그 찾기", "Hide similar events": "유사한 이벤트 숨기기", "Highlight": "강조", "Highlight matches. Click to scroll there": "강조 일치 위치입니다. 클릭하면 해당 위치로 이동합니다", "Highlight selection": "선택 영역 강조", "Highlight term": "강조 단어", "Large reads take longer and use more memory. The view keeps at most 100,000 lines.": "많이 읽을수록 시간과 메모리가 더 듭니다. 화면에는 최대 100,000줄을 유지합니다.", "Last {1} MB of each log": "로그마다 마지막 {1}MB", "Load earlier ▾": "이전 줄 불러오기 ▾", "Loaded {1} earlier lines": "이전 줄 {1}개를 불러왔습니다", "Log in to device": "장비에 로그인", "Match": "일치 조건", "Match case": "대소문자 구분", "Name for this query": "쿼리 이름", "No lines match the filters.": "필터와 일치하는 줄이 없습니다.", "No lines to export": "내보낼 줄이 없습니다", "No logs match": "일치하는 로그가 없습니다", "No saved queries yet. The filters, the search and the highlights are saved together.": "저장된 쿼리가 없습니다. 필터, 검색어, 강조가 함께 저장됩니다.", "Not available on this device": "이 장비에서는 사용할 수 없습니다", "Not streaming": "스트리밍 중지됨", "Not streaming. Choose the logs and start the stream.": "스트리밍 중이 아닙니다. 로그를 선택하고 스트리밍을 시작합니다.", "Operator": "연산자", "Read earlier lines from the log file on the device and put them before the live lines": "장비의 로그 파일에서 이전 줄을 읽어 실시간 줄 앞에 넣습니다", "Read the end of each selected log file": "선택한 로그 파일마다 끝부분 읽기", "Reading {1} MB of earlier lines": "이전 줄 {1}MB를 읽는 중", "Regular expression": "정규식", "Remove all lines from this view": "이 화면의 모든 줄 지우기", "Remove this filter": "이 필터 삭제", "Remove this group": "이 그룹 삭제", "Save the current query": "현재 쿼리 저장", "Saved queries": "저장된 쿼리", "Saved queries ▾": "저장된 쿼리 ▾", "Search: words, \"a phrase\", -exclude, level:ERROR comp:nsx-edge": "검색: 단어, \"구문\", -제외, level:ERROR comp:nsx-edge", "Select several logs to merge them into one list. A Source column shows where each line came from": "로그를 여러 개 선택하면 한 목록으로 합칩니다. 소스 열에 각 줄의 출처가 표시됩니다", "Show similar events": "유사한 이벤트만 표시", "Stream selected logs": "선택한 로그 스트리밍", "Streaming {1} of {2} logs": "로그 {2}개 중 {1}개 스트리밍 중", "Text (whole line)": "텍스트(줄 전체)", "Time window": "시간 범위", "Time window ±1 min": "시간 범위 ±1분", "Turn off": "끄기", "Turn on": "켜기", "Turn this filter on or off without removing it": "필터를 삭제하지 않고 켜거나 끕니다", "Type a word and press Enter. Up to 12 terms, each in its own colour": "단어를 입력하고 Enter를 누릅니다. 최대 12개까지 단어마다 다른 색으로 강조합니다", "Up to {1} highlight terms": "강조 단어는 최대 {1}개입니다", "Value (comma = any of)": "값(쉼표 = 하나라도 일치)", "all": "모두", "any": "하나라도", "contains": "포함", "does not contain": "포함하지 않음", "does not exist": "존재하지 않음", "equals": "같음", "exists": "존재함", "filter {1} ms": "필터 {1}ms", "invalid regex": "잘못된 정규식", "lines": "줄", "matches regex": "정규식 일치", "not equals": "같지 않음", "of these filters": "필터와 일치", "oldest {1} dropped (limit {2})": "오래된 {1}줄 삭제됨(한도 {2})", "starts with": "다음으로 시작", "values": "값", "{1} event types in {2} lines. Numbers, hex, UUIDs, IPs and MACs are masked. Click a type to show only its events": "{2}줄에서 이벤트 유형 {1}개를 찾았습니다. 숫자, 16진수, UUID, IP, MAC은 가렸습니다. 유형을 클릭하면 해당 이벤트만 표시합니다", "{1} filters": "필터 {1}개", "{1} highlights": "강조 {1}개", "{1} lines match the filters": "필터와 일치하는 줄 {1}개", "{1} of {2} lines": "{2}줄 중 {1}줄", "↓ Latest": "↓ 최신", "Logs": "로그", "Copy": "복사", "Copied": "복사했습니다", "Saved": "저장됨", "Delete": "삭제", "Remove": "삭제", "Pause": "일시 정지", "Resume": "재개", "Paused": "일시 정지됨", "Clear": "지우기", "Save": "저장", "Export ▾": "내보내기 ▾", "Fields": "필드", "Events": "이벤트", "Message": "메시지", "Connecting": "연결 중", "Waiting for log lines": "로그 줄을 기다리는 중", "Logs: ": "로그: ", "Start streaming": "스트리밍 시작", "Stop": "중지", "Hide fields": "필드 숨기기", "{1} min": "{1}분", "{1} s": "{1}초", "{1} ms": "{1}ms", "Raw lines": "원문 줄", "Compact": "간단히", "Compact shows the time, the program and the message. Raw shows each line as the device wrote it": "간단히 보기는 시각, 프로그램, 메시지를 표시합니다. 원문 줄은 장비가 기록한 줄을 그대로 표시합니다"};
  // added 2026-12-05 (compact toolbar, ⋯ menu, locked logs). Also listed for tools/i18n/ko_ov.json
  Object.assign(LKO, {"More actions": "추가 작업", "Show in this pane": "이 작업 칸에 표시", "Histogram": "히스토그램", "Highlight ({1})": "강조({1})", "Events, Event types and Fields": "이벤트, 이벤트 유형, 필드", "Edge root login is needed to read the locked logs": "잠긴 로그를 읽으려면 Edge root 로그인이 필요합니다", "ESX root login is needed to read the locked logs": "잠긴 로그를 읽으려면 ESX root 로그인이 필요합니다", "Edge CLI login is needed to read the locked logs": "잠긴 로그를 읽으려면 Edge CLI 로그인이 필요합니다", "Log in": "로그인", "Locked": "잠김"});
  // added 2026-12-06 (Lynceus self-query lines, poll interval). Also listed for tools/i18n/ko_ov.json
  Object.assign(LKO, {"Hide Lynceus queries": "Lynceus 조회 줄 숨기기", "Lynceus queries": "Lynceus 조회 줄", "A line the device wrote because Lynceus read this log": "Lynceus가 이 로그를 읽어서 장비가 남긴 줄", "read every {1} s": "{1}초마다 조회", "Lines the device writes because Lynceus reads its log over the NSX API (access log of GET /api/v1/node/logs and the request handling that follows, linked by correlationId). Shown dimmed; select to hide them from the list and the chart": "Lynceus가 NSX API로 로그를 읽을 때 장비가 남기는 줄입니다(GET /api/v1/node/logs 접근 기록과 이어지는 요청 처리 줄, correlationId로 연결). 흐리게 표시하며, 선택하면 목록과 그래프에서 숨깁니다"});
  const isKO = () => typeof KO !== 'undefined' && KO && KO.x;
  const tr = s => isKO() ? (LKO[s] != null ? LKO[s] : (typeof T === 'function' ? T(s) : s)) : s;
  const fmt = (s, ...a) => tr(s).replace(/\{(\d)\}/g, (m, i) => a[i - 1]);
  const lsx = (k, v) => { try { if (typeof ls === 'function') return ls(k, v); if (v === undefined) return JSON.parse(localStorage.getItem(k)); localStorage.setItem(k, JSON.stringify(v)); } catch (e) { return null; } };
  const esc = s => String(s == null ? '' : s).replace(/[&<>"]/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' })[c]);
  const num = n => Number(n).toLocaleString('en-US');
  const p2 = n => (n < 10 ? '0' : '') + n, p3 = n => (n < 10 ? '00' : n < 100 ? '0' : '') + n;
  const hms = t => { const d = new Date(t); return p2(d.getHours()) + ':' + p2(d.getMinutes()) + ':' + p2(d.getSeconds()); };
  const hmsm = t => hms(t) + '.' + p3(new Date(t).getMilliseconds());
  function E(tag, a, ...kids) {
    const e = document.createElement(tag);
    for (const k in a || {}) {
      const v = a[k]; if (v == null || v === false) continue;
      if (k === 'class') e.className = v; else if (k === 'text') e.textContent = tr(v); else if (k === 'html') e.innerHTML = v;
      else if (k.startsWith('on')) e.addEventListener(k.slice(2), v); else if (k === 'title' || k === 'placeholder' || k === 'aria-label') e.setAttribute(k, tr(v));
      else if (k === 'style' && typeof v === 'object') Object.assign(e.style, v); else if (k === 'value') e.value = v; else if (k === 'checked' || k === 'disabled' || k === 'hidden') e[k] = !!v; else e.setAttribute(k, v);
    }
    for (const c of kids.flat()) if (c != null && c !== false) e.append(typeof c === 'string' ? document.createTextNode(tr(c)) : c);
    return e;
  }
  const SRCPAL = ['#4795e8', '#12a698', '#e27a3a', '#9f84ec', '#da6ca2', '#5ea830', '#bf8b2e', '#1ba3d0'];
  const OPL = [['contains', 'contains'], ['notcontains', 'does not contain'], ['eq', 'equals'], ['ne', 'not equals'], ['starts', 'starts with'], ['regex', 'matches regex'], ['exists', 'exists'], ['notexists', 'does not exist'], ['gt', '>'], ['lt', '<'], ['ge', '>='], ['le', '<=']];
  const PRI = ['level', 'source', 'host', 'app', 'comp', 'subcomp', 's2comp', 'errorCode', 'username', 'user', 'audit', 'action', 'rule_id', 'src_ip', 'dst_ip', 'dst_port', 'proto', 'status', 'client', 'pool_member', 'sub', 'subcomp', 'cpu', 'world', 'opID'];
  const MAXHL = 12;

  function css() {
    if (document.getElementById('lx-css')) return;
    const L = '--lx-bg:#fbfcfd;--lx-fg:#1b2a32;--lx-mut:#5f6f7c;--lx-line:#d5dde3;--lx-hov:#eef3f7;--lx-sel:#e3eefa;--lx-e:#c8303c;--lx-w:#935f00;--lx-i:#2f6fb5;--lx-d:#7b8794;--lx-grid:#e6ebef';
    const s = document.createElement('style'); s.id = 'lx-css';
    s.textContent = `
.lx{--lx-bg:#0b1726;--lx-fg:#d6e4f0;--lx-mut:#8ea3b6;--lx-line:#26384d;--lx-hov:#11233a;--lx-sel:#16304f;--lx-e:#f4857f;--lx-w:#eab35a;--lx-i:#4f9be8;--lx-d:#7f8c99;--lx-grid:#26323d;display:flex;flex-direction:column;gap:6px;height:100%;min-height:0;font-size:13px;color:var(--fg)}
:root[data-theme=light] .lx{${L}}
@media(prefers-color-scheme:light){:root:not([data-theme=dark]) .lx{${L}}}
.lx-page{height:calc(100vh - 232px);min-height:520px}
.lx button.lx-b{display:inline-flex;align-items:center;gap:5px;width:auto;min-height:26px;padding:1px 9px;font-size:12px;border:1px solid var(--line);border-radius:3px;background:var(--card);color:var(--fg);white-space:nowrap;cursor:pointer;text-align:center}
.lx button.lx-b:hover{background:var(--soft)}.lx button.lx-b.lx-on{border-color:var(--ac);color:var(--ac);font-weight:600}
.lx button.lx-b:disabled{opacity:.5;cursor:default}
.lx-bar{display:flex;flex-wrap:wrap;gap:6px;align-items:center;min-width:0}
.lx-sp1{flex:1}
.lx-q{flex:1 1 300px;min-width:200px;font:12px ui-monospace,Menlo,monospace;min-height:28px;padding:2px 8px}
.lx-q.lx-bad,.lx-rw .lx-bad{outline:2px solid var(--lx-e)}
.lx-st{color:var(--mut);font-size:12px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;max-width:100%}
.lx-st b{color:var(--fg);font-weight:600}.lx-st .lx-bad{color:var(--lx-e)}
.lx-sv{display:inline-flex;align-items:center;gap:6px;min-height:24px;border:1px solid var(--line);border-radius:12px;padding:0 10px;background:var(--card);color:var(--fg);font-size:12px;cursor:pointer;width:auto}
.lx-sv i{width:9px;height:9px;border-radius:50%;flex:none}.lx-sv b{font-weight:600;font-variant-numeric:tabular-nums}
.lx-sv.lx-off{opacity:.5}.lx-sv.lx-off span{text-decoration:line-through}
.lx-rows{display:flex;flex-direction:column;gap:4px}.lx-rows:empty{display:none}
.lx-rw{display:flex;gap:6px;align-items:center;flex-wrap:wrap}
.lx-rw select,.lx-rw input{min-height:26px;font-size:12px;padding:1px 6px}.lx-rw input.lx-v{flex:1 1 200px;min-width:140px;font-family:ui-monospace,Menlo,monospace}
.lx-rw.lx-off>*:not(.lx-tg){opacity:.45}
.lx-any{border:1px dashed var(--line);border-left:3px solid var(--ac);border-radius:4px;padding:6px 8px;display:flex;flex-direction:column;gap:4px}
.lx-any>.lx-h{font-size:12px;font-weight:600;color:var(--mut);display:flex;gap:8px;align-items:center}
.lx-x{width:auto;min-height:22px;padding:0 6px;border:0;background:none;color:var(--mut);cursor:pointer;font-size:15px;line-height:1}.lx-x:hover{color:var(--lx-e)}
.lx-tg{width:auto;margin:0}
.lx-chip{display:inline-flex;align-items:center;gap:6px;border:1px solid var(--line);border-radius:3px;background:var(--soft);padding:1px 4px 1px 8px;font-size:12px;max-width:100%}
.lx-chip code{font:11px ui-monospace,Menlo,monospace;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;max-width:520px}
.lx-hl{display:flex;flex-wrap:wrap;gap:5px;align-items:center}
.lx-hc{display:inline-flex;align-items:center;gap:1px;border:1px solid var(--line);border-radius:13px;padding:1px 3px 1px 3px;background:var(--card);font-size:12px;max-width:340px}
.lx-hc.lx-off .lx-ht{opacity:.4;text-decoration:line-through}.lx-hc.lx-err{border-color:var(--lx-e)}
.lx-hc .lx-sw{width:14px;height:14px;border-radius:50%;border:1px solid rgba(127,127,127,.6);cursor:pointer;flex:none;padding:0;min-height:0}
.lx-ht{border-radius:9px;padding:0 7px;font:12px/18px ui-monospace,Menlo,monospace;cursor:pointer;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;max-width:170px;border:0;min-height:0;width:auto}
.lx-hn{font-size:11px;color:var(--mut);padding:0 4px;font-variant-numeric:tabular-nums;white-space:nowrap}.lx-hc.lx-err .lx-hn{color:var(--lx-e);font-weight:600}
.lx-hb{width:auto;min-height:18px;min-width:20px;padding:0 3px;border:0;border-radius:3px;background:none;color:var(--mut);font:11px ui-monospace,Menlo,monospace;cursor:pointer}
.lx-hb.lx-on{background:var(--ac);color:var(--acf)}.lx-hb:hover{color:var(--fg)}
.lx-hi{width:170px;min-height:24px;font-size:12px;padding:1px 8px}
.lx-chart{position:relative;height:96px;flex:none;border:1px solid var(--line);border-radius:4px;background:var(--card);user-select:none}
.lx-chart canvas{position:absolute;inset:0;width:100%;height:100%;cursor:crosshair}
.lx-chart canvas:focus-visible{outline:2px solid var(--ac);outline-offset:-2px}.lx-chart canvas.lx-pan{cursor:grabbing}
.lx-zt{position:absolute;top:2px;right:4px;display:flex;gap:2px;z-index:2;opacity:0;pointer-events:none;transition:opacity .12s}
.lx-chart:hover .lx-zt,.lx-chart:focus-within .lx-zt,.lx-zt.lx-on{opacity:1;pointer-events:auto}@media (hover:none){.lx-zt{opacity:1;pointer-events:auto}}
.lx-zt button{width:auto;min-width:22px;min-height:20px;padding:0 6px;border:1px solid var(--line);border-radius:4px;background:var(--card);color:var(--fg);font-size:12px;line-height:18px;cursor:pointer}
.lx-zt button:hover{background:var(--soft,rgba(127,127,127,.15))}.lx-zt button[hidden]{display:none}
.lx-zh{position:absolute;left:50%;bottom:4px;transform:translateX(-50%);z-index:2;pointer-events:none;background:var(--card);border:1px solid var(--line);border-radius:10px;padding:1px 8px;font-size:11.5px;white-space:nowrap}
.lx-tip{position:absolute;pointer-events:none;background:var(--card);border:1px solid var(--line);border-radius:4px;box-shadow:0 4px 14px rgba(0,0,0,.25);padding:6px 8px;font-size:12px;z-index:3;white-space:nowrap}
.lx-tip i{display:inline-block;width:8px;height:8px;border-radius:50%;margin-right:5px}
.lx-body{flex:1;display:flex;gap:6px;min-height:0}
.lx-main{flex:1;display:flex;flex-direction:column;min-width:0;min-height:0}
.lx-tabs{display:flex;align-items:center;gap:4px;border-bottom:1px solid var(--line);min-height:32px;flex-wrap:wrap}
.lx-tab{width:auto;min-height:30px;padding:0 12px;border:0;border-bottom:3px solid transparent;background:none;color:var(--fg);font-size:13px;cursor:pointer}
.lx-tab.lx-on{border-bottom-color:var(--ac);font-weight:600}
.lx-cnt{color:var(--mut);font-size:12px;margin-left:6px;white-space:nowrap}
.lx-list{flex:1;display:flex;min-height:0;background:var(--lx-bg);border:1px solid var(--lx-line);border-top:0;border-radius:0 0 4px 4px;position:relative}
.lx-vp{flex:1;overflow:auto;position:relative;font:12px/20px ui-monospace,Menlo,monospace;color:var(--lx-fg);outline:none}
.lx-sz{position:relative;min-height:100%}
.lx-r{position:absolute;left:0;right:0;height:20px;white-space:pre;overflow:hidden;text-overflow:ellipsis;padding:0 30px 0 9px;border-left:3px solid transparent;cursor:pointer}
.lx-r:hover{background:var(--lx-hov)}.lx-r.lx-xp{background:var(--lx-sel)}.lx-r.lx-fl{animation:lxfl 1.6s}
@keyframes lxfl{0%,55%{box-shadow:inset 0 0 0 2px var(--ac);background:var(--lx-sel)}100%{box-shadow:none}}
.lx-r .lx-tm{color:var(--lx-mut)}.lx-r .lx-cx{color:var(--lx-i)}.lx-r.s0 .lx-cx,.lx-r.s1 .lx-cx{color:inherit;opacity:.85}
.lx-r.lx-self{opacity:.42}.lx-me{display:inline-block;font-size:10px;line-height:14px;padding:0 5px;margin-right:6px;border-radius:7px;border:1px solid var(--lx-line);color:var(--lx-mut);vertical-align:1px}.lx-selfb{display:inline-flex;align-items:center;gap:4px;cursor:pointer;white-space:nowrap}.lx-selfb input{margin:0}
.lx-r.s0{border-left-color:var(--lx-e);color:var(--lx-e)}.lx-r.s1{border-left-color:var(--lx-w);color:var(--lx-w)}.lx-r.s2{border-left-color:var(--lx-i)}.lx-r.s3{border-left-color:var(--lx-d);color:var(--lx-mut)}
.lx-r .lx-cp{position:absolute;right:4px;top:1px;display:none;width:auto;min-height:18px;padding:0 6px;font:11px system-ui,sans-serif;border:1px solid var(--lx-line);border-radius:3px;background:var(--lx-bg);color:var(--lx-fg);cursor:pointer}
.lx-r:hover .lx-cp{display:block}
.lx-src{display:inline-block;min-width:8ch;max-width:12ch;overflow:hidden;text-overflow:ellipsis;vertical-align:top;margin-right:8px;color:var(--lx-mut)}
.lx-src i{display:inline-block;width:7px;height:7px;border-radius:50%;margin-right:4px;vertical-align:1px}
mark.lx-m{border-radius:2px;padding:0 1px;font-weight:600}
.lx-d{position:absolute;left:0;right:0;padding:6px 12px 10px 14px;border-left:3px solid var(--ac);background:var(--lx-sel);white-space:pre-wrap;overflow-wrap:anywhere;font:12px/18px ui-monospace,Menlo,monospace;color:var(--lx-fg)}
.lx-d .lx-kv{display:flex;flex-wrap:wrap;gap:4px;margin:8px 0 6px;font-family:system-ui,sans-serif}
.lx-d .lx-kv button{width:auto;min-height:20px;padding:0 7px;border:1px solid var(--lx-line);border-radius:10px;background:var(--lx-bg);color:var(--lx-fg);font:11px ui-monospace,Menlo,monospace;cursor:pointer}
.lx-d .lx-kv button b{color:var(--lx-i);font-weight:600}.lx-d .lx-kv button:hover{border-color:var(--ac)}
.lx-d .lx-ac{display:flex;flex-wrap:wrap;gap:6px;font-family:system-ui,sans-serif}
.lx-d .lx-ac button{width:auto;min-height:22px;padding:0 9px;border:1px solid var(--lx-line);border-radius:3px;background:var(--lx-bg);color:var(--lx-fg);font-size:11px;cursor:pointer;text-transform:uppercase;letter-spacing:.06em;font-weight:600}
.lx-tk{width:12px;flex:none;border-left:1px solid var(--lx-line);cursor:pointer}
.lx-emp{padding:18px;color:var(--lx-mut);font-family:system-ui,sans-serif;white-space:normal}
.lx-fol{position:absolute;right:22px;bottom:10px;z-index:2;width:auto;min-height:26px;padding:0 10px;border-radius:13px;border:1px solid var(--ac);background:var(--ac);color:var(--acf);font-size:12px;cursor:pointer;box-shadow:0 2px 8px rgba(0,0,0,.3)}
.lx-side{width:270px;flex:none;overflow:auto;border:1px solid var(--line);border-radius:4px;background:var(--card);padding:6px 8px 10px}
.lx-side h4{margin:4px 0 6px;font-size:13px;font-weight:600;display:flex;align-items:center;gap:6px}
.lx-side input{width:100%;min-height:24px;font-size:12px;margin-bottom:6px;padding:1px 6px;box-sizing:border-box}
.lx-fd{margin:8px 0 4px}.lx-fn{font-size:12px;font-weight:600;display:flex;justify-content:space-between;gap:6px;color:var(--fg)}.lx-fn span{color:var(--mut);font-weight:400}
.lx-fv{display:flex;justify-content:space-between;gap:6px;font:11px/19px ui-monospace,Menlo,monospace;padding:0 5px;border-radius:2px;cursor:pointer;background:linear-gradient(90deg,var(--soft) var(--p),transparent var(--p));margin-top:1px;border-left:3px solid transparent}
.lx-fv:hover{outline:1px solid var(--ac)}.lx-fv .lx-v{overflow:hidden;text-overflow:ellipsis;white-space:nowrap}.lx-fv .lx-c{color:var(--mut);flex:none}
.lx-fv.lx-in{border-left-color:var(--ok,#2e9e6b)}.lx-fv.lx-ex{border-left-color:var(--lx-e)}.lx-fv.lx-ex .lx-v{text-decoration:line-through}
.lx-ets{overflow:auto;flex:1;background:var(--lx-bg);border:1px solid var(--lx-line);border-top:0}
.lx-et{display:grid;grid-template-columns:64px 90px 1fr;gap:8px;align-items:center;padding:3px 10px;border-bottom:1px solid var(--lx-line);cursor:pointer;font-size:12px;color:var(--lx-fg)}
.lx-et:hover{background:var(--lx-hov)}.lx-et .lx-c{text-align:right;font-variant-numeric:tabular-nums;font-weight:600}
.lx-et .lx-eb{height:8px;background:var(--lx-i);border-radius:2px;opacity:.7}.lx-et code{font:12px ui-monospace,Menlo,monospace;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.lx-et .lx-ph{color:var(--lx-w)}
.lx-pop{position:fixed;z-index:1000;background:var(--card);color:var(--fg);border:1px solid var(--line);border-radius:4px;box-shadow:0 8px 28px rgba(0,0,0,.3);padding:6px;max-height:70vh;overflow:auto;min-width:240px;font-size:13px}
.lx-pop .lx-mi{display:flex;align-items:center;gap:8px;width:100%;text-align:left;border:0;background:none;color:var(--fg);padding:5px 8px;min-height:28px;border-radius:3px;cursor:pointer;font-size:13px}
.lx-pop .lx-mi:hover{background:var(--soft)}.lx-pop .lx-mh{font-size:11px;font-weight:600;color:var(--mut);text-transform:uppercase;letter-spacing:.06em;padding:8px 8px 2px}
.lx-pop .lx-ds{font-size:11px;color:var(--mut);display:block}.lx-pop .lx-na{opacity:.5;cursor:not-allowed}
.lx-pop input[type=text],.lx-pop input:not([type]){width:100%;box-sizing:border-box;min-height:26px;font-size:12px;margin:2px 0 6px;padding:1px 6px}
.lx-sws{display:grid;grid-template-columns:repeat(6,22px);gap:6px;padding:4px}
.lx-sws button{width:22px;height:22px;min-height:0;border-radius:50%;border:2px solid transparent;padding:0;cursor:pointer}.lx-sws button.lx-on{border-color:var(--fg)}
.lx.lx-narrow .lx-side{display:none}.lx.lx-narrow.lx-sideopen .lx-side{display:block;position:absolute;z-index:4;box-shadow:0 8px 28px rgba(0,0,0,.35)}
.lx.lx-narrow .lx-chart{height:64px}
.lx{position:relative}.lx-body{min-height:130px}
.lx.lx-short .lx-chart{height:46px}.lx.lx-short{gap:4px}.lx.lx-short .lx-hl>.lx-cnt{display:none}
.lx.lx-short .lx-hl,.lx.lx-narrow .lx-hl{flex-wrap:nowrap;overflow-x:auto;scrollbar-width:thin;padding-bottom:2px}.lx-hc,.lx-hi{flex:none}
.lx.lx-short .lx-rows{max-height:92px;overflow:auto}
.lx.lx-narrow .lx-st{flex:1 1 140px;min-width:0}
.lx.lx-narrow.lx-sideopen .lx-side{top:0;bottom:0;right:0;width:min(280px,85%)}
.lx-pane,.tlxh{height:calc(100vh - 236px);min-height:480px}
.pgd.pl2h:not(.pmx) .lx-pane,.pgd.pl2h:not(.pmx) .tlxh{height:calc(100vh - 300px);min-height:420px}
.pgd.pl2v:not(.pmx) .lx-pane,.pgd.pl4:not(.pmx) .lx-pane,.pgd.pl2v:not(.pmx) .tlxh,.pgd.pl4:not(.pmx) .tlxh{height:calc(50vh - 128px);min-height:250px}
.pgd.pl2v:not(.pmx)>.pgp:has(.lx),.pgd.pl4:not(.pmx)>.pgp:has(.lx){overflow:hidden}
.lx .lx-sv[aria-pressed=true],.lx .lx-qk[aria-pressed=true]{background:color-mix(in srgb,var(--ac) 18%,var(--card));border-color:var(--ac);color:var(--fg)}
.lx .lx-sv[aria-pressed=true]::before,.lx .lx-qk[aria-pressed=true]::before{content:"\\2713";color:var(--ac);font-weight:700;margin-right:3px}
.lx .lx-sv[aria-pressed=false]{background:transparent}
.lx:not(.lx-cx) .lx-more{display:none!important}
.lx.lx-cx .lx-cxh{display:none!important}
.lx.lx-cx:not(.lx-cx-chart) .lx-chart,.lx.lx-cx:not(.lx-cx-hl) .lx-hl,.lx.lx-cx:not(.lx-cx-tabs) .lx-tabs{display:none!important}
.lx.lx-cx:not(.lx-cx-tabs) .lx-list{border-top:1px solid var(--lx-line);border-radius:4px}
.lx.lx-cx{gap:4px}.lx.lx-cx>.lx-bar{flex-wrap:wrap;row-gap:4px;column-gap:4px;min-width:0}.lx.lx-cx>.lx-bar .lx-bar{flex-wrap:wrap;gap:4px}
.lx.lx-cx .lx-q{flex:1 1 96px;min-width:96px;min-height:26px}
.lx.lx-cx .lx-sv{padding:0 6px;gap:3px;min-height:24px;font-size:11.5px;flex:none}.lx.lx-cx .lx-qk{flex:none;margin-left:2px}
.lx.lx-cx .lx-st{flex:1 1 80px;min-width:0}
.lx-pop .lx-mi[aria-checked] .lx-ck{width:1em;color:var(--ac);font-weight:700;flex:none}
.lx-pop .lx-lkw{display:flex;align-items:center;gap:8px;margin:2px 0 6px;padding:6px 8px;border:1px solid var(--line);border-left:3px solid var(--lx-w,#c99a1e);border-radius:3px;background:var(--soft);font-size:12px}
.lx-pop .lx-lkw>span:not(.lx-lki){flex:1;text-align:left;white-space:normal}.lx-pop .lx-lkw button{flex:none}
.lx-lki{display:inline-flex;flex:none;color:var(--mut)}.lx-lki svg{width:12px;height:12px}
`;
    document.head.append(s);
  }

  // close popups on outside click
  // One popup at a time. Its outside-click listener lives on an AbortController, so closing (or closing before the deferred add runs) leaves no listener behind.
  // Placement: below the anchor, or above it when there is more room there, but never over the page header band (56 px + margin).
  const POPTOP = 62;
  let popEl = null, popFrom = null, popAc = null;
  function pop(anchor, build) {
    closePop(); const p = E('div', { class: 'lx-pop', role: 'menu' }); build(p); document.body.append(p);
    const r = anchor.getBoundingClientRect(), w = p.offsetWidth, h = p.offsetHeight, cap = innerHeight * 0.7;
    p.style.left = Math.max(6, Math.min(r.left, innerWidth - w - 6)) + 'px';
    const dn = innerHeight - r.bottom - 10, up = r.top - POPTOP - 4;
    if (h > dn && up > dn) { const m = Math.min(cap, up); p.style.maxHeight = m + 'px'; p.style.top = Math.max(POPTOP, r.top - Math.min(h, m) - 4) + 'px'; }
    else { p.style.maxHeight = Math.max(60, Math.min(cap, dn)) + 'px'; p.style.top = Math.max(POPTOP, r.bottom + 4) + 'px'; }
    p.style.overflowY = 'auto';
    popEl = p; popFrom = anchor; const ac = popAc = new AbortController();
    setTimeout(() => { if (!ac.signal.aborted) document.addEventListener('mousedown', outside, { capture: true, signal: ac.signal }); }, 0); return p;
  }
  function outside(e) { if (popEl && !popEl.contains(e.target)) closePop(); }
  function closePop() { if (popEl) popEl.remove(); popEl = null; popFrom = null; if (popAc) popAc.abort(); popAc = null; }
  const note = (s, ok) => { try { if (ok && typeof toastOk === 'function') return toastOk(s); if (typeof toast === 'function') return toast(s); } catch (e) { } };
  async function copy(s) { try { await navigator.clipboard.writeText(s); } catch (e) { const t = E('textarea', { value: s }); document.body.append(t); t.select(); try { document.execCommand('copy'); } catch (e2) { } t.remove(); } note(tr('Copied'), 1); }
  function download(name, text, type) { const a = E('a', { href: URL.createObjectURL(new Blob([text], { type: type || 'text/plain' })), download: name }); document.body.append(a); a.click(); setTimeout(() => { URL.revokeObjectURL(a.href); a.remove(); }, 500); }
  function normCat(j) {
    const L = Array.isArray(j) ? j : j && (j.logs || j.items || j.catalog || j.list); if (!Array.isArray(L)) return null;
    return L.map(z => Array.isArray(z) ? { key: z[0], name: z[1] || z[0], cat: 'Logs', ok: true } : {
      key: z.key || z.id || z.log, name: z.name || z.label || z.key || z.id, cat: z.cat || z.category || z.group || 'Logs', desc: z.desc || z.description || '',
      ok: z.ok !== false && z.available !== false && z.enabled !== false, why: z.why || z.reason || z.unavailable || '', fmt: z.fmt || z.format || '', path: z.path || '' }).filter(z => z.key);
  }
  const REG = new Map();
  // catalogue rows that only need a device login (logcat.py: "Edge root login required (ip)", "ESX root login required (ip)")
  const LOCKRE = /^(Edge root|ESX root|Edge CLI) login required\b/;
  const lockedLog = z => !!z && !z.ok && LOCKRE.test(z.why || '');
  const lockI = label => E('span', { class: 'lx-lki', 'aria-label': label || null, role: label ? 'img' : null, 'aria-hidden': label ? null : 'true',
    html: '<svg viewBox="0 0 16 16" aria-hidden="true"><path d="M5 7V5a3 3 0 0 1 6 0v2" fill="none" stroke="currentColor" stroke-width="1.6"/><rect x="3" y="7" width="10" height="7.5" rx="1.5" fill="currentColor"/></svg>' });

  function mount(host, sx) {
    css(); sx = sx || {};
    let key = sx.key || 'default'; { let n = 1, k = key; while (REG.has(k) && REG.get(k).alive()) k = key + '#' + (++n); key = k; }
    const who = sx.user || (typeof me !== 'undefined' && me && (me.name || me.user)) || 'local';
    const SKEY = 'lx.st.' + key, QKEY = 'lx.saved.' + who;
    const s0 = lsx(SKEY) || {};
    const st = { text: s0.text || '', rows: Array.isArray(s0.rows) ? s0.rows : [], match: s0.match === 'any' ? 'any' : 'all', sev: Array.isArray(s0.sev) && s0.sev.length === 4 ? s0.sev : [1, 1, 1, 1],
      hl: Array.isArray(s0.hl) ? s0.hl : [], side: s0.side, raw: !!s0.raw, hideSelf: !!s0.hideSelf, logs: Array.isArray(s0.logs) ? s0.logs : null, tab: 'events', type: null, win: null };
    const store = new X.Store(sx.cap || 100000);
    const metaFmt = new Map(), metaName = new Map(); let infoMsg = '', errLogin = false, pollS = 0;
    let Q = null, F = [], C = null, sevN = [0, 0, 0, 0], paused = false, follow = true, lastMs = 0, alive = true, streams = [], cat = null, flashSeq = -1, jumpPos = -1, srcCol = new Map(), errMsg = '';
    const expanded = new Map();
    // every window/document listener added by this mount takes {signal: gl.signal}; destroy() aborts it, so a closed pane leaves nothing behind
    const gl = new AbortController();
    // compact toolbar (narrow or short pane: 2 or more panes in the grid). cxForce from ctl.setCompact(); st.cxs = parts shown again from the ⋯ menu
    let cxForce = null; st.cxs = s0.cxs && typeof s0.cxs === 'object' ? s0.cxs : {};
    const save = () => lsx(SKEY, { text: st.text, rows: st.rows, match: st.match, sev: st.sev, hl: st.hl, side: st.side, logs: st.logs, raw: st.raw, cxs: st.cxs, hideSelf: st.hideSelf });

    // ── DOM
    const root = E('div', { class: 'lx' }); let toolsBox = null; const extra = E('span', { class: 'lx-bar', style: { display: 'contents' } });
    const logBtn = E('button', { class: 'lx-b', title: 'Choose the logs to stream. Several logs of this device can be merged into one list', onclick: () => pickLogs() });
    const stat = E('span', { class: 'lx-st raw' });
    // 도구 줄의 보조 동작은 아이콘 버튼(app.js 아이콘 한 벌). 이름은 마우스 올림 설명 · aria-label · 숨긴 글자로 남긴다
    const lxIco = k => { try { return typeof icon === 'function' ? icon(k) : null; } catch (e) { return null; } };
    const lxIb = (k, t, on, tail) => { const b = E('button', { class: 'lx-b lx-ib', title: t, 'aria-label': t, onclick: on }); const i = lxIco(k); b.append(...(i ? [i] : [tr(t)]), ...(tail ? [document.createTextNode(tail)] : []), E('span', { class: 'vh' }, t)); return b; };
    const pauseB = lxIb('ibPause', 'Pause', () => pause(!paused));
    const histB = E('button', { class: 'lx-b lx-cxh', hidden: true, title: 'Read earlier lines from the log file on the device and put them before the live lines', onclick: e => histMenu(e.currentTarget) }, 'Load earlier ▾');
    { const i = lxIco('ibHist'); if (i) { histB.prepend(i); histB.classList.add('ibl'); } }
    const q = E('input', { class: 'lx-q', type: 'search', 'data-noenter': 'true', spellcheck: 'false', value: st.text, placeholder: 'Search: words, "a phrase", -exclude, level:ERROR comp:nsx-edge',
      title: 'All terms must match (case-insensitive). "quoted phrase" matches exactly. -word excludes. field:value filters a field (level:ERROR, comp:nsx-edge, errorCode:MPA*). field>N compares numbers.' });
    const sevBox = E('span', { class: 'lx-bar' });
    // 장비가 Lynceus 조회 때문에 남긴 줄: 기본은 흐리게 보이고, 켜면 목록 · 그래프에서 뺀다
    const selfCk = E('input', { type: 'checkbox', checked: st.hideSelf, onchange: e => { st.hideSelf = e.target.checked; changed(0); } }), selfN = E('small', { class: 'raw' });
    const selfB = E('label', { class: 'lx-b lx-selfb', hidden: true, title: tr('Lines the device writes because Lynceus reads its log over the NSX API (access log of GET /api/v1/node/logs and the request handling that follows, linked by correlationId). Shown dimmed; select to hide them from the list and the chart') }, selfCk, ' ', tr('Hide Lynceus queries'), ' ', selfN);
    selfB.upd = () => { const n = store.me.n; selfB.hidden = !n; selfN.textContent = n ? '(' + n + ')' : ''; };
    const rowsBox = E('div', { class: 'lx-rows' });
    const hlBox = E('div', { class: 'lx-hl' });
    const cv = E('canvas', { tabindex: '0', role: 'img', 'aria-label': tr('Event count over time. Plus and minus keys zoom, 0 resets') }), tip = E('div', { class: 'lx-tip', hidden: true });
    // Zoom (view only, does not filter): wheel, + / - keys, these buttons; Shift + drag pans; double-click resets.
    const zIn = E('button', { type: 'button', title: tr('Zoom in (+ key, or scroll on the chart)'), 'aria-label': tr('Zoom in'), onclick: e => { e.stopPropagation(); zoomAt(1 / 1.6); } }, '+');
    const zOut = E('button', { type: 'button', title: tr('Zoom out (- key)'), 'aria-label': tr('Zoom out'), onclick: e => { e.stopPropagation(); zoomAt(1.6); } }, '−');
    const zRs = E('button', { type: 'button', title: tr('Show the whole time range (double-click the chart)'), onclick: e => { e.stopPropagation(); vz = null; drawChart(); } }, tr('Reset zoom'));
    const zt = E('div', { class: 'lx-zt', role: 'toolbar', 'aria-label': tr('Zoom tools') }, zRs, zIn, zOut), zh = E('div', { class: 'lx-zh', role: 'status', hidden: true });
    const chart = E('div', { class: 'lx-chart' }, cv, tip, zt, zh);
    const tabEv = E('button', { class: 'lx-tab lx-on', onclick: () => setTab('events') }, 'Events'), tabTy = E('button', { class: 'lx-tab', onclick: () => setTab('types') }, 'Event types');
    const cnt = E('span', { class: 'lx-cnt raw' }), sideB = lxIb('ibSide', 'Fields', () => { st.side = !sideOpen(); save(); layout(); need.side = 1; sched(); sideB.setAttribute('aria-pressed', String(sideOpen())); });
    sideB.setAttribute('aria-pressed', String(!!st.side));
    const sz = E('div', { class: 'lx-sz' }), vp = E('div', { class: 'lx-vp', tabindex: '0' }, sz), tk = E('canvas', { class: 'lx-tk', title: 'Highlight matches. Click to scroll there' });
    const fol = E('button', { class: 'lx-fol', hidden: true, onclick: () => { follow = true; jumpPos = -1; need.list = 1; sched(); } }, '↓ Latest');
    const list = E('div', { class: 'lx-list' }, vp, tk, fol), ets = E('div', { class: 'lx-ets', hidden: true });
    const side = E('div', { class: 'lx-side' });
    const viewL = () => (st.raw ? 'Raw lines' : 'Compact') + ' · ' + tr('Compact shows the time, the program and the message. Raw shows each line as the device wrote it');
    const viewB = lxIb(st.raw ? 'ibRaw' : 'ibCompact', st.raw ? 'Raw lines' : 'Compact', () => { st.raw = !st.raw; save(); const i = lxIco(st.raw ? 'ibRaw' : 'ibCompact'); if (i) viewB.firstChild.replaceWith(i); const t = tr(st.raw ? 'Raw lines' : 'Compact'); viewB.title = tr(st.raw ? 'Raw lines' : 'Compact') + ' · ' + tr('Compact shows the time, the program and the message. Raw shows each line as the device wrote it'); viewB.setAttribute('aria-label', t); viewB.lastChild.textContent = t; hlReset(); need.list = 1; sched(); });
    viewB.title = tr(st.raw ? 'Raw lines' : 'Compact') + ' · ' + tr('Compact shows the time, the program and the message. Raw shows each line as the device wrote it');
    const main = E('div', { class: 'lx-main' }, E('div', { class: 'lx-tabs' }, tabEv, tabTy, cnt, E('span', { class: 'lx-sp1' }), viewB, sideB), list, ets);
    const addRow = () => { st.rows.push({ f: 'text', op: 'contains', v: '' }); changed(1); };
    const addAny = () => { st.rows.push({ any: [{ f: 'text', op: 'contains', v: '' }, { f: 'text', op: 'contains', v: '' }] }); changed(1); };
    const cxh = b => { b.classList.add('lx-cxh'); return b; };
    const moreB = E('button', { class: 'lx-b lx-ib lx-more', title: 'More actions', 'aria-label': 'More actions', 'aria-haspopup': 'menu', onclick: e => moreMenu(e.currentTarget) }, (typeof I === 'object' && I.pgMore && lxIco('pgMore')) || E('span', { class: 'raw' }, '⋯'));
    root.append(
      toolsBox = E('div', { class: 'lx-bar' }, extra, logBtn, pauseB, cxh(lxIb('ibClr', 'Clear', () => clear())),
        histB, cxh(lxIb('ibList', 'Saved queries', e => savedMenu(e.currentTarget), '▾')), cxh(lxIb('ibDl', 'Export', e => exportMenu(e.currentTarget), '▾')), moreB, stat),
      E('div', { class: 'lx-bar' }, q, cxh(lxIb('ibFilt', 'Add a filter row: field, operator and value', addRow)),
        cxh(lxIb('ibAny', 'Add a group whose rows are combined with OR: a line passes when any row matches', addAny)), sevBox, selfB),
      rowsBox, hlBox, chart, E('div', { class: 'lx-body' }, main, side));
    host.replaceChildren(root);
    if (host.classList) host.classList.add('lx-host');

    // ── scheduling
    const need = { list: 1, chart: 1, side: 1, types: 0, stat: 1, hl: 1, ticks: 1 }; let raf = 0, tChart = 0, tSide = 0, tTypes = 0, timer = 0;
    function sched() { if (!raf && alive) raf = requestAnimationFrame(frame); }
    function frame() {
      raf = 0; if (!root.isConnected) return; const now = performance.now();      // detached (pane re-render, other page): draw again when shown
      if (need.list) { need.list = 0; drawList(); need.ticks = 1; }
      if (need.stat) { need.stat = 0; drawStat(); }
      if (need.hl) { need.hl = 0; drawHl(); }
      if (need.ticks) { need.ticks = 0; drawTicks(); }
      if (need.chart && now - tChart > 250) { need.chart = 0; tChart = now; drawChart(); }
      if (need.side && sideOpen() && now - tSide > 900) { need.side = 0; tSide = now; drawSide(); }
      if (need.types && st.tab === 'types' && now - tTypes > 1000) { need.types = 0; tTypes = now; drawTypes(); }
      if (need.chart || (need.side && sideOpen()) || (need.types && st.tab === 'types')) { clearTimeout(timer); timer = setTimeout(sched, 260); }
    }
    const dirtyAll = () => { Object.assign(need, { list: 1, chart: 1, side: 1, types: 1, stat: 1, hl: 1, ticks: 1 }); sched(); };

    // ── filtering
    function refilter() {
      const t0 = performance.now(); Q = X.compile(st, store.fields);
      const b = Q.base, sv = Q.sev, w = Q.win, R = store.R; F = []; C = w ? [] : null; sevN = [0, 0, 0, 0];
      for (let i = 0; i < R.length; i++) { const r = R[i]; if (st.hideSelf && r.self) continue; if (!b(r)) continue; const inW = !w || (r.t >= w[0] && r.t <= w[1]); if (inW) sevN[r.s]++; if (!sv[r.s]) continue; if (C) C.push(r); if (inW) F.push(r); }
      lastMs = performance.now() - t0; markErr(); hlReset(); dirtyAll();
    }
    function addRecs(add) {
      if (!Q) Q = X.compile(st, store.fields); const b = Q.base, sv = Q.sev, w = Q.win; let n = 0;
      for (const r of add) { if (st.hideSelf && r.self) continue; if (!b(r)) continue; const inW = !w || (r.t >= w[0] && r.t <= w[1]); if (inW) sevN[r.s]++; if (!sv[r.s]) continue; if (C) C.push(r); if (inW) { F.push(r); n++; } }
      return n;
    }
    let dedupe = new Map(), dedupeT = 0;
    function push(lines, src, fmt) {
      if (!alive || !lines || !lines.length) return;
      if (dedupe.size) { const z = dedupe.get(src || ''); if (z && Date.now() - dedupeT < 15000) { const L = lines.filter(l => !z.delete(l)); if (L.length === lines.length) dedupe.delete(src || ''); lines = L; if (!lines.length) return; } }
      const add = store.push(lines, src, fmt); if (store.me.retro) { store.me.retro = false; if (st.hideSelf) { changed(0); } else need.list = 1; } selfB.upd(); if (src && !srcCol.has(src)) srcCol.set(src, SRCPAL[srcCol.size % SRCPAL.length]);
      if (F.length && F[0].i < store.base) { const k = X.lbSeq(F, store.base); F = F.slice(k); if (C) C = C.slice(X.lbSeq(C, store.base)); for (const s of expanded.keys()) if (s < store.base) expanded.delete(s); if (!follow) vp.scrollTop = Math.max(0, vp.scrollTop - k * H); if (jumpPos >= 0) jumpPos = Math.max(0, jumpPos - k); hlReset(); }
      need.stat = 1;
      if (paused) { sched(); return; }
      if (addRecs(add)) { need.list = 1; need.chart = 1; need.side = 1; need.types = 1; hlKick(); } else need.chart = 1;
      sched();
    }
    let tq = 0;
    function changed(rebuildRows, delay) { save(); if (rebuildRows) drawRows(); clearTimeout(tq); tq = setTimeout(() => { refilter(); }, delay || 0); }
    q.addEventListener('input', () => { st.text = q.value; changed(0, 140); });
    q.addEventListener('keydown', e => { if (e.key === 'Enter') { e.preventDefault(); st.text = q.value; changed(0, 0); } });
    function markErr() { const bad = (Q && Q.err) || []; q.classList.toggle('lx-bad', bad.some(z => !st.rows.includes(z.row) && !st.rows.some(g => g.any && g.any.includes(z.row)))); for (const el of rowsBox.querySelectorAll('[data-ri]')) { const row = el.__row, e = bad.find(z => z.row === row); const v = el.querySelector('input.lx-v'); if (v) { v.classList.toggle('lx-bad', !!e); v.title = e ? tr(e.e) : ''; } } }

    // ── severity chips
    function drawSev() {
      sevBox.replaceChildren(...SEV.map((n, i) => {
        const b = E('button', { class: 'lx-sv' + (st.sev[i] ? '' : ' lx-off'), 'data-sev': n, 'aria-pressed': st.sev[i] ? 'true' : 'false', title: 'Click to show or hide. Shift-click shows only this level', onclick: e => { if (e.shiftKey || e.altKey) st.sev = st.sev.map((_, j) => j === i ? 1 : 0); else st.sev[i] = st.sev[i] ? 0 : 1; changed(0); drawSev(); } },
          E('i', { style: { background: `var(--lx-${'ewid'[i]})` } }), E('span', { class: 'raw' }), E('b', { class: 'raw' }));
        b.children[1].textContent = n; b.children[2].textContent = num(sevN[i]); return b;
      }), qkFw());
    }
    // 빠른 칩: 방화벽이 막은 줄(DROP · REJECT)만. 누르면 필터 줄(qk:'fw')이 하나 생기고, 다시 누르면 빠진다.
    // 칩 자체가 상태 표시라 필터 영역에는 이 줄을 그리지 않고, compile()은 qk 줄을 Match all/any와 무관하게 항상 AND로 건다
    function qkFw() {
      const on = st.rows.some(r => r && r.qk === 'fw');
      return E('button', { class: 'lx-qk' + (on ? ' lx-on' : ''), 'aria-pressed': on ? 'true' : 'false', title: 'Show only firewall lines that dropped or rejected a packet (DROP or REJECT)', onclick: () => {
        const i = st.rows.findIndex(r => r && r.qk === 'fw'); if (i >= 0) st.rows.splice(i, 1); else st.rows.push({ qk: 'fw', f: 'text', op: 'regex', v: '\\b(DROP|REJECT)\\b' }); changed(1); drawSev(); } }, 'DROP / REJECT');
    }

    // ── filter rows
    function fieldList(cur) { const k = [...store.fields.keys()].sort((a, b) => (PRI.indexOf(a) + 1 || 99) - (PRI.indexOf(b) + 1 || 99) || a.localeCompare(b)); const s = ['text', 'message', ...k.filter(z => z !== 'text' && z !== 'message')]; if (cur && !s.includes(cur)) s.push(cur); return s; }
    function rowEl(row, arr, inAny) {
      const fs = E('select', { 'aria-label': 'Field', title: 'Field: Text is the whole line; Message is the line without the header; the rest are extracted fields' }), os = E('select', { 'aria-label': 'Operator' }), v = E('input', { class: 'lx-v', value: row.v || '', placeholder: 'Value (comma = any of)', 'data-noenter': 'true', spellcheck: 'false' });
      const fill = () => { const L = fieldList(row.f); fs.replaceChildren(...L.map(f => E('option', { value: f }, f === 'text' ? tr('Text (whole line)') : f === 'message' ? tr('Message') : E('span', { class: 'raw' })))); [...fs.options].forEach((o, i) => { if (L[i] !== 'text' && L[i] !== 'message') o.textContent = L[i]; }); fs.value = row.f || 'text'; };
      fill(); fs.addEventListener('mousedown', () => { if (fs.options.length !== fieldList(row.f).length) fill(); }); fs.addEventListener('focus', () => { if (fs.options.length !== fieldList(row.f).length) fill(); });
      os.append(...OPL.map(([k, n]) => E('option', { value: k }, n))); os.value = row.op || 'contains';
      const vis = () => { v.hidden = row.op === 'exists' || row.op === 'notexists'; };
      fs.onchange = () => { row.f = fs.value; changed(0); }; os.onchange = () => { row.op = os.value; vis(); changed(0); }; v.oninput = () => { row.v = v.value; changed(0, 160); }; vis();
      const on = E('input', { type: 'checkbox', class: 'lx-tg', checked: !row.off, title: 'Turn this filter on or off without removing it', onchange: e => { row.off = !e.target.checked; el.classList.toggle('lx-off', !!row.off); changed(0); } });
      const el = E('div', { class: 'lx-rw' + (row.off ? ' lx-off' : ''), 'data-ri': '1' }, on, fs, os, v, E('button', { class: 'lx-x', title: 'Remove this filter', 'aria-label': 'Remove this filter', onclick: () => { arr.splice(arr.indexOf(row), 1); if (inAny && !arr.length) st.rows.splice(st.rows.indexOf(inAny), 1); changed(1); } }, '×'));
      el.__row = row; return el;
    }
    function drawRows() {
      const out = [], vis = st.rows.filter(r => r && !r.qk);      // quick-chip rows (DROP / REJECT) are shown by their chip, not as a row
      if (vis.length > 1) { const m = E('select', { 'aria-label': 'Match', onchange: e => { st.match = e.target.value; changed(0); } }, E('option', { value: 'all' }, 'all'), E('option', { value: 'any' }, 'any')); m.value = st.match; out.push(E('div', { class: 'lx-rw' }, E('span', { class: 'lx-cnt', style: { margin: 0 } }, 'Match'), m, E('span', { class: 'lx-cnt', style: { margin: 0 } }, 'of these filters'), E('button', { class: 'lx-x', style: { fontSize: '12px' }, onclick: () => { st.rows = st.rows.filter(r => r && r.qk); changed(1); } }, 'Clear all filters'))); }
      for (const row of vis) {
        if (row.any) { const g = E('div', { class: 'lx-any' }, E('div', { class: 'lx-h' }, E('span', {}, 'Any of these (OR)'), E('button', { class: 'lx-b', onclick: () => { row.any.push({ f: 'text', op: 'contains', v: '' }); changed(1); } }, '+ Row'), E('button', { class: 'lx-x', title: 'Remove this group', onclick: () => { st.rows.splice(st.rows.indexOf(row), 1); changed(1); } }, '×'))); row.any.forEach(z => g.append(rowEl(z, row.any, row))); out.push(g); }
        else out.push(rowEl(row, st.rows));
      }
      if (st.type) { const c = E('span', { class: 'lx-chip' }, E('span', {}, 'Event type'), E('code', { class: 'raw', html: esc(st.type) }), E('button', { class: 'lx-x', title: 'Remove', onclick: () => { st.type = null; changed(1); } }, '×')); out.push(E('div', { class: 'lx-rw' }, c)); }
      if (st.win) { const c = E('span', { class: 'lx-chip' }, E('span', {}, 'Time window'), E('code', { class: 'raw', html: esc(hmsm(st.win[0]) + ' – ' + hmsm(st.win[1])) }), E('button', { class: 'lx-x', title: 'Remove', onclick: () => { st.win = null; changed(1); } }, '×')); out.push(E('div', { class: 'lx-rw' }, c)); }
      rowsBox.replaceChildren(...out); markErr();
    }

    // ── highlights
    let hs = null, hlT = 0;
    function hlReset() { hs = { pos: 0, T: st.hl.map(h => { const c = X.hlRe(h); return { h, re: c && !c.error ? new RegExp(c.source, c.flags.replace('g', '')) : null, err: c && c.error, hits: [] }; }) }; clearTimeout(hlT); hlT = 0; hlKick(); need.hl = 1; }
    function hlKick() { if (!hlT && hs) hlT = setTimeout(hlStep, 0); }
    function hlStep() {
      hlT = 0; if (!hs || !alive) return; const end = Math.min(F.length, hs.pos + 12000), act = hs.T.filter(t => t.re && t.h.on !== false);
      if (act.length) for (let p = hs.pos; p < end; p++) { const s = dispText(F[p]); for (const t of act) if (t.re.test(s)) t.hits.push(p); }
      hs.pos = end; if (hs.pos < F.length) hlKick(); need.hl = 1; need.ticks = 1; sched();
    }
    const hlCompiled = () => st.hl.map(h => h.on === false ? null : X.hlRe(h)).map(c => c && !c.error ? c : null);
    function hlHtml(s, cs) {
      const rs = []; cs.forEach((re, k) => { if (!re) return; re.lastIndex = 0; let m, n = 0; while ((m = re.exec(s)) && n++ < 200) { if (!m[0]) { re.lastIndex++; continue; } rs.push([m.index, m.index + m[0].length, k]); } });
      if (!rs.length) return esc(s);
      rs.sort((a, b) => a[0] - b[0] || a[2] - b[2]); let o = '', at = 0;
      for (const [a, b, k] of rs) { if (a < at) continue; const c = colorOf(st.hl[k]); o += esc(s.slice(at, a)) + `<mark class="lx-m" style="background:${c};color:${X.inkOn(c)}">` + esc(s.slice(a, b)) + '</mark>'; at = b; }
      return o + esc(s.slice(at));
    }
    const colorOf = h => X.HPAL[(h && h.c) | 0] || X.HPAL[0];
    function addHl(t) {
      t = String(t || '').trim(); if (!t) return; if (st.hl.length >= MAXHL) return note(fmt('Up to {1} highlight terms', MAXHL));
      const used = new Set(st.hl.map(h => h.c)); let c = 0; while (used.has(c) && c < X.HPAL.length - 1) c++;
      st.hl.push({ t, c, cs: false, re: false, on: true }); save(); hlReset(); need.list = 1; sched();
    }
    function drawHl() {
      const kids = st.hl.map((h, k) => {
        const T = hs && hs.T[k], err = T && T.err, c = colorOf(h);
        const sw = E('button', { class: 'lx-sw', style: { background: c }, title: 'Change colour', 'aria-label': 'Change colour', onclick: e => swatch(e.currentTarget, h) });
        const lab = E('button', { class: 'lx-ht raw', style: { background: c, color: X.inkOn(c) }, title: err ? err : 'Click: next match. Shift-click: previous match. Double-click: edit', onclick: e => jump(k, e.shiftKey ? -1 : 1), ondblclick: () => { const v = prompt(tr('Highlight term'), h.t); if (v != null && v.trim()) { h.t = v.trim(); save(); hlReset(); need.list = 1; sched(); } } });
        lab.textContent = h.t;
        const n = E('span', { class: 'lx-hn raw' }); n.textContent = err ? tr('invalid regex') : h.on === false ? '–' : T ? num(T.hits.length) + (hs.pos < F.length ? '…' : '') : '0';
        const tg = (lbl, prop, tt) => E('button', { class: 'lx-hb' + (h[prop] ? ' lx-on' : ''), title: tt, 'aria-pressed': h[prop] ? 'true' : 'false', onclick: () => { h[prop] = !h[prop]; save(); hlReset(); need.list = 1; sched(); } }, E('span', { class: 'raw', html: lbl }));
        return E('span', { class: 'lx-hc' + (h.on === false ? ' lx-off' : '') + (err ? ' lx-err' : ''), 'data-hl': String(k) }, sw, lab, n,
          tg('Aa', 'cs', 'Match case'), tg('.*', 're', 'Regular expression'),
          E('button', { class: 'lx-hb', title: h.on === false ? 'Turn on' : 'Turn off', onclick: () => { h.on = h.on === false; save(); hlReset(); need.list = 1; sched(); } }, E('span', { class: 'raw', html: h.on === false ? '○' : '●' })),
          E('button', { class: 'lx-hb', title: 'Remove', 'aria-label': 'Remove', onclick: () => { st.hl.splice(k, 1); save(); hlReset(); need.list = 1; sched(); } }, '×'));
      });
      const inp = E('input', { class: 'lx-hi', placeholder: '+ Highlight (Enter)', 'data-noenter': 'true', title: 'Type a word and press Enter. Up to 12 terms, each in its own colour', onkeydown: e => { if (e.key === 'Enter') { e.preventDefault(); addHl(inp.value); inp.value = ''; setTimeout(() => { const i = hlBox.querySelector('.lx-hi'); i && i.focus(); }, 0); } } });
      const had = document.activeElement && document.activeElement.classList.contains('lx-hi') && hlBox.contains(document.activeElement), val = had ? document.activeElement.value : '';
      hlBox.replaceChildren(E('span', { class: 'lx-cnt', style: { margin: 0 } }, 'Highlight'), ...kids, st.hl.length < MAXHL ? inp : null);
      if (had) { inp.value = val; inp.focus(); }
    }
    function swatch(a, h) { pop(a, p => { const g = E('div', { class: 'lx-sws' }); X.HPAL.forEach((c, i) => g.append(E('button', { class: (h.c | 0) === i ? 'lx-on' : '', style: { background: c }, title: c, onclick: () => { h.c = i; save(); closePop(); need.hl = 1; need.list = 1; need.ticks = 1; sched(); } }))); p.append(g); }); }
    function jump(k, dir) {
      const T = hs && hs.T[k]; if (!T || !T.hits.length) return; const P = T.hits;
      const cur = jumpPos >= 0 ? jumpPos : firstVisible(); let i = lbNum(P, cur + (dir > 0 ? 1 : 0)); if (dir < 0) i--;
      if (i >= P.length) i = 0; if (i < 0) i = P.length - 1; goPos(P[i]);
    }
    function goPos(p) { jumpPos = p; follow = false; flashSeq = F[p] ? F[p].i : -1; const y = yOf(p); vp.scrollTop = Math.max(0, y - vp.clientHeight / 3); need.list = 1; sched(); }
    const lbNum = (a, x) => { let lo = 0, hi = a.length; while (lo < hi) { const m = (lo + hi) >> 1; if (a[m] < x) lo = m + 1; else hi = m; } return lo; };

    // ── what a row shows: compact = time · app/subcomp · message (the message is never cut off by a long header), raw = the line as received
    const ctxOf = r => { const f = r.f; return (f.app || f.logger || '') + (f.subcomp ? '/' + f.subcomp : f.sub ? '/' + f.sub : f.module ? '/' + f.module : ''); };
    const dispText = r => st.raw ? r.r : ctxOf(r) + ' ' + r.m;

    // ── virtual list
    let EX = [];
    function exList() { EX = []; for (const [seq, h] of expanded) { const p = X.lbSeq(F, seq); if (p < F.length && F[p].i === seq) EX.push([p, h]); } EX.sort((a, b) => a[0] - b[0]); }
    function yOf(p) { let y = p * H; for (const [q2, h] of EX) { if (q2 < p) y += h; else break; } return y; }
    // 보이는 범위(목록 좌표). 보통은 vp의 스크롤 위치 · 높이. vp가 제 높이를 얻지 못해 내용 전체 높이가 되면(바깥이 대신 스크롤하는 배치)
    // 화면(innerHeight)과 겹치는 부분만 본다: 어떤 배치에서도 그리는 행이 화면 높이만큼으로 묶인다
    function visRange() { const top = vp.scrollTop, ch = vp.clientHeight || 400; if (ch <= innerHeight) return [top, ch]; const r = vp.getBoundingClientRect(); const a = Math.max(0, -r.top), b = Math.max(a, Math.min(ch, innerHeight - r.top)); return [top + a, Math.min(b - a, innerHeight) || 400]; }
    function firstVisible() { const top = visRange()[0]; let lo = 0, hi = F.length; while (lo < hi) { const m = (lo + hi) >> 1; if (yOf(m + 1) <= top) lo = m + 1; else hi = m; } return lo; }
    const multiSrc = () => srcCol.size > 1;
    function drawList() {
      exList(); const n = F.length, tot = n * H + EX.reduce((a, b) => a + b[1], 0);
      sz.style.height = Math.max(tot, 1) + 'px';
      if (!n) { sz.innerHTML = `<div class="lx-emp">${esc(store.R.length ? tr('No lines match the filters.') : streams.length ? tr('Waiting for log lines') : tr(sx.idle || 'Not streaming. Choose the logs and start the stream.'))}</div>`; fol.hidden = true; return; }
      if (follow) vp.scrollTop = tot;
      const [top, vh] = visRange(), cs = hlCompiled(), ms = multiSrc();
      let p = Math.max(0, firstVisible() - 4); let html = '';
      for (; p < n; p++) {
        const y = yOf(p); if (y > top + vh + 80) break; const r = F[p], xp = expanded.has(r.i);
        const src = ms && r.f.source ? `<span class="lx-src"><i style="background:${srcCol.get(r.f.source) || '#888'}"></i>${esc(r.f.source)}</span>` : '';
        const body = st.raw ? hlHtml(r.r.length > 4000 ? r.r.slice(0, 4000) : r.r, cs) : `<span class="lx-tm">${hmsm(r.t)}</span> <span class="lx-cx">${hlHtml(ctxOf(r), cs)}${' '.repeat(Math.max(1, 22 - ctxOf(r).length))}</span>${hlHtml(r.m.length > 4000 ? r.m.slice(0, 4000) : r.m, cs)}`;
        html += `<div class="lx-r s${r.s}${r.self ? ' lx-self' : ''}${xp ? ' lx-xp' : ''}${r.i === flashSeq ? ' lx-fl' : ''}" data-p="${p}" style="top:${y}px">${r.self ? `<span class="lx-me" title="${esc(tr('A line the device wrote because Lynceus read this log'))}">Lynceus</span>` : ''}${src}${body}<button class="lx-cp" data-act="copy" data-p="${p}">${esc(tr('Copy'))}</button></div>`;
        if (xp) html += detail(r, p, y + H, cs);
      }
      sz.innerHTML = html; flashSeq = -1;
      let re = false; for (const d of sz.querySelectorAll('.lx-d')) { const seq = +d.dataset.q, h = d.offsetHeight; if (expanded.get(seq) !== h) { expanded.set(seq, h); re = true; } }
      if (re) { exList(); const t2 = n * H + EX.reduce((a, b) => a + b[1], 0); sz.style.height = t2 + 'px'; if (!follow) { /* keep */ } need.list = 1; sched(); }
      fol.hidden = follow;
    }
    function detail(r, p, y, cs) {
      const kv = Object.entries(r.f).map(([k, v]) => `<button data-k="${esc(k)}" data-v="${esc(v)}" title="${esc(tr('Click: filter on this value. Shift-click: exclude it'))}">${esc(k)}=<b>${esc(String(v).slice(0, 120))}</b></button>`).join('');
      return `<div class="lx-d" data-q="${r.i}" style="top:${y}px">${hlHtml(r.r, cs)}<div class="lx-kv">${kv}<button data-k="message" data-v="${esc(r.m.slice(0, 200))}" title="${esc(tr('Click: filter on this value. Shift-click: exclude it'))}">message=<b>${esc(r.m.slice(0, 60))}${r.m.length > 60 ? '…' : ''}</b></button></div><div class="lx-ac">` +
        `<button data-act="copy" data-p="${p}">${esc(tr('Copy line'))}</button><button data-act="type" data-p="${p}">${esc(tr('Show similar events'))}</button><button data-act="ntype" data-p="${p}">${esc(tr('Hide similar events'))}</button><button data-act="near" data-p="${p}">${esc(tr('Time window ±1 min'))}</button><button data-act="hl" data-p="${p}">${esc(tr('Highlight selection'))}</button></div></div>`;
    }
    addEventListener('scroll', e => { if (e.target !== vp && vp.clientHeight > innerHeight) { need.list = 1; sched(); } }, { passive: true, capture: true, signal: gl.signal });      // 바깥이 스크롤하는 배치: 보이는 행을 다시 그린다(visRange)
    vp.addEventListener('scroll', () => { const n = F.length, tot = parseFloat(sz.style.height) || 0; const atEnd = vp.scrollTop + vp.clientHeight >= tot - 4; if (!atEnd && follow && n) follow = false; else if (atEnd && !follow && jumpPos < 0) follow = true; need.list = 1; sched(); }, { passive: true });
    vp.addEventListener('click', e => {
      const kb = e.target.closest('.lx-kv button'); if (kb) { addFilter(kb.dataset.k, kb.dataset.v, e.shiftKey || e.altKey); return; }
      const ab = e.target.closest('[data-act]'); if (ab) { e.stopPropagation(); const r = F[+ab.dataset.p]; if (!r) return; const a = ab.dataset.act;
        if (a === 'copy') copy(r.r); else if (a === 'type') { st.type = X.sig(r); changed(1); } else if (a === 'ntype') { st.rows.push({ f: 'message', op: 'notcontains', v: r.m.replace(/[\d,]+/g, '*').split('*').sort((x, y) => y.length - x.length)[0].trim().slice(0, 60) }); changed(1); }
        else if (a === 'near') { st.win = [r.t - 60000, r.t + 60000]; changed(1); } else if (a === 'hl') { const s = String(getSelection() || '').trim(); addHl(s || r.m.split(/\s+/).find(w => w.length > 3) || r.m.slice(0, 20)); }
        return; }
      if (String(getSelection() || '').length) return;
      const row = e.target.closest('.lx-r'); if (!row) return; const r = F[+row.dataset.p]; if (!r) return;
      if (expanded.has(r.i)) expanded.delete(r.i); else expanded.set(r.i, 0); follow = false; jumpPos = +row.dataset.p; need.list = 1; sched();
    });
    function addFilter(k, v, neg) {
      const ex = st.rows.find(r => !r.any && r.f === k && String(r.v) === String(v) && (r.op === 'eq' || r.op === 'ne' || r.op === 'contains' || r.op === 'notcontains'));
      if (ex) { if (!neg && (ex.op === 'eq' || ex.op === 'contains')) { ex.op = ex.op === 'eq' ? 'ne' : 'notcontains'; } else if (neg && (ex.op === 'ne' || ex.op === 'notcontains')) st.rows.splice(st.rows.indexOf(ex), 1); else if (ex.op === 'ne' || ex.op === 'notcontains') st.rows.splice(st.rows.indexOf(ex), 1); else ex.op = 'ne'; }
      else if (k === 'level' && SEV.includes(String(v).toUpperCase()) && !neg) { const i = SEV.indexOf(String(v).toUpperCase()); st.sev = st.sev.map((_, j) => j === i ? 1 : 0); drawSev(); }
      else st.rows.push({ f: k, op: k === 'message' ? (neg ? 'notcontains' : 'contains') : neg ? 'ne' : 'eq', v: String(v) });
      changed(1);
    }

    // ── ticks (highlight positions on the scrollbar)
    function drawTicks() {
      const h = vp.clientHeight, dpr = devicePixelRatio || 1; tk.width = 12 * dpr; tk.height = Math.max(1, h * dpr); tk.style.height = h + 'px'; const g = tk.getContext('2d'); g.clearRect(0, 0, tk.width, tk.height);
      if (!hs || !F.length) return; const n = F.length, seen = new Uint8Array(tk.height + 1);
      hs.T.forEach((T, k) => { if (!T.re || T.h.on === false || !T.hits.length) return; g.fillStyle = colorOf(T.h); seen.fill(0); const P = T.hits, step = Math.max(1, Math.floor(P.length / 4000));
        for (let i = 0; i < P.length; i += step) { const y = Math.min(tk.height - 2 * dpr, Math.floor(P[i] / n * tk.height)); if (seen[y]) continue; seen[y] = 1; g.fillRect(2 * dpr, y, 8 * dpr, Math.max(2, 2 * dpr)); } });
      const top = vp.scrollTop / (parseFloat(sz.style.height) || 1) * tk.height, vh = vp.clientHeight / (parseFloat(sz.style.height) || 1) * tk.height; g.strokeStyle = 'rgba(127,127,127,.7)'; g.strokeRect(0.5, top + 0.5, tk.width - 1, Math.max(4, vh - 1));
    }
    tk.addEventListener('click', e => { const r = tk.getBoundingClientRect(); const p = Math.floor((e.clientY - r.top) / r.height * F.length); if (F[p]) goPos(p); });

    // ── chart: stacked bars by level; click a bar or drag to set a time window
    const STEPS = [100, 250, 500, 1e3, 2e3, 5e3, 1e4, 15e3, 3e4, 6e4, 12e4, 3e5, 6e5, 9e5, 18e5, 36e5, 72e5, 108e5, 216e5, 432e5, 864e5];
    let geo = null, drag = null, vz = null, zhT = 0;      // vz: zoomed view [t0, t1] (ms), null = all events
    const zHint = t => { zh.textContent = t; zh.hidden = false; clearTimeout(zhT); zhT = setTimeout(() => { zh.hidden = true; }, 2600); };
    function zoomAt(f, pos) {
      if (!geo) return; const [A, B] = geo.full, [a, b] = vz || geo.full;
      if (f > 1 && !vz) return;
      const tc = a + (b - a) * (pos == null ? 0.5 : pos); let na = tc - (tc - a) * f, nb = tc + (b - tc) * f;
      const ms = 2000; if (nb - na < ms) { const c = (na + nb) / 2; na = c - ms / 2; nb = c + ms / 2; }
      if (nb - na >= (B - A) * 0.999) vz = null; else { if (na < A) { nb += A - na; na = A; } if (nb > B) { na -= nb - B; nb = B; } vz = [na, nb]; }
      drawChart();
    }
    function panBy(frac) { if (!vz || !geo) return; const d = (vz[1] - vz[0]) * frac, [A, B] = geo.full; let a = vz[0] + d, b = vz[1] + d; if (a < A) { b += A - a; a = A; } if (b > B) { a -= b - B; b = B; } vz = [a, b]; drawChart(); }
    const colv = n => getComputedStyle(root).getPropertyValue(n).trim();
    function drawChart() {
      const S = C || F, dpr = devicePixelRatio || 1, W = chart.clientWidth, Hh = chart.clientHeight; cv.width = W * dpr; cv.height = Hh * dpr; const g = cv.getContext('2d'); g.setTransform(dpr, 0, 0, dpr, 0, 0); g.clearRect(0, 0, W, Hh);
      const mut = colv('--mut') || '#888', grid = colv('--lx-grid'), cols = [colv('--lx-e'), colv('--lx-w'), colv('--lx-i'), colv('--lx-d')];
      g.font = '11px system-ui,sans-serif'; g.fillStyle = mut;
      if (!S.length) { geo = null; g.fillText(tr('Event count over time appears here'), 12, Hh / 2); return; }
      let t0 = Infinity, t1 = -Infinity; for (const r of S) { if (r.t < t0) t0 = r.t; if (r.t > t1) t1 = r.t; }
      if (t1 - t0 < 1000) { t1 = t0 + 1000; }
      const full = [t0, t1]; if (vz) { vz = [Math.max(t0, vz[0]), Math.min(t1, vz[1])]; if (!(vz[1] - vz[0] >= 1000)) vz = null; } if (vz) { t0 = vz[0]; t1 = vz[1]; }
      zRs.hidden = !vz; zOut.disabled = !vz; zt.classList.toggle('lx-on', !!vz);
      const L = 40, R = 8, T0 = 16, B = 16, cw = W - L - R, ch = Hh - T0 - B, maxB = Math.max(10, Math.min(90, Math.floor(cw / 7)));
      // 칸 폭 하한: NSX API로 읽는 로그는 pollS초마다 한 묶음씩 도착한다. 칸이 그보다 좁으면 묶음 사이 칸이 비어 이가 빠진 것처럼 보인다 → 읽는 간격의 2배 이상
      const minStep = pollS ? pollS * 2000 : 0; let step = STEPS[STEPS.length - 1]; for (const s of STEPS) if (s >= minStep && (t1 - t0) / s <= maxB) { step = s; break; }
      const b0 = Math.floor(t0 / step) * step, nb = Math.floor((t1 - b0) / step) + 1, k = new Int32Array(nb * 5); let nSelf = 0;
      for (const r of S) { if (r.t < t0 || r.t > t1) continue; const bi = ((r.t - b0) / step | 0) * 5; if (r.self) { k[bi + 4]++; nSelf++; } else k[bi + r.s]++; }
      let mx = 1; for (let i = 0; i < nb; i++) { const s = k[i * 5] + k[i * 5 + 1] + k[i * 5 + 2] + k[i * 5 + 3] + k[i * 5 + 4]; if (s > mx) mx = s; }
      const bw = cw / nb; geo = { b0, step, nb, L, cw, bw, k, t0, t1, full };
      g.strokeStyle = grid; g.lineWidth = 1; g.beginPath(); for (const f of [0, .5, 1]) { const y = Math.round(T0 + ch - f * ch) + .5; g.moveTo(L, y); g.lineTo(L + cw, y); } g.stroke();
      g.textAlign = 'right'; g.fillText(fmtN(mx), L - 5, T0 + 4); if (ch >= 40) { g.fillText(fmtN(Math.round(mx / 2)), L - 5, T0 + ch / 2 + 4); g.fillText('0', L - 5, T0 + ch + 4); }
      // 0인 칸도 칸으로 보이게: 바닥선 + 빈 칸마다 짧은 눈금(Splunk · VCF Operations for Logs처럼 빈 구간이 '값 없음'이 아니라 '0'으로 읽히게)
      g.strokeStyle = mut; g.globalAlpha = .55; g.beginPath(); g.moveTo(L, T0 + ch + .5); g.lineTo(L + cw, T0 + ch + .5); g.stroke(); g.globalAlpha = 1;
      for (let i = 0; i < nb; i++) {
        let y = T0 + ch, tot = 0; for (let s = 0; s < 5; s++) tot += k[i * 5 + s];
        if (!tot) { g.fillStyle = mut; g.globalAlpha = .45; g.fillRect(L + i * bw + bw / 2 - .5, T0 + ch - 3, 1, 3); g.globalAlpha = 1; continue; }
        for (let s = 0; s < 5; s++) { const v = k[i * 5 + s]; if (!v) continue; const h = v / mx * ch; g.fillStyle = s === 4 ? mut : cols[s]; if (s === 4) g.globalAlpha = .38; g.fillRect(L + i * bw + (bw > 4 ? 1 : 0), y - h, Math.max(1, bw - (bw > 4 ? 2 : 0)), h); g.globalAlpha = 1; y -= h; }
      }
      g.fillStyle = mut; g.textAlign = 'center'; const nt = Math.max(2, Math.min(6, Math.floor(cw / 110)));
      for (let i = 0; i <= nt; i++) { const t = b0 + (nb * step) * i / nt; const x = L + cw * i / nt; g.fillText(step < 1000 ? hmsm(t).slice(0, 10) : hms(t), Math.min(W - 26, Math.max(L + 22, x)), Hh - 3); }
      g.textAlign = 'left'; const lg = SEV.map((n, i) => [n, cols[i]]); let lx = L; g.font = '11px system-ui,sans-serif';
      g.fillStyle = mut; const lab = fmt('Events per {1}', step >= 6e4 ? fmt('{1} min', step / 6e4) : step >= 1000 ? fmt('{1} s', step / 1000) : fmt('{1} ms', step)) + (pollS ? ' · ' + fmt('read every {1} s', pollS) : ''); g.fillText(lab, lx, 11); lx += g.measureText(lab).width + 14;
      if (nSelf) lg.push([tr('Lynceus queries'), mut, .38]);
      for (const [n, c, a] of lg) { g.fillStyle = c; if (a) g.globalAlpha = a; g.fillRect(lx, 4, 8, 8); g.globalAlpha = 1; g.fillStyle = mut; g.fillText(n, lx + 11, 11); lx += g.measureText(n).width + 22; }
      const win = st.win || (drag && drag.on ? [Math.min(drag.a, drag.b), Math.max(drag.a, drag.b)] : null);
      if (win) { const xa = L + (win[0] - b0) / (nb * step) * cw, xb = L + (win[1] - b0) / (nb * step) * cw; g.fillStyle = 'rgba(64,140,230,.18)'; g.fillRect(Math.max(L, xa), T0, Math.max(2, Math.min(L + cw, xb) - Math.max(L, xa)), ch); g.strokeStyle = colv('--ac') || '#4795e8'; g.strokeRect(Math.max(L, xa) + .5, T0 + .5, Math.max(2, Math.min(L + cw, xb) - Math.max(L, xa)) - 1, ch - 1); }
    }
    const fmtN = v => v >= 1e6 ? (v / 1e6).toFixed(1) + 'M' : v >= 1e4 ? (v / 1e3).toFixed(0) + 'k' : String(v);
    const tAt = x => geo ? geo.b0 + (x - geo.L) / geo.cw * geo.nb * geo.step : 0;
    cv.addEventListener('mousedown', e => {
      if (!geo) return; const x = e.offsetX;
      if (e.shiftKey) { if (vz) { drag = { pan: true, x, z: vz.slice() }; cv.classList.add('lx-pan'); } else zHint(tr('Zoom in first, then drag to pan')); return; }
      drag = { x, a: tAt(x), b: tAt(x), on: false };
    });
    cv.addEventListener('mousemove', e => {
      if (!geo) return; const x = e.offsetX;
      if (drag && drag.pan) { const [A, B] = geo.full, sp = drag.z[1] - drag.z[0], d = -(x - drag.x) / geo.cw * sp; let a = drag.z[0] + d; a = Math.max(A, Math.min(B - sp, a)); vz = [a, a + sp]; drawChart(); return; }
      if (drag) { drag.b = tAt(x); drag.on = Math.abs(x - drag.x) > 4; if (drag.on) drawChart(); }
      const i = Math.floor((x - geo.L) / geo.bw); if (i < 0 || i >= geo.nb) { tip.hidden = true; return; }
      const t = geo.b0 + i * geo.step, kk = geo.k, cols = [colv('--lx-e'), colv('--lx-w'), colv('--lx-i'), colv('--lx-d')];
      tip.innerHTML = `<b>${esc(geo.step < 1000 ? hmsm(t) : hms(t))} – ${esc(geo.step < 1000 ? hmsm(t + geo.step) : hms(t + geo.step))}</b>` + SEV.map((n, s) => `<div><i style="background:${cols[s]}"></i>${n}: <b>${num(kk[i * 5 + s])}</b></div>`).join('') + (kk[i * 5 + 4] ? `<div><i style="background:${colv('--mut') || '#888'};opacity:.45"></i>${esc(tr('Lynceus queries'))}: <b>${num(kk[i * 5 + 4])}</b></div>` : '') + `<div class="lx-cnt" style="margin:4px 0 0">${esc(tr('Click: this interval. Drag: a time window'))}</div>`;
      tip.hidden = false; const w = tip.offsetWidth; tip.style.left = Math.min(chart.clientWidth - w - 4, x + 12) + 'px'; tip.style.top = '4px';
    });
    cv.addEventListener('mouseleave', () => { tip.hidden = true; });
    window.addEventListener('mouseup', e => {
      if (!drag || !alive) return; const d = drag; drag = null; if (!geo) return;
      if (d.pan) { cv.classList.remove('lx-pan'); return; }
      if (d.on) { const a = Math.min(d.a, d.b), b = Math.max(d.a, d.b); st.win = [a, b]; }
      else { const i = Math.floor((d.x - geo.L) / geo.bw); if (i < 0 || i >= geo.nb) return; const t = geo.b0 + i * geo.step; st.win = st.win && st.win[0] === t ? null : [t, t + geo.step - 1]; }
      follow = true; changed(1);
    }, { signal: gl.signal });
    cv.addEventListener('dblclick', () => { if (vz) { vz = null; drawChart(); } else if (st.win) { st.win = null; changed(1); } });
    cv.addEventListener('keydown', e => {
      if (e.ctrlKey || e.metaKey || e.altKey) return;
      if (e.key === '+' || e.key === '=') { e.preventDefault(); zoomAt(1 / 1.6); } else if (e.key === '-' || e.key === '_') { e.preventDefault(); zoomAt(1.6); }
      else if (e.key === '0') { e.preventDefault(); vz = null; drawChart(); }
      else if ((e.key === 'ArrowLeft' || e.key === 'ArrowRight') && vz) { e.preventDefault(); panBy(e.key === 'ArrowLeft' ? -0.25 : 0.25); } // same keys as the other charts: move a quarter of the window
    });
    if (window.LChart && LChart.wheelZoom) LChart.wheelZoom(cv, { at: e => geo ? (e.offsetX - geo.L) / geo.cw : 0.5, zoom: (f, p) => zoomAt(f, p), pan: f => panBy(f), zoomed: () => !!vz, hint: zHint });

    // ── fields sidebar
    let sideQ = '';
    const sideOpen = () => st.side === undefined ? root.clientWidth >= 1100 : !!st.side;
    function drawSide() {
      const S = F, from = Math.max(0, S.length - 50000), M = new Map();
      for (let p = from; p < S.length; p++) { const f = S[p].f; for (const k in f) { let m = M.get(k); if (!m) M.set(k, m = { n: 0, v: new Map(), many: false }); m.n++; const v = f[k]; const c = m.v.get(v); if (c !== undefined) m.v.set(v, c + 1); else if (m.v.size < 2000) m.v.set(v, 1); else m.many = true; } }
      const ks = [...M.keys()].filter(k => !sideQ || k.toLowerCase().includes(sideQ)).sort((a, b) => (PRI.indexOf(a) + 1 || 99) - (PRI.indexOf(b) + 1 || 99) || M.get(b).n - M.get(a).n);
      const inc = new Map(); for (const r of st.rows) if (!r.any && !r.off && (r.op === 'eq' || r.op === 'ne')) inc.set(r.f + '\u0000' + r.v, r.op === 'eq' ? 'lx-in' : 'lx-ex');
      const tot = S.length - from;
      let h = `<h4>${esc(tr('Fields'))} <span class="lx-cnt" style="margin:0">${num(ks.length)}</span><span class="lx-sp1"></span><button class="lx-x" data-close="1" title="${esc(tr('Hide fields'))}" aria-label="${esc(tr('Hide fields'))}">×</button></h4>`;
      for (const k of ks.slice(0, 60)) {
        const m = M.get(k), top = [...m.v].sort((a, b) => b[1] - a[1]).slice(0, 6);
        h += `<div class="lx-fd"><div class="lx-fn"><b>${esc(k)}</b><span>${num(m.n)} · ${m.many ? '2,000+' : num(m.v.size)} ${esc(tr('values'))}</span></div>`;
        for (const [v, c] of top) { const st2 = inc.get(k + '\u0000' + v) || ''; h += `<div class="lx-fv ${st2}" data-k="${esc(k)}" data-v="${esc(v)}" style="--p:${(c / tot * 100).toFixed(1)}%" title="${esc(tr('Click: filter on this value. Click again: exclude it. Third click: remove'))}"><span class="lx-v">${esc(String(v).slice(0, 80)) || '&nbsp;'}</span><span class="lx-c">${num(c)}</span></div>`; }
        h += '</div>';
      }
      if (!ks.length) h += `<div class="lx-cnt" style="margin:0">${esc(tr('Fields appear when lines arrive.'))}</div>`;
      const box = side.querySelector('.lx-fl') || (() => { const b = E('div', { class: 'lx-fl raw' }); const i = E('input', { placeholder: 'Find a field', type: 'search', 'data-noenter': 'true', oninput: e => { sideQ = e.target.value.toLowerCase(); drawSide(); } }); side.replaceChildren(i, b); return b; })();
      box.innerHTML = h;
    }
    side.addEventListener('click', e => { if (e.target.closest('[data-close]')) { st.side = false; save(); layout(); return; } const v = e.target.closest('.lx-fv'); if (!v) return; const k = v.dataset.k, val = v.dataset.v;
      const ex = st.rows.find(r => !r.any && r.f === k && String(r.v) === val && (r.op === 'eq' || r.op === 'ne'));
      if (!ex) st.rows.push({ f: k, op: 'eq', v: val }); else if (ex.op === 'eq') ex.op = 'ne'; else st.rows.splice(st.rows.indexOf(ex), 1);
      changed(1); });

    // ── event types
    function drawTypes() {
      const t0 = performance.now(), q2 = X.compile(Object.assign({}, st, { type: null }), store.fields), b = q2.base, sv = q2.sev, w = q2.win, M = new Map(); let n = 0;
      for (const r of store.R) { if (!sv[r.s] || (w && (r.t < w[0] || r.t > w[1])) || !b(r)) continue; n++; const k = X.sig(r); const m = M.get(k); if (m) { m.n++; if (r.s < m.s) m.s = r.s; } else M.set(k, { n: 1, r, s: r.s }); }
      const L = [...M].sort((a, b) => b[1].n - a[1].n).slice(0, 300), mx = L.length ? L[0][1].n : 1;
      ets.__keys = L.map(z => z[0]);
      ets.innerHTML = `<div class="lx-et" style="cursor:default;font-weight:600;color:var(--mut)"><span class="lx-c">${esc(tr('Events'))}</span><span></span><span>${esc(fmt('{1} event types in {2} lines. Numbers, hex, UUIDs, IPs and MACs are masked. Click a type to show only its events', num(M.size), num(n)))} · ${(performance.now() - t0).toFixed(0)} ms</span></div>` +
        L.map(([k, m], i) => `<div class="lx-et${st.type === k ? ' lx-on' : ''}" data-i="${i}" title="${esc(m.r.r.slice(0, 400))}"><span class="lx-c" style="color:var(--lx-${'ewid'[m.s]})">${num(m.n)}</span><span class="lx-eb" style="width:${Math.max(2, m.n / mx * 90)}px"></span><code>${esc(k).replace(/‹\w+›|#/g, z => `<span class="lx-ph">${z}</span>`)}</code></div>`).join('');
    }
    ets.addEventListener('click', e => { const d = e.target.closest('.lx-et[data-i]'); if (!d) return; st.type = ets.__keys[+d.dataset.i]; setTab('events'); changed(1); });
    function setTab(t) { st.tab = t; tabEv.classList.toggle('lx-on', t === 'events'); tabTy.classList.toggle('lx-on', t === 'types'); list.hidden = t !== 'events'; ets.hidden = t !== 'types'; need.types = 1; need.list = 1; tTypes = 0; sched(); }

    // ── status, count
    function drawStat() {
      const live = streams.filter(s => s.state === 'open').length;
      let h = errMsg ? `<span class="lx-bad">${esc(errMsg)}</span> · ` : infoMsg ? `<span>${esc(infoMsg)}</span> · ` : '';
      const conn = streams.some(z => z.state === 'connecting');
      h += live ? esc(fmt('Streaming {1} of {2} logs', live, streams.length)) : conn ? esc(tr('Connecting')) : esc(tr('Not streaming'));
      h += ` · <b>${num(store.seq - (store.base || 0))}</b> ${esc(tr('lines'))}` + (paused ? ` · <b>${esc(tr('Paused'))}</b>` : '');
      stat.innerHTML = h;
      if (errMsg && errLogin && sx.login && !stat.querySelector('button')) stat.append(' ', E('button', { class: 'lx-b', onclick: () => sx.login(() => { errMsg = ''; if (sx.after) sx.after(); else start(); }) }, 'Log in to device'));
      cnt.innerHTML = esc(fmt('{1} of {2} lines', num(F.length), num(store.R.length))) + ` · ${esc(fmt('filter {1} ms', lastMs.toFixed(1)))}` + (store.dropped ? ` · ${esc(fmt('oldest {1} dropped (limit {2})', num(store.dropped), num(store.cap)))}` : '');
      drawSev();
      logBtn.innerHTML = esc(tr('Logs')) + ': <b class="raw">' + esc(selected().map(logName).join(', ') || '—') + '</b> ▾';
    }

    // ── log picker (catalogue: /api/logs/catalog when present, else the fixed list)
    function allLogs() { return cat || (sx.logs || []).map(z => ({ key: z[0], name: z[1] || z[0], cat: 'Logs', ok: true })); }
    function logName(k) { const z = allLogs().find(c => c.key === k); return z ? z.name : metaName.get(k) || k; }
    function selected() { const A = allLogs(), ok = new Set(A.filter(z => z.ok).map(z => z.key)); let s = (st.logs || []).filter(k => ok.has(k)); if (!s.length) { const d = sx.log && ok.has(sx.log) ? sx.log : (A.find(z => z.ok) || {}).key; s = d ? [d] : []; } return s; }
    function pickLogs() {
      pop(logBtn, p => {
        const sel = new Set(selected()), A = allLogs(); let qq = '';
        const inp = E('input', { type: 'search', placeholder: 'Find a log', 'data-noenter': 'true', oninput: e => { qq = e.target.value.toLowerCase(); fill(); } });
        const lst = E('div'), go = E('button', { class: 'lx-b lx-on', style: { marginTop: '6px' }, onclick: () => { st.logs = [...sel]; save(); closePop(); start(); } }, 'Stream selected logs');
        // logs locked behind a device login: one warning line with one Log in button on top, a lock on each row (the reason stays in the row's tooltip).
        // The warning text avoids the words "login required" so that app.js does not add its own login button next to it.
        const lk = A.filter(lockedLog), lkKind = lk.length ? LOCKRE.exec(lk[0].why)[1] : '';
        const canLogin = !!sx.login && (typeof can !== 'function' || can('operator','devcmd'));
        const warn = lk.length ? E('div', { class: 'lx-lkw', role: 'note' }, lockI(), E('span', {}, lkKind === 'ESX root' ? 'ESX root login is needed to read the locked logs' : lkKind === 'Edge CLI' ? 'Edge CLI login is needed to read the locked logs' : 'Edge root login is needed to read the locked logs'),
          canLogin ? E('button', { class: 'lx-b lx-on', onclick: () => { closePop(); sx.login(() => { loadCat().then(() => { if (alive && root.isConnected) pickLogs(); }); }); } }, 'Log in') : null) : null;
        refillLogs = () => { if (lst.isConnected && alive && root.isConnected) { closePop(); pickLogs(); } };
        function fill() {
          const cats = new Map(); for (const z of A) { if (qq && !(z.name + ' ' + (z.desc || '') + ' ' + z.key + ' ' + (z.path || '')).toLowerCase().includes(qq)) continue; if (!cats.has(z.cat)) cats.set(z.cat, []); cats.get(z.cat).push(z); }
          lst.replaceChildren(...[...cats].flatMap(([c, L]) => [E('div', { class: 'lx-mh raw', html: esc(tr(c)) }), ...L.map(z => {
            const locked = lockedLog(z);
            const cb = E('input', { type: 'checkbox', checked: z.ok && sel.has(z.key), disabled: !z.ok, onchange: e => { e.target.checked ? sel.add(z.key) : sel.delete(z.key); } });
            return E('label', { class: 'lx-mi' + (z.ok ? '' : ' lx-na'), title: z.ok ? (z.path || '') : (z.why || tr('Not available on this device')) }, cb, locked ? lockI('Locked') : null,
              E('span', { class: 'raw', html: `<b>${esc(z.name)}</b>${z.desc ? `<span class="lx-ds">${esc(z.desc)}</span>` : ''}${!z.ok && z.why && !locked ? `<span class="lx-ds">${esc(z.why)}</span>` : ''}` }));
          })]));
          if (!lst.children.length) lst.append(E('div', { class: 'lx-cnt' }, catBusy ? 'Loading the log list…' : 'No logs match'));
        }
        fill(); p.append(...(warn ? [warn] : []), inp, lst, E('div', { class: 'lx-cnt', style: { margin: '6px 8px 0' } }, 'Select several logs to merge them into one list. A Source column shows where each line came from'), go); setTimeout(() => inp.focus(), 0);
      });
    }

    // ── history: GET /api/logs/load (earlier lines of the selected logs), merged by time with the live lines
    function histMenu(a) {
      pop(a, p => { p.append(E('div', { class: 'lx-mh' }, 'Read the end of each selected log file'));
        for (const mb of [1, 5, 25]) p.append(E('button', { class: 'lx-mi', onclick: () => { closePop(); loadHistory(mb); } }, E('span', { class: 'raw', html: esc(fmt('Last {1} MB of each log', mb)) })));
        p.append(E('div', { class: 'lx-cnt', style: { margin: '6px 8px 0' } }, 'Large reads take longer and use more memory. The view keeps at most 100,000 lines.')); });
    }
    async function loadHistory(mb) {
      if (!sx.history) return; const keys = selected(); infoMsg = fmt('Reading {1} MB of earlier lines', mb); need.stat = 1; sched();
      try {
        const got = await Promise.all(keys.map(k => sx.history(k, mb).then(j => ({ src: logName(k), fmt: (j && j.fmt) || (allLogs().find(c => c.key === k) || {}).fmt || '', lines: (j && j.lines) || [], tr: j && j.truncated })).catch(e => ({ src: logName(k), lines: [], err: String(e.message || e) }))));
        const n = store.merge(got); const bad = got.filter(g => g.err); infoMsg = fmt('Loaded {1} earlier lines', num(n)) + (bad.length ? ' · ' + bad.map(g => g.src + ': ' + g.err).join('; ') : '');
        follow = false; refilter(); vp.scrollTop = 0;
      } catch (e) { errMsg = String(e.message || e); need.stat = 1; sched(); }
    }

    // ── saved queries and export
    function savedMenu(a) {
      pop(a, p => {
        const L = lsx(QKEY) || [], name = E('input', { placeholder: 'Name for this query', 'data-noenter': 'true' });
        const doSave = () => { const n = name.value.trim(); if (!n) return name.focus(); const L2 = (lsx(QKEY) || []).filter(z => z.n !== n); L2.unshift({ n, q: { text: st.text, rows: st.rows, match: st.match, sev: st.sev, hl: st.hl }, t: Date.now() }); lsx(QKEY, L2.slice(0, 100)); closePop(); note(tr('Saved'), 1); };
        name.addEventListener('keydown', e => { if (e.key === 'Enter') { e.preventDefault(); doSave(); } });
        p.append(E('div', { class: 'lx-mh' }, 'Save the current query'), name, E('button', { class: 'lx-b lx-on', onclick: doSave }, 'Save'), E('div', { class: 'lx-mh' }, 'Saved queries'));
        if (!L.length) p.append(E('div', { class: 'lx-cnt', style: { margin: '2px 8px' } }, 'No saved queries yet. The filters, the search and the highlights are saved together.'));
        L.forEach(z => { const it = E('div', { class: 'lx-mi', style: { justifyContent: 'space-between' } }, E('span', { class: 'raw', style: { flex: 1, cursor: 'pointer' }, html: `<b>${esc(z.n)}</b><span class="lx-ds">${esc(z.q.text || '')}${z.q.rows && z.q.rows.length ? ' · ' + esc(fmt('{1} filters', z.q.rows.length)) : ''}${z.q.hl && z.q.hl.length ? ' · ' + esc(fmt('{1} highlights', z.q.hl.length)) : ''}</span>`, onclick: () => { load(z.q); closePop(); } }),
          E('button', { class: 'lx-x', title: 'Delete', onclick: () => { lsx(QKEY, (lsx(QKEY) || []).filter(y => y.n !== z.n)); closePop(); savedMenu(a); } }, '×')); p.append(it); });
      });
    }
    function load(qq) { st.text = qq.text || ''; st.rows = JSON.parse(JSON.stringify(qq.rows || [])); st.match = qq.match || 'all'; st.sev = qq.sev || [1, 1, 1, 1]; st.hl = JSON.parse(JSON.stringify(qq.hl || [])); st.type = null; st.win = null; q.value = st.text; save(); drawRows(); refilter(); }
    function exportMenu(a) {
      pop(a, p => p.append(E('div', { class: 'lx-mh raw', html: esc(fmt('{1} lines match the filters', num(F.length))) }),
        E('button', { class: 'lx-mi', onclick: () => { closePop(); saveLog(); } }, 'Export as .log (raw lines)'), E('button', { class: 'lx-mi', onclick: () => { closePop(); saveCsv(); } }, 'Export as .csv (parsed fields)'),
        E('button', { class: 'lx-mi', onclick: () => { closePop(); copy(F.slice(-5000).map(r => r.r).join('\n')); } }, 'Copy the last 5,000 lines')));
    }
    const base = () => ((sx.title || 'log') + '-' + selected().join('+')).replace(/[^\w.+-]+/g, '_');
    function saveLog() { if (!F.length) return note(tr(store.R.length ? 'No lines match the filter. Nothing to export' : 'No lines to export')); download(base() + '.log', F.map(r => r.r).join('\n') + '\n'); }
    function saveCsv() {
      if (!F.length) return note(tr(store.R.length ? 'No lines match the filter. Nothing to export' : 'No lines to export'));
      const cnt2 = new Map(); for (const r of F.slice(-20000)) for (const k in r.f) cnt2.set(k, (cnt2.get(k) || 0) + 1);
      const fix = ['source', 'level', 'host', 'app', 'pid'], cols = [...fix.filter(k => cnt2.has(k)), ...[...cnt2].filter(([k]) => !fix.includes(k)).sort((a, b) => b[1] - a[1]).slice(0, 30).map(z => z[0])];
      const cq = v => { v = v == null ? '' : String(v); return /[",\n\r]/.test(v) || /^[=+\-@\t\r]/.test(v) ? '"' + (/^[=+\-@\t\r]/.test(v) ? "'" : '') + v.replace(/"/g, '""') + '"' : v; };      // SEC-08: 탭 · CR 도
      const out = [['time', ...cols, 'message'].join(',')]; for (const r of F) out.push([new Date(r.t).toISOString(), ...cols.map(k => cq(r.f[k])), cq(r.m)].join(','));
      download(base() + '.csv', '﻿' + out.join('\r\n') + '\r\n', 'text/csv');
    }

    // ── streams
    function start() {
      stopStreams(); errMsg = ''; dedupe = new Map(); { const by = new Map(); for (let i = store.R.length - 1, n = 0; i >= 0 && n < 4000; i--, n++) { const r = store.R[i], k = r.f.source || ''; let z = by.get(k); if (!z) by.set(k, z = new Set()); if (z.size < 400) z.add(r.r); } dedupe = by; dedupeT = Date.now(); }
      const keys = selected(); if (!sx.open) { need.stat = 1; sched(); return; }
      if (sx.onstart) try { sx.onstart(); } catch (e) { }      // 고르기 창의 Stream 단추로 시작해도 앱의 칸 상태(Stop 단추 · 뒤에 두기)가 따라온다
      const groups = cat && keys.length > 1 ? [keys.slice(0, 6)].concat(keys.length > 6 ? keys.slice(6).map(k => [k]) : []) : keys.map(k => [k]);      // the server merges up to 6 logs in one socket
      for (const g of groups) {
        const s = { k: g.join(','), name: g.map(logName).join(', '), state: 'connecting', h: null };
        const src = k => logName(k || g[0]), fm = k => { const z = allLogs().find(c => c.key === (k || g[0])); return z && z.fmt || metaFmt.get(k || g[0]) || ''; };
        s.h = sx.open(g.length > 1 ? g : g[0], { onLines: (l, k) => push(l, src(k), fm(k)), onMeta: m => { if (m && m.poll) { pollS = Math.max(pollS, m.poll); need.chart = 1; } for (const z of (m && m.sources) || []) { if (z.fmt) metaFmt.set(z.key, z.fmt); if (z.name && !cat) metaName.set(z.key, z.name); } },
          onInfo: m => { infoMsg = m; need.stat = 1; sched(); }, onOpen: () => { s.state = 'open'; need.stat = 1; need.list = 1; sched(); },
          onError: (m, stopped) => { errMsg = (groups.length > 1 ? s.name + ': ' : '') + m; errLogin = !stopped; s.state = stopped ? 'closed' : 'error'; need.stat = 1; sched(); }, onClose: server => { if (s.state !== 'error') s.state = 'closed'; need.stat = 1; sched(); if (server && streams.includes(s) && streams.every(z => z.state === 'closed' || z.state === 'error') && sx.onstop) sx.onstop(); } });
        streams.push(s); for (const k of g) { const n = logName(k); srcCol.has(n) || srcCol.set(n, SRCPAL[srcCol.size % SRCPAL.length]); }
      }
      need.stat = 1; need.list = 1; sched();
    }
    function stopStreams() { for (const s of streams) { try { s.h && s.h.close(); } catch (e) { } } streams = []; }
    function pause(b) { paused = !!b; { const t = paused ? 'Resume' : 'Pause', i = lxIco(paused ? 'ibPlay' : 'ibPause'); pauseB.replaceChildren(...(i ? [i] : [tr(t)]), E('span', { class: 'vh' }, t)); pauseB.setAttribute('title', tr(t)); pauseB.setAttribute('aria-label', tr(t)); } pauseB.classList.toggle('lx-on', paused); if (!paused) refilter(); need.stat = 1; sched(); }
    function clear() { store.clear(); F = []; C = null; sevN = [0, 0, 0, 0]; expanded.clear(); follow = true; jumpPos = -1; hlReset(); dirtyAll(); need.stat = 1; sched(); }
    // destroy: abort every global listener of this mount (window mouseup kept all lines alive before), close only this pane's popup, drop the lines
    function destroy() {
      if (!alive) return; alive = false; stopStreams(); gl.abort(); if (popFrom && root.contains(popFrom)) closePop();
      cancelAnimationFrame(raf); raf = 0; clearTimeout(timer); clearTimeout(hlT); clearTimeout(tq); ro && ro.disconnect(); REG.delete(key);
      store.clear(); F = []; C = null; hs = null; expanded.clear(); drag = null; geo = null;
    }
    function layout() {
      const w = root.clientWidth, hh = root.clientHeight, cx = cxForce != null ? cxForce : (w > 0 && w < 760) || (hh > 0 && hh < 470);
      root.classList.toggle('lx-narrow', w > 0 && w < 900); root.classList.toggle('lx-short', hh > 0 && hh < 470); root.classList.toggle('lx-sideopen', !!st.side);
      root.classList.toggle('lx-cx', cx); for (const k of ['chart', 'hl', 'tabs']) root.classList.toggle('lx-cx-' + k, !!st.cxs[k]);
      side.hidden = !sideOpen(); sideB.classList.toggle('lx-on', sideOpen()); need.chart = 1; need.list = 1; need.ticks = 1; sched();
    }
    // ⋯ menu (compact mode): the actions and parts the compact toolbar hides
    function moreMenu(a) {
      pop(a, p => {
        const mi = (label, fn) => E('button', { class: 'lx-mi', role: 'menuitem', onclick: () => { closePop(); fn(); } }, label);
        const ck = (label, k) => { const on = !!st.cxs[k]; return E('button', { class: 'lx-mi', role: 'menuitemcheckbox', 'aria-checked': on ? 'true' : 'false', onclick: () => { st.cxs[k] = !on; save(); closePop(); layout(); if (k === 'chart') need.chart = 1; sched(); } }, E('span', { class: 'lx-ck raw' }, on ? '✓' : ''), label); };
        const plus = () => (typeof I === 'object' && I.plus && lxIco('plus')) || E('span', { class: 'raw' }, '+');
        p.append(E('button', { class: 'lx-mi lx-mip', role: 'menuitem', onclick: () => { closePop(); addRow(); } }, plus(), E('span', {}, 'Filter')), E('button', { class: 'lx-mi lx-mip', role: 'menuitem', onclick: () => { closePop(); addAny(); } }, plus(), E('span', {}, 'Any of')));
        if (!histB.hidden) p.append(E('button', { class: 'lx-mi', role: 'menuitem', onclick: () => histMenu(a) }, E('span', {}, 'Load earlier'), E('span', { class: 'lx-sub raw', 'aria-hidden': 'true' }, '›')));
        p.append(E('button', { class: 'lx-mi', role: 'menuitem', 'aria-haspopup': 'menu', onclick: () => savedMenu(a) }, E('span', {}, 'Saved queries'), E('span', { class: 'lx-sub raw', 'aria-hidden': 'true' }, '›')), E('button', { class: 'lx-mi', role: 'menuitem', 'aria-haspopup': 'menu', onclick: () => exportMenu(a) }, E('span', {}, 'Export'), E('span', { class: 'lx-sub raw', 'aria-hidden': 'true' }, '›')), mi('Clear', () => clear()),
          E('div', { class: 'lx-mh' }, 'Show in this pane'), ck('Histogram', 'chart'), ck(st.hl.length ? fmt('Highlight ({1})', st.hl.length) : 'Highlight', 'hl'), ck('Events, Event types and Fields', 'tabs'));
      });
    }
    const ro = typeof ResizeObserver !== 'undefined' ? new ResizeObserver(() => layout()) : null; ro && ro.observe(root);

    let catBusy = false, refillLogs = null;      // 카탈로그를 읽는 동안 로그 고르기 창은 '읽는 중'을 보여 주고, 도착하면 다시 그린다
    const loadCat = () => { if (!sx.catalog) return Promise.resolve(); catBusy = true; return Promise.resolve().then(() => sx.catalog()).then(L => { L = normCat(L); if (alive && L && L.length) { cat = L; histB.hidden = !sx.history; need.stat = 1; sched(); } }).catch(() => { }).then(() => { catBusy = false; if (refillLogs) try { refillLogs(); } catch (e) { } }); };
    loadCat();
    drawRows(); drawSev(); drawHl(); refilter(); layout();
    // re-attach after the pane re-renders: the same lines, filters and highlights stay
    const ctl = { start, stop: () => { stopStreams(); need.stat = 1; need.list = 1; sched(); }, push, clear, pause, save: saveLog, saveCsv, destroy, alive: () => alive,
      streaming: () => streams.some(z => z.state === 'open' || z.state === 'connecting'), setCompact: v => { cxForce = v == null ? null : !!v; layout(); }, compact: () => root.classList.contains('lx-cx'), tools: (...n) => { extra.replaceChildren(...n.filter(Boolean)); }, attach: h => { h.replaceChildren(root); if (h.classList) h.classList.add('lx-host'); layout(); dirtyAll(); }, state: () => st, store, view: () => F, refilter: () => { save(); drawRows(); refilter(); }, key, el: root,
      setQuery: o => { load(Object.assign({ text: st.text, rows: st.rows, match: st.match, sev: st.sev, hl: st.hl }, o)); }, perf: () => ({ ms: lastMs, n: F.length, total: store.R.length }) };
    REG.set(key, ctl); return ctl;
  }

  // Stream API from the app (WebSocket /api/tail/<id>?log=<key>). Sockets go into the app's socks list, so leaving the page or Stop closes them.
  function appStream(x, o) {
    o = o || {};
    const fetchJ = async u => { if (typeof api === 'function') return api(u); const r = await fetch(u); if (!r.ok) throw Error(r.status); return r.json(); };
    return {
      key: o.key || 'tail', title: x.name, logs: o.logs || [], log: o.log, user: o.user, cap: o.cap, after: o.after, onstop: o.onstop, onstart: o.onstart, idle: o.idle,
      catalog: () => fetchJ('/api/logs/catalog?id=' + encodeURIComponent(x.id)).catch(() => null),
      history: (k, mb) => fetchJ('/api/logs/load?id=' + encodeURIComponent(x.id) + '&log=' + encodeURIComponent(k) + '&mb=' + (mb | 0)),
      // k: one log key or an array of keys (one socket, the server tags each message with "s")
      open(k, h) {
        const ws = new WebSocket((location.protocol === 'https:' ? 'wss://' : 'ws://') + location.host + '/api/tail/' + encodeURIComponent(x.id) + '?log=' + (Array.isArray(k) ? k.map(encodeURIComponent).join(',') : encodeURIComponent(k)));
        try { if (typeof socks !== 'undefined' && Array.isArray(socks)) socks.push(ws); } catch (e) { }
        const g0 = typeof gen !== 'undefined' ? gen : 0, live = () => { try { return typeof LG === 'undefined' || LG.has(g0); } catch (e) { return true; } };
        ws.onopen = () => h.onOpen && h.onOpen();
        ws.onmessage = e => { let j; try { j = JSON.parse(e.data); } catch (er) { return; } if (j.error || j.stopped) return h.onError && h.onError(j.error || j.stopped, !j.error); if (j.meta) return h.onMeta && h.onMeta(j.meta); if (j.info) return h.onInfo && h.onInfo(j.info); if (j.l) h.onLines(j.l, j.s); };
        ws.onclose = () => { try { socks = socks.filter(z => z !== ws); } catch (e) { } h.onClose && h.onClose(!ws._x && live()); };      // server closed it (Running Tasks › Stop, time limit) only when we did not and the page is still the same
        return { close: () => { ws._x = 1; try { ws.close(); } catch (e) { } } };
      },
      login: (x.kind === 'edge' || x.kind === 'host') && typeof unlock === 'function' ? after => unlock(x.kind === 'edge' ? 'edgeroot' : 'host', x, after) : null,
    };
  }

  Object.assign(X, { mount, appStream, LKO, normCat });
  if (isKO()) { for (const k in LKO) if (!(k in KO.x)) KO.x[k] = LKO[k]; KO.c && KO.c.clear(); }
})(typeof window !== 'undefined' ? window : globalThis);
