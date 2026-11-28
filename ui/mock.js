// Browser-Vorschau ohne Tauri: simuliert den Dienst, damit sich die Oberfläche im Browser entwickeln lässt.
// In der echten App existiert window.__TAURI__ und diese Datei tut nichts.
(function () {
  if (window.__TAURI__) return;
  const now = () => Date.now();
  const P = {
    ff: "C:\\Program Files\\Mozilla Firefox\\firefox.exe",
    steam: "C:\\Program Files (x86)\\Steam\\steam.exe",
    svc: "C:\\Windows\\System32\\svchost.exe",
    discord: "C:\\Users\\Max\\AppData\\Local\\Discord\\app-1.0.9200\\Discord.exe",
    setup: "C:\\Users\\Max\\Downloads\\setup_helper.exe",
    code: "C:\\Program Files\\Microsoft VS Code\\Code.exe",
    game: "D:\\Spiele\\Anno 117\\Anno117.exe",
    edge: "C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe",
  };
  let seq = 400;
  let noticeSeq = 3;
  const settings = {
    mode: "ask", promptInbound: false, autoAllowWindows: false, hashCheck: true, acceptSignedUpdates: true, watcher: true,
    netProfiles: [
      { id: "n1", network: "Heimnetz", category: "", mode: "ask", enabled: true },
      { id: "n2", network: "", category: "public", mode: "lockdown", enabled: false },
    ],
    learnMinutes: 15, resolveHosts: true, autoSnapshots: true, logLimit: 20000, suspicion: true, blockDangerous: true,
    quietFullscreen: true, blocklists: true, blocklistSources: ["spamhaus", "feodo"], blocklistUrls: [],
    behavior: true, uploadAlertMb: 250, behaviorIgnore: ["C:\\Program Files\\Microsoft OneDrive\\OneDrive.exe"], geo: true,
    language: "auto",
  };
  const status = {
    version: "0.2.0", mode: "ask", modeFromProfile: null, learnUntil: null, firewallEnabled: true, auditEnabled: true,
    networks: [{ name: "Heimnetz", category: "private" }], pending: 2, openChanges: 2, rulesTotal: 0, rulesTorwacht: 0,
    blockedToday: 1287, logSeq: seq, noticeSeq, legacyRunning: true, problems: [],
    quietFullscreen: true, blocklistEntries: 1540, blocklistHitsToday: 3, findingsOpen: 2,
  };
  // Verdachts-Bewertung wie vom Dienst (Merkmale + deutsche Texte)
  const susOf = (p) => /discord/i.test(p)
    ? { level: "warn", flags: [{ kind: "badSignature", signer: "Discord Inc." }], reasons: ["Die Signatur von „Discord Inc.“ ist ungültig – die Datei wurde womöglich verändert."] }
    : /setup_helper/i.test(p)
      ? { level: "warn", flags: [{ kind: "unsignedUserDir", place: "Downloads" }], reasons: ["Nicht signiert und gestartet aus „Downloads“ – dort landen Downloads und Schadsoftware gleichermaßen."] }
      : { level: "none", flags: [], reasons: [] };
  let rid = 0;
  const rule = (o) => ({
    id: (++rid).toString(16).padStart(16, "0"), name: "", display: "", twId: null, description: "", group: "", groupDisplay: "", app: null, service: null, package: null,
    direction: "out", action: "allow", enabled: true, protocol: "any", localPorts: "", remotePorts: "", remoteAddresses: "", profiles: 2147483647,
    owner: "other", expires: null, created: null, ...o, display: o.display || o.name,
  });
  // Anlege-Zeit: frühere Regeln älter (je 2 Tage), sofern nicht angegeben
  const tw = (o) => rule({ group: "Torwacht", groupDisplay: "Torwacht", owner: "torwacht", twId: rid + 1, created: Math.round(now() / 1000) - (12 - rid) * 2 * 86400, ...o });
  const rules = [
    tw({ name: "Mozilla Firefox – Erlauben (ausgehend)", app: P.ff }),
    tw({ name: "Steam – Erlauben (ausgehend)", app: P.steam }),
    tw({ name: "Visual Studio Code – Erlauben (ausgehend)", app: P.code }),
    tw({ name: "Discord – Erlauben Port 443 (ausgehend)", app: P.discord, protocol: "tcp", remotePorts: "443", created: Math.round(now() / 1000) - 2 * 3600 }),
    tw({ name: "Anno 117 – Erlauben (ausgehend)", app: P.game, expires: Math.round(now() / 1000) + 2400 }),
    tw({ name: "setup_helper.exe – Blockieren (ausgehend)", app: P.setup, action: "block" }),
    tw({ name: "Hostprozess für Windows-Dienste (wuauserv) – Erlauben (ausgehend)", app: P.svc, service: "wuauserv" }),
    tw({ name: "Microsoft Edge – Erlauben (ausgehend)", app: P.edge, enabled: false }),
    tw({ name: "Torwacht – Schad-Server sperren (ausgehend, Teil 1/2)", action: "block", remoteAddresses: "1.10.16.0/20,1.19.0.0/16,1.32.128.0/18", twId: 1000000000, created: null }),
    rule({ name: "Steam", app: P.steam, direction: "in", protocol: "udp", owner: "other" }),
    rule({ name: "Steam", app: P.steam, direction: "in", protocol: "tcp", owner: "other" }),
    rule({ name: "Fabledom", app: "D:\\Spiele\\Fabledom\\Fabledom.exe", direction: "in", owner: "other" }),
    rule({ name: "Battlefield™ 6 Open Beta", app: "D:\\Spiele\\BF6Beta\\bf6.exe", direction: "in", owner: "other" }),
    rule({ name: "Visual Studio Code", app: P.code, direction: "in", action: "block", protocol: "tcp", owner: "other" }),
    rule({ name: "Visual Studio Code", app: P.code, direction: "in", action: "block", protocol: "udp", owner: "other" }),
    rule({ name: "@FirewallAPI.dll,-25000", display: "Kernnetzwerk – DHCP (DHCP eingehend)", group: "@FirewallAPI.dll,-25000", groupDisplay: "Kernnetzwerk", app: P.svc, service: "dhcp", direction: "in", protocol: "udp", localPorts: "68", remotePorts: "67", owner: "system" }),
    rule({ name: "@FirewallAPI.dll,-25001", display: "Kernnetzwerk – DNS (UDP ausgehend)", group: "@FirewallAPI.dll,-25000", groupDisplay: "Kernnetzwerk", app: P.svc, service: "dnscache", protocol: "udp", remotePorts: "53", owner: "system" }),
    rule({ name: "@FirewallAPI.dll,-28502", display: "Datei- und Druckerfreigabe (SMB eingehend)", groupDisplay: "Datei- und Druckerfreigabe", group: "@FirewallAPI.dll,-28502", app: "System", direction: "in", protocol: "tcp", localPorts: "445", enabled: false, owner: "system" }),
    rule({ name: "Microsoft Lync", app: "C:\\Program Files\\Microsoft Office\\root\\Office16\\lync.exe", direction: "in", owner: "other" }),
    rule({ name: "Microsoft Lync", app: "C:\\Program Files\\Microsoft Office\\root\\Office16\\lync.exe", direction: "in", owner: "other" }),
    rule({ name: "Altes Spiel", app: "C:\\Games\\Entfernt\\old.exe", direction: "in", owner: "other" }),
  ];
  const ev = (o) => ({ seq: ++seq, time: now() - Math.random() * 3600e3, pid: 1234, app: P.svc, direction: "out", protocol: "tcp", localAddr: "192.168.2.10", localPort: 50000 + Math.floor(Math.random() * 9000), remoteAddr: "146.75.122.172", remotePort: 443, host: null, verdict: "blocked", count: 1, ...o });
  const log = [
    ev({ app: P.svc, remoteAddr: "146.75.122.172", remotePort: 80, count: 14, host: "ctldl.windowsupdate.com" }),
    ev({ app: P.setup, remoteAddr: "185.199.110.153", remotePort: 443, verdict: "prompted", count: 3 }),
    ev({ app: P.discord, remoteAddr: "162.159.130.234", remotePort: 3478, protocol: "udp", host: "discord.media" }),
    ev({ app: P.svc, direction: "in", protocol: "udp", remoteAddr: "192.168.2.153", remotePort: 50491, localPort: 5353, count: 6 }),
    ev({ app: "System", direction: "in", protocol: "udp", remoteAddr: "192.168.2.34", remotePort: 1900, localPort: 65504, count: 3 }),
    ev({ app: P.game, remoteAddr: "52.29.170.40", remotePort: 443, verdict: "learned", host: "ec2-52-29-170-40.eu-central-1.compute.amazonaws.com" }),
    ev({ app: "C:\\Program Files\\Adobe\\Acrobat DC\\Acrobat\\Acrobat.exe", remoteAddr: "2a02:26f0:fd::5c7b:3b2d", remotePort: 443, verdict: "prompted", host: "acroipm2.adobe.com" }),
    ev({ app: P.edge, remoteAddr: "13.107.42.14", remotePort: 443, verdict: "autoAllowed", host: "config.edge.skype.com" }),
    ev({ app: "C:\\Users\\Max\\AppData\\Roaming\\Microsoft\\svchost.exe", remoteAddr: "45.137.21.9", remotePort: 4444, verdict: "suspiciousBlocked" }),
    ev({ app: P.setup, remoteAddr: "1.10.16.77", remotePort: 8080, verdict: "listBlocked", listed: "Spamhaus DROP", count: 3 }),
  ].sort((a, b) => b.time - a.time);
  const prompts = [
    {
      id: 1, time: now() - 40e3, kind: { kind: "connection" },
      app: { path: P.setup, title: "Setup Helper", signature: { valid: false, signer: null, catalog: false }, exists: true, services: [],
        suspicion: { level: "warn", flags: [{ kind: "unsignedUserDir", place: "Downloads" }], reasons: ["Nicht signiert und gestartet aus „Downloads“ – dort landen Downloads und Schadsoftware gleichermaßen."] } },
      event: ev({ app: P.setup, remoteAddr: "185.199.110.153", remotePort: 443, host: "objects.githubusercontent.com", verdict: "prompted" }),
      attempts: 7, otherTargets: ["140.82.121.4:443", "[2606:50c0:8000::154]:443"],
    },
    {
      id: 2, time: now() - 10e3, kind: { kind: "connection" },
      app: { path: P.svc, title: "Hostprozess für Windows-Dienste", signature: { valid: true, signer: "Microsoft Windows Publisher", catalog: false }, exists: true, services: ["BITS", "wuauserv"] },
      event: ev({ app: P.svc, remoteAddr: "146.75.122.172", remotePort: 80, host: "ctldl.windowsupdate.com", verdict: "prompted" }),
      attempts: 2, otherTargets: [],
    },
    {
      id: 3, time: now() - 5e3,
      kind: { kind: "changed", old: { sha256: "9f2c4e1ab3d7…", size: 4812800, modified: 1795000000, signature: { valid: true, signer: "Discord Inc.", catalog: false } }, new: { sha256: "1a77be03c9e2…", size: 4901376, modified: 1795700000, signature: { valid: false, signer: null, catalog: false } } },
      app: { path: P.discord, title: "Discord", signature: { valid: false, signer: null, catalog: false }, exists: true, services: [] },
      event: ev({ app: P.discord }), attempts: 0, otherTargets: [],
    },
  ];
  const changes = [
    { id: 2, time: now() - 600e3, kind: "added", before: null, after: rule({ name: "Anno 117: Pax Romana", app: P.game, direction: "in" }), by: "C:\\Program Files (x86)\\Ubisoft\\Ubisoft Game Launcher\\upc.exe", state: "open" },
    { id: 1, time: now() - 3600e3 * 5, kind: "modified", before: rule({ name: "Remotedesktop", enabled: false, direction: "in", localPorts: "3389", protocol: "tcp" }), after: rule({ name: "Remotedesktop", enabled: true, direction: "in", localPorts: "3389", protocol: "tcp" }), by: "C:\\Windows\\System32\\mmc.exe", state: "open" },
    { id: 0, time: now() - 86400e3 * 2, kind: "removed", before: rule({ name: "Spotify", app: "C:\\Users\\Max\\AppData\\Roaming\\Spotify\\Spotify.exe" }), after: null, by: null, state: "accepted" },
  ];
  const snapshots = [
    { id: "1795769999123-auto", time: now() - 3600e3 * 3, label: "Täglicher Schnappschuss", automatic: true, rules: 893 },
    { id: "1795600000000-hand", time: now() - 86400e3 * 2, label: "Vor Torwacht (Ausgangszustand)", automatic: false, rules: 891 },
  ];
  const traffic = [
    { app: P.ff, base: 420000 }, { app: P.steam, base: 2_600_000 }, { app: P.discord, base: 38000 }, { app: P.svc, base: 9000 }, { app: P.code, base: 4000 },
  ].map((t) => ({ ...t, rxTotal: t.base * 900, txTotal: t.base * 90, history: Array.from({ length: 60 }, () => Math.random() * t.base) }));
  const CC = { "142.250.185.110": "US", "151.101.1.140": "US", "2a00:1450:4001:82b::200e": "DE", "155.133.248.39": "NL", "162.159.135.232": "US", "1.10.16.77": "CN", "13.107.5.93": "IE", "146.75.122.172": "DE", "185.199.110.153": "US", "52.29.170.40": "DE", "45.137.21.9": "RU" };
  const withCc = (list) => list.map((c) => ({ ...c, country: CC[c.remoteAddr] || null }));
  const DAY = Math.floor((Date.now() / 1000 + 3600) / 86400);
  const report = (days, offset) => {
    const to = DAY - offset;
    const ds = Array.from({ length: days }, (_, i) => {
      const f = [0.7, 1.1, 0.9, 1.6, 0.4, 0.2, 1.3][i % 7];
      return { day: to - days + 1 + i, rx: Math.round(f * 3.2e9), tx: Math.round(f * 2.1e8), blocked: Math.round(f * 1200) };
    });
    const sum = (k) => ds.reduce((a, d) => a + d[k], 0);
    return {
      from: to - days + 1, to, recordedSince: DAY - 9,
      totals: { rx: sum("rx"), tx: sum("tx"), blocked: sum("blocked"), listed: 3, conns: 18234 },
      previous: { rx: sum("rx") * 0.8, tx: sum("tx") * 1.3, blocked: sum("blocked") * 1.02, listed: 0, conns: 15000 },
      days: ds,
      apps: [[P.steam, 14.2e9, 3e8, 7], [P.ff, 6.1e9, 4.1e8, 7], [P.discord, 9.8e8, 2.2e8, 6], [P.code, 3.1e8, 2e7, 4], [P.svc, 2.4e8, 1.1e7, 7], [P.edge, 9e7, 4e6, 2]].map(([path, rx, tx, d]) => ({ path, rx, tx, conns: 1200, blocked: 0, days: d })),
      blockedApps: [[P.svc, 2140], [P.setup, 37], ["System", 812]].map(([path, blocked]) => ({ path, rx: 0, tx: 0, conns: 0, blocked, days: 3 })).sort((a, b) => b.blocked - a.blocked),
      newApps: [[P.setup, DAY - 1, 4e6], [P.game, DAY - 3, 2.1e9]].map(([path, first, rx]) => ({ path, rx, tx: rx / 20, conns: 30, blocked: 0, days: 1, first })),
      countries: [["US", 1.2e10, 4100, ["steam.exe", "firefox.exe", "Discord.exe"]], ["DE", 7.4e9, 9200, ["firefox.exe", "svchost.exe", "Anno117.exe"]], ["NL", 2.9e9, 300, ["steam.exe"]], ["IE", 4.1e8, 1200, ["Code.exe", "msedge.exe"]], ["CN", 1.2e4, 3, ["setup_helper.exe"]]].map(([cc, b, c, apps]) => ({ cc, rx: b * 0.95, tx: b * 0.05, conns: c, apps })),
      findings: findings.filter((f) => true),
    };
  };
  const findings = [
    { id: 2, time: now() - 3600e3 * 5, app: P.setup, level: "warn", dismissed: false, title: "Meldet sich regelmäßig bei einem Server", text: "Setup Helper verbindet sich alle 60 Sekunden mit 1.10.16.77:8080 (CN) – bisher 42-mal. Bei unsignierten oder verdächtigen Programmen ist das ein typisches Zeichen für Schadsoftware, die auf Befehle wartet.", kind: { kind: "beacon", remote: "1.10.16.77", port: 8080, host: null, country: "CN", intervalS: 60, count: 42 } },
    { id: 1, time: now() - 86400e3 * 2, app: "C:\\Users\\Max\\AppData\\Local\\Programs\\Backup\\backup.exe", level: "warn", dismissed: false, title: "Ungewöhnlich viel hochgeladen", text: "backup.exe hat in den letzten 15 Minuten 1,2 GB ins Internet gesendet, aber nur 3 MB empfangen. Das Programm ist nicht vertrauenswürdig signiert – prüfe es am besten mit Defender.", kind: { kind: "upload", tx: 1.2e9, rx: 3e6, minutes: 15 } },
    { id: 0, time: now() - 86400e3 * 3, app: P.discord, level: "info", dismissed: false, title: "Regelmäßige Verbindungen", text: "Discord verbindet sich alle 5 Minuten mit gateway.discord.gg:443 (US) – bisher 12-mal. Bei signierten Programmen ist das meist harmlos (Statusabfragen, Synchronisation).", kind: { kind: "beacon", remote: "162.159.135.232", port: 443, host: "gateway.discord.gg", country: "US", intervalS: 300, count: 12 } },
  ];
  let geoUpdating = 0;
  const conns = () => withCc([
    { pid: 8120, app: P.ff, protocol: "tcp", localAddr: "192.168.2.10", localPort: 51234, remoteAddr: "142.250.185.110", remotePort: 443, state: "Verbunden", host: "fra16s52-in-f14.1e100.net" },
    { pid: 8120, app: P.ff, protocol: "tcp", localAddr: "192.168.2.10", localPort: 51240, remoteAddr: "151.101.1.140", remotePort: 443, state: "Verbunden", host: null },
    { pid: 8120, app: P.ff, protocol: "tcp", localAddr: "192.168.2.10", localPort: 51251, remoteAddr: "2a00:1450:4001:82b::200e", remotePort: 443, state: "Verbunden", host: "fra24s12-in-x0e.1e100.net" },
    { pid: 5512, app: P.steam, protocol: "tcp", localAddr: "192.168.2.10", localPort: 52000, remoteAddr: "155.133.248.39", remotePort: 27019, state: "Verbunden", host: null },
    { pid: 5512, app: P.steam, protocol: "tcp", localAddr: "127.0.0.1", localPort: 27060, remoteAddr: "0.0.0.0", remotePort: 0, state: "Lauscht", host: null },
    { pid: 9001, app: P.discord, protocol: "udp", localAddr: "0.0.0.0", localPort: 50004, remoteAddr: "", remotePort: 0, state: "", host: null },
    { pid: 9001, app: P.discord, protocol: "tcp", localAddr: "192.168.2.10", localPort: 53110, remoteAddr: "162.159.135.232", remotePort: 443, state: "Verbunden", host: "discord.com" },
    { pid: 1180, app: P.svc, protocol: "tcp", localAddr: "0.0.0.0", localPort: 135, remoteAddr: "0.0.0.0", remotePort: 0, state: "Lauscht", host: null },
    { pid: 4, app: "System", protocol: "tcp", localAddr: "0.0.0.0", localPort: 445, remoteAddr: "0.0.0.0", remotePort: 0, state: "Lauscht", host: null },
    { pid: 4242, app: P.setup, protocol: "tcp", localAddr: "192.168.2.10", localPort: 55120, remoteAddr: "1.10.16.77", remotePort: 8080, state: "Verbunden", host: null, listed: "Spamhaus DROP" },
    { pid: 7777, app: P.code, protocol: "tcp", localAddr: "192.168.2.10", localPort: 54001, remoteAddr: "13.107.5.93", remotePort: 443, state: "Verbunden", host: "marketplace.visualstudio.com" },
  ]);
  const notices = [];
  let quietUntil = 0;
  let blUpdating = 0;
  const blStatus = () => {
    const up = blUpdating > now();
    const lists = [
      { id: "spamhaus", name: "Spamhaus DROP", about: "Gekaperte oder vollständig von Kriminellen betriebene Netzbereiche (IPv4 und IPv6)", urls: ["https://www.spamhaus.org/drop/drop.txt"], custom: false, entries: 1827, skipped: 0, updated: now() - 3 * 3600e3, error: null },
      { id: "feodo", name: "abuse.ch Feodo Tracker", about: "Aktive Steuerserver von Botnetzen (z. B. Emotet, QakBot, Pikabot)", urls: ["https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt"], custom: false, entries: 1, skipped: 0, updated: now() - 3 * 3600e3, error: null },
      ...settings.blocklistUrls.map((u) => ({ id: "url:" + u.length, name: u.split("/")[2] || u, about: "Eigene Liste", urls: [u], custom: true, entries: 0, skipped: 0, updated: null, error: up ? null : "Server antwortet mit 404" })),
    ].map((l) => ({ ...l, enabled: l.custom || settings.blocklistSources.includes(l.id) }));
    return { enabled: settings.blocklists, active: settings.blocklists && settings.mode !== "off", updating: up, lists, entries: settings.blocklists ? 1540 : 0, rules: 2, hitsToday: 3 };
  };
  const delay = (v, ms = 120) => new Promise((r) => setTimeout(() => r(JSON.parse(JSON.stringify(v))), ms));
  const fail = (m) => new Promise((_, r) => setTimeout(() => r(m), 100));
  const pushNotice = (level, title, text) => { notices.push({ seq: ++noticeSeq, time: now(), level, title, text }); status.noticeSeq = noticeSeq; };
  const refresh = () => {
    status.rulesTotal = 891 + rules.length - 20;
    status.rulesTorwacht = rules.filter((r) => r.owner === "torwacht").length;
    status.pending = prompts.length;
    status.openChanges = changes.filter((c) => c.state === "open").length;
    status.logSeq = seq;
  };

  window.__mock = {
    call(req) {
      refresh();
      switch (req.cmd) {
        case "status": return delay(status, 30);
        case "setMode":
          settings.mode = req.mode; status.mode = req.mode;
          status.learnUntil = req.mode === "learn" ? Math.round(now() / 1000) + settings.learnMinutes * 60 : null;
          pushNotice("info", `Modus: ${req.mode}`, "Torwacht arbeitet jetzt im neuen Modus.");
          return delay(status);
        case "settings": return delay(settings);
        case "saveSettings": Object.assign(settings, req.settings, { mode: settings.mode }); return delay(settings);
        case "rules": return delay(rules, 200);
        case "addRule": rules.unshift(tw({ ...req.rule, created: Math.round(now() / 1000), display: req.rule.name, expires: req.rule.minutes == null ? null : req.rule.minutes === 0 ? 0 : Math.round(now() / 1000) + req.rule.minutes * 60 })); return delay(rid);
        case "updateRule": { const i = rules.findIndex((r) => r.id === req.id); if (i < 0) return fail("Regel nicht gefunden"); rules[i] = { ...rules[i], ...req.rule, display: req.rule.name }; return delay(null); }
        case "setRuleEnabled": { const r = rules.find((r) => r.id === req.id); if (r) r.enabled = req.enabled; return delay(r); }
        case "deleteRules": { const n = rules.length; for (const id of req.ids) { const i = rules.findIndex((r) => r.id === id); if (i >= 0) rules.splice(i, 1); } return delay(n - rules.length); }
        case "prompts": return delay(prompts, 60);
        case "decide": { const i = prompts.findIndex((p) => p.id === req.id); if (i < 0) return fail("Diese Nachfrage gibt es nicht mehr."); const p = prompts.splice(i, 1)[0];
          if (!req.decision.ignore) rules.unshift(tw({ name: `${p.app.title} – ${req.decision.action === "allow" ? "Erlauben" : "Blockieren"} (ausgehend)`, app: p.app.path, action: req.decision.action, created: Math.round(now() / 1000) }));
          return delay(null); }
        case "log": return delay(withCc(log.filter((e) => e.seq > req.since && (!req.app || e.app.toLowerCase() === req.app.toLowerCase())).slice(0, req.limit)), 150);
        case "clearLog": log.length = 0; return delay(true);
        case "notices": return delay(notices.filter((n) => n.seq > req.since));
        case "connections": return delay(conns(), 150);
        case "traffic":
          return delay(traffic.map((t) => { t.history.push(Math.random() * t.base * (Math.random() < 0.15 ? 4 : 1)); t.history.shift(); const cur = t.history[59];
            t.rxTotal += cur * 0.9; t.txTotal += cur * 0.1; return { app: t.app, rx: Math.round(cur * 0.9), tx: Math.round(cur * 0.1), rxTotal: Math.round(t.rxTotal), txTotal: Math.round(t.txTotal), history: t.history.map(Math.round) }; }), 40);
        case "appInfo": return delay({ path: req.path, title: req.path.split("\\").pop(), signature: { valid: true, signer: "Beispiel GmbH", catalog: false }, exists: true, services: [], suspicion: susOf(req.path) });
        case "suspicion": return delay(Object.fromEntries(req.paths.map((p) => [p, susOf(p)])), 300);
        case "defenderScan": return delay({ clean: true, threat: false, message: "Microsoft Defender hat keine Bedrohung gefunden." }, 1500);
        case "changes": return delay(changes);
        case "resolveChange": { const c = changes.find((c) => c.id === req.id); if (c) c.state = req.accept ? "accepted" : "reverted"; return delay(null); }
        case "acceptAllChanges": changes.forEach((c) => c.state === "open" && (c.state = "accepted")); return delay(true);
        case "cleanup": return delay({
          orphaned: rules.filter((r) => /Entfernt|BF6Beta/.test(r.app || "")),
          duplicates: [rules.filter((r) => r.name === "Microsoft Lync")],
          expired: [], disabled: rules.filter((r) => r.owner === "torwacht" && !r.enabled),
        }, 300);
        case "snapshots": return delay(snapshots);
        case "createSnapshot": snapshots.unshift({ id: `${now()}-hand`, time: now(), label: req.label || "Von Hand", automatic: false, rules: status.rulesTotal }); return delay(snapshots[0], 500);
        case "restoreSnapshot": return delay(null, 700);
        case "deleteSnapshot": { const i = snapshots.findIndex((s) => s.id === req.id); if (i >= 0) snapshots.splice(i, 1); return delay(null); }
        case "exportRules": return delay(JSON.stringify({ torwacht: 1, rules: rules.filter((r) => r.owner === "torwacht") }, null, 2));
        case "importRules": return delay(3);
        case "enableAudit": status.auditEnabled = true; return delay(null);
        case "report": return delay(report(req.days, req.offset), 200);
        case "findings": return delay(findings);
        case "dismissFinding": { const f = findings.find((x) => x.id === req.id); if (f) f.dismissed = true; status.findingsOpen = findings.filter((x) => x.level === "warn" && !x.dismissed).length; return delay(true); }
        case "ignoreBehavior": settings.behaviorIgnore.push(req.app); findings.forEach((x) => x.app === req.app && (x.dismissed = true)); status.findingsOpen = findings.filter((x) => x.level === "warn" && !x.dismissed).length; return delay(settings);
        case "geoStatus": return delay({ enabled: settings.geo, updating: geoUpdating > now(), entries: settings.geo ? 412377 : 0, month: "2026-11", updated: now() - 86400e3 * 6, error: null });
        case "updateGeo": geoUpdating = now() + 3000; return delay(true);
        case "blocklists": return delay(blStatus());
        case "updateBlocklists": blUpdating = now() + 2500; return delay(true);
        case "checkAddress": return /^1\.10\.(1[6-9]|2\d|3[01])\./.test(req.addr) ? delay("Spamhaus DROP") : /^[\d.:a-f]+$/i.test(req.addr) ? delay(null) : fail("Das ist keine gültige IP-Adresse.");
        default: return fail("Unbekannte Anfrage " + req.cmd);
      }
    },
    invoke(name, args) {
      switch (name) {
        case "app_icon": return Promise.resolve(null);
        case "quiet_state": return Promise.resolve({ active: quietUntil > now(), fullscreen: false, manualUntil: quietUntil > now() ? quietUntil : null, held: false, heldNotices: 0, focusApp: null });
        case "set_quiet": quietUntil = args.minutes ? now() + args.minutes * 60e3 : 0; return Promise.resolve(null);
        case "export_file": console.log("Export", args.name, args.text.length); return Promise.resolve(true);
        case "import_file": return Promise.resolve(null);
        case "pick_program": return Promise.resolve("C:\\Program Files\\Beispiel\\app.exe");
        default: return Promise.resolve(null);
      }
    },
  };
  setInterval(() => {
    if (Math.random() < 0.3) log.unshift(ev({ time: now(), app: [P.svc, P.setup, "System"][Math.floor(Math.random() * 3)], remoteAddr: `104.18.${Math.floor(Math.random() * 255)}.${Math.floor(Math.random() * 255)}` }));
    status.blockedToday += Math.floor(Math.random() * 3);
  }, 2500);
})();
