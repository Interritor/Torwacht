// Torwacht – Hauptfenster.
"use strict";

const S = {
  status: null,
  offline: null,
  page: "overview",
  timers: [],
  openGroups: new Set(),
  ruleFilter: { owner: "mine", dir: "all", action: "all", q: "", showDisabled: true, group: true },
  logFilter: { q: "", dir: "all", verdict: "all" },
  connFilter: { q: "", listening: false },
  selected: new Set(),
};

const PAGES = [
  { id: "overview", label: "Übersicht", icon: "overview" },
  { id: "live", label: "Verbindungen", icon: "live" },
  { id: "log", label: "Protokoll", icon: "log" },
  { id: "report", label: "Auswertung", icon: "chart", badge: (s) => s.findingsOpen },
  { id: "rules", label: "Regeln", icon: "rules" },
  { id: "watch", label: "Wächter", icon: "watch", badge: (s) => s.openChanges },
  { id: "cleanup", label: "Aufräumen", icon: "broom" },
  { id: "backup", label: "Sicherung", icon: "backup" },
];

// ───────────────────────────── Rahmen ─────────────────────────────

function renderNav() {
  const s = S.status || {};
  const items = PAGES.map((p) => {
    const b = p.badge ? p.badge(s) : 0;
    return `<button class="nav-item ${S.page === p.id ? "active" : ""}" data-page="${p.id}" title="${p.label}">${icon(p.icon)}<span>${p.label}</span>${b ? `<i class="nav-badge">${b}</i>` : ""}</button>`;
  }).join("");
  $("#sidebar").innerHTML = `${items}<div class="nav-spacer"></div>
    <button class="nav-item ${S.page === "settings" ? "active" : ""}" data-page="settings" title="Einstellungen">${icon("settings")}<span>Einstellungen</span></button>
    <button class="nav-item" id="navCollapse" title="Menü einklappen">${icon("collapse")}<span>Einklappen</span></button>`;
  $$("#sidebar [data-page]").forEach((b) => (b.onclick = () => go(b.dataset.page)));
  $("#navCollapse").onclick = () => {
    $("#app").classList.toggle("collapsed");
    localStorage.setItem("tw-collapsed", $("#app").classList.contains("collapsed") ? "1" : "");
  };
}

function renderTitle() {
  const s = S.status;
  const chip = $("#modeChip");
  if (!s) {
    chip.style.setProperty("--mc", "var(--text-3)");
    chip.querySelector(".lbl").textContent = S.offline ? "Getrennt" : "…";
    $("#titleStatus").innerHTML = "";
    return;
  }
  const mi = MODE_INFO[s.mode] || MODE_INFO.ask;
  chip.style.setProperty("--mc", mi.color);
  chip.querySelector(".dot").className = "dot" + (s.pending ? " pulse" : "");
  chip.querySelector(".lbl").textContent = mi.label;
  const parts = [];
  if (s.pending) parts.push(`<span class="pill warn" style="-webkit-app-region:no-drag;cursor:pointer" id="tsPending">${s.pending} Nachfrage${s.pending > 1 ? "n" : ""}</span>`);
  if (s.modeFromProfile) parts.push(`<span class="pill info">${icon("wifi")} Profil „${esc(s.modeFromProfile)}“</span>`);
  if (s.mode === "learn" && s.learnUntil) parts.push(`<span class="pill violet">${icon("clock")} ${fmtRelative(s.learnUntil)}</span>`);
  if (S.quiet?.active) parts.push(`<span class="pill violet" title="Nachfragen und Warnungen werden gesammelt">${icon("game")} Spielmodus</span>`);
  $("#titleStatus").innerHTML = parts.join("");
  const p = $("#tsPending");
  if (p) p.onclick = () => api.invoke("open_prompts");
}

function clearTimers() {
  S.timers.forEach(clearInterval);
  S.timers = [];
}

/** Wiederkehrende Aufgabe der aktuellen Seite – pausiert, solange das Fenster minimiert ist. */
function every(ms, fn) {
  S.timers.push(setInterval(() => { if (!document.hidden) fn(); }, ms));
}

function go(page) {
  if (!page) return;
  // „program:<Pfad, URL-kodiert>“ öffnet die Programm-Ansicht (auch aus dem Nachfrage-Fenster)
  if (page.startsWith("program:")) {
    S.program = decodeURIComponent(page.slice(8));
    page = "program";
  }
  if (page === "program" && S.page !== "program") S.prevPage = S.page;
  S.page = page;
  S.selected.clear();
  clearTimers();
  closeDrawer();
  renderNav();
  render();
}

async function render() {
  const c = $("#content");
  if (S.offline && !S.status) {
    c.innerHTML = offlineScreen(S.offline);
    $("#retry")?.addEventListener("click", pollStatus);
    return;
  }
  const fn = { overview: pageOverview, live: pageLive, log: pageLog, rules: pageRules, watch: pageWatch, cleanup: pageCleanup, backup: pageBackup, settings: pageSettings, program: pageProgram, report: pageReport }[S.page] || pageOverview;
  try {
    await fn(c);
  } catch (e) {
    c.innerHTML = `<div class="banner hot">${icon("warn", "lead")}<div class="grow"><b>Fehler</b><span>${esc(errText(e))}</span></div></div>`;
  }
}

function offlineScreen(msg) {
  return `<div class="offline-screen"><div class="box">${icon("plug", "big")}
    <h2>Keine Verbindung zum Torwacht-Dienst</h2>
    <p>${esc(msg)}</p>
    <p class="faint">Der Dienst wird mit <code class="k">install.ps1</code> eingerichtet und läuft danach im Hintergrund – auch ohne dieses Fenster.</p>
    <button class="btn primary" id="retry">${icon("refresh")} Erneut versuchen</button></div></div>`;
}

async function pollStatus() {
  try {
    const s = await api.call("status");
    // Spielmodus erkennt die Oberfläche selbst (Vollbild), nicht der Dienst
    const q = await api.invoke("quiet_state").catch(() => null);
    S.quiet = q;
    const wasOffline = !!S.offline && !S.status;
    // Nur neu zeichnen, wenn sich etwas geändert hat (logSeq/noticeSeq zählen ständig hoch und lösen nichts aus)
    const sig = JSON.stringify({ ...s, logSeq: 0, noticeSeq: 0, minute: s.learnUntil || q?.manualUntil ? Math.floor(Date.now() / 60000) : 0, quiet: q && [q.active, q.fullscreen, q.manualUntil] });
    const changed = sig !== S.statusSig;
    S.statusSig = sig;
    S.status = s;
    S.offline = null;
    if (!changed && !wasOffline) return;
    renderTitle();
    renderNav();
    if (wasOffline) render();
    else if (S.page === "overview") updateOverview();
  } catch (e) {
    const first = !S.offline;
    S.offline = errText(e);
    S.status = null;
    renderTitle();
    if (first) render();
  }
}

// ───────────────────────────── Dialoge ─────────────────────────────

function confirmBox(title, text, ok = "OK", danger = false) {
  return new Promise((resolve) => {
    const m = $("#modal");
    m.innerHTML = `<h3>${esc(title)}</h3><p>${esc(text)}</p><div class="actions"><button class="btn ghost" data-r="0">Abbrechen</button><button class="btn ${danger ? "bad" : "primary"}" data-r="1">${esc(ok)}</button></div>`;
    $("#modalBackdrop").classList.add("show");
    const done = (v) => { $("#modalBackdrop").classList.remove("show"); resolve(v); };
    m.querySelectorAll("[data-r]").forEach((b) => (b.onclick = () => done(b.dataset.r === "1")));
    $("#modalBackdrop").onclick = (e) => { if (e.target.id === "modalBackdrop") done(false); };
    m.querySelector("[data-r='1']").focus();
  });
}

function openDrawer(title, body, foot) {
  const d = $("#drawer");
  d.innerHTML = `<div class="drawer-head"><h3>${esc(title)}</h3><button class="btn ghost icon" id="drawerClose">${icon("x")}</button></div><div class="drawer-body"></div><div class="drawer-foot"></div>`;
  d.querySelector(".drawer-body").append(body);
  foot.forEach((f) => d.querySelector(".drawer-foot").append(f));
  d.classList.add("show");
  $("#drawerBackdrop").classList.add("show");
  $("#drawerClose").onclick = closeDrawer;
  $("#drawerBackdrop").onclick = closeDrawer;
}

function closeDrawer() {
  $("#drawer").classList.remove("show");
  $("#drawerBackdrop").classList.remove("show");
}

async function act(fn, okMsg) {
  try {
    const r = await fn();
    if (okMsg) toast(okMsg, "", "good");
    return r;
  } catch (e) {
    toast("Das hat nicht geklappt", errText(e), "bad");
    throw e;
  }
}

// ───────────────────────────── Übersicht ─────────────────────────────

async function pageOverview(c) {
  c.innerHTML = `
    <div id="ovBanners"></div>
    <div id="ovHero"></div>
    <div class="modes" id="ovModes"></div>
    <div class="grid cols-4" style="margin-top:16px" id="ovKpis"></div>
    <div class="grid cols-2" style="margin-top:16px">
      <div class="card"><h2>Datenrate jetzt<span class="grow"></span><button class="btn ghost small" data-go="live">Alle Verbindungen ${icon("chev")}</button></h2><div class="list" id="ovTraffic"><div class="empty">Wird gemessen …</div></div></div>
      <div class="card"><h2>Zuletzt blockiert<span class="grow"></span><button class="btn ghost small" data-go="log">Protokoll ${icon("chev")}</button></h2><div class="list" id="ovLog"><div class="empty">Lädt …</div></div></div>
    </div>`;
  $$("[data-go]", c).forEach((b) => (b.onclick = () => go(b.dataset.go)));
  updateOverview();
  loadOverviewLists();
  every(2000, loadOverviewLists);
}

function updateOverview() {
  const s = S.status;
  if (!s || !$("#ovHero")) return;
  const mi = MODE_INFO[s.mode] || MODE_INFO.ask;
  // Hinweise
  const b = [];
  if (s.legacyRunning) b.push(banner("warn", "Windows10FirewallControl läuft noch", "Beide Programme verwalten dieselbe Firewall. Lass Torwacht zuerst im Lernmodus deine Programme erfassen und deinstalliere dann das alte Tool.", `<button class="btn small" data-mode="learn">Lernmodus starten</button>`));
  if (!s.auditEnabled) b.push(banner("hot", "Blockierte Verbindungen werden nicht protokolliert", "Ohne die Windows-Überwachung „Filterplattformverbindung“ kann Torwacht nicht nachfragen.", `<button class="btn small primary" id="ovAudit">Einschalten</button>`));
  if (!s.firewallEnabled) b.push(banner("hot", "Die Windows-Firewall ist ausgeschaltet", "Torwacht steuert die Windows-Firewall – ist sie aus, wirkt keine Regel. Schalte sie in den Windows-Einstellungen wieder ein."));
  for (const p of s.problems || []) b.push(banner("hot", "Problem im Dienst", p));
  if (s.rulesTorwacht === 0 && s.mode !== "learn") b.push(banner("info", "Einrichtung in zwei Schritten",
    "1. Lernmodus starten und eine Weile normal arbeiten – Browser, Spiele, Launcher öffnen. Torwacht legt dabei Freigaben an. 2. Danach wechselt Torwacht von selbst auf „Nachfragen“ und fragt nur noch bei Neuem.",
    `<button class="btn small primary" data-mode="learn">Lernmodus starten</button>`));
  if (S.quiet?.active) {
    const q = S.quiet;
    const why = q.manualUntil ? `von Hand eingeschaltet, bis ${new Date(q.manualUntil).toLocaleTimeString("de-DE", { hour: "2-digit", minute: "2-digit" })} Uhr` : "ein Programm läuft im Vollbild";
    b.push(banner("info", "Spielmodus aktiv", `Torwacht sammelt Nachfragen und Warnungen (${why}) und zeigt sie danach. Unbekanntes bleibt solange blockiert – nur das Spiel selbst darf trotzdem fragen.`,
      q.manualUntil ? `<button class="btn small" id="ovQuietOff">Beenden</button>` : ""));
  }
  if (s.pending) b.push(banner("info", `${s.pending} offene Nachfrage${s.pending > 1 ? "n" : ""}`, "Programme warten auf deine Entscheidung und sind bis dahin blockiert.", `<button class="btn small primary" id="ovPrompts">Anzeigen</button>`));
  $("#ovBanners").innerHTML = b.join("");
  $("#ovQuietOff")?.addEventListener("click", async () => { await api.invoke("set_quiet", { minutes: 0 }); setTimeout(pollStatus, 300); });
  $("#ovAudit")?.addEventListener("click", () => act(() => api.call("enableAudit"), "Überwachung eingeschaltet").then(pollStatus));
  $("#ovPrompts")?.addEventListener("click", () => api.invoke("open_prompts"));
  $$("#ovBanners [data-mode]").forEach((x) => (x.onclick = () => setMode(x.dataset.mode)));

  // Kopfbereich
  const net = (s.networks || []).map((n) => `<span class="pill">${icon("wifi")} ${esc(n.name || "Netzwerk")} · ${{ private: "Privat", public: "Öffentlich", domain: "Domäne" }[n.category] || n.category}</span>`).join("");
  $("#ovHero").innerHTML = `<div class="hero" style="--mc:${mi.color}">
      <div class="label">Aktueller Modus</div>
      <div class="mode-name"><span class="dot ${s.pending ? "pulse" : ""}" style="--mc:${mi.color}"></span>${mi.label}</div>
      <p>${mi.text}</p>
      <div class="chips">
        <span class="pill ${s.firewallEnabled ? "good" : "hot"}">${icon(s.firewallEnabled ? "check" : "x")} Windows-Firewall ${s.firewallEnabled ? "aktiv" : "aus"}</span>
        <span class="pill ${s.auditEnabled ? "good" : "warn"}">${icon(s.auditEnabled ? "check" : "warn")} Überwachung ${s.auditEnabled ? "aktiv" : "aus"}</span>
        ${s.blocklistEntries ? `<span class="pill good" title="Verbindungen zu bekannten Schad-Servern sind gesperrt">${icon("ban")} Blocklisten: ${s.blocklistEntries.toLocaleString("de-DE")} Netzbereiche</span>` : ""}
        ${net}
        ${s.modeFromProfile ? `<span class="pill info">Modus aus Netzwerk-Profil</span>` : ""}
        ${s.mode === "learn" && s.learnUntil ? `<span class="pill violet">${icon("clock")} Lernmodus ${fmtRelative(s.learnUntil)}</span>` : ""}
      </div></div>`;

  // Modus-Karten
  const order = ["ask", "allowMost", "learn", "lockdown", "off"];
  $("#ovModes").innerHTML = order.map((m) => `<button class="mode-card ${s.mode === m ? "on" : ""}" style="--mc:${MODE_INFO[m].color}" data-mode="${m}">${icon(m)}<b>${MODE_INFO[m].label}</b><span>${modeShort(m)}</span></button>`).join("");
  $$("#ovModes [data-mode]").forEach((x) => (x.onclick = () => setMode(x.dataset.mode)));

  // Kennzahlen
  $("#ovKpis").innerHTML = `
    ${kpi("ban", "Heute blockiert", s.blockedToday.toLocaleString("de-DE"), s.blocklistHitsToday ? `<span style="color:var(--hot)">davon ${s.blocklistHitsToday} zu Schad-Servern</span>` : "Verbindungsversuche", "log")}
    ${kpi("ask", "Offene Nachfragen", s.pending, s.pending ? "warten auf dich" : "alles entschieden", "prompts")}
    ${kpi("watch", "Wächter-Meldungen", s.openChanges, s.openChanges ? "fremde Regeländerungen" : "keine offenen", "watch")}
    ${kpi("rules", "Regeln", s.rulesTotal.toLocaleString("de-DE"), `davon ${s.rulesTorwacht} von Torwacht`, "rules")}`;
  $$("#ovKpis [data-go]").forEach((x) => (x.onclick = () => (x.dataset.go === "prompts" ? api.invoke("open_prompts") : go(x.dataset.go))));
}

function modeShort(m) {
  return { ask: "Unbekanntes blockieren und fragen", allowMost: "Erlauben, nur Block-Regeln", learn: "Freigaben automatisch anlegen", lockdown: "Not-Aus: alles gesperrt", off: "Torwacht greift nicht ein" }[m];
}

function banner(kind, title, text, actions = "") {
  return `<div class="banner ${kind === "warn" ? "" : kind}">${icon(kind === "info" ? "info" : "warn", "lead")}<div class="grow"><b>${esc(title)}</b><span>${esc(text)}</span></div>${actions}</div>`;
}

function kpi(ic, label, value, sub, goTo) {
  return `<div class="card kpi clickable" data-go="${goTo}"><div class="k-label">${icon(ic)} ${label}</div><div class="k-value">${value}</div><div class="k-sub">${sub}</div></div>`;
}

async function loadOverviewLists() {
  if (!$("#ovTraffic")) return;
  const [traffic, log] = await Promise.all([api.call("traffic").catch(() => []), api.call("log", { since: 0, limit: 8 }).catch(() => [])]);
  const t = traffic.slice(0, 6);
  $("#ovTraffic").innerHTML = t.length
    ? t.map((x) => `<div class="list-item">${appIcon(x.app)}<div class="grow"><div class="app-name ellipsis">${progLink(x.app, esc(fileName(x.app)))}</div><div class="app-path ellipsis">${esc(x.app)}</div></div>${sparkline(x.history)}<div class="rate"><div class="down">↓ ${fmtBytes(x.rx, true)}</div><div class="up">↑ ${fmtBytes(x.tx, true)}</div></div></div>`).join("")
    : `<div class="empty">${icon("live")}Gerade kein Datenverkehr</div>`;
  const l = log.filter((e) => ["blocked", "prompted", "listBlocked", "suspiciousBlocked"].includes(e.verdict)).slice(0, 7);
  $("#ovLog").innerHTML = l.length
    ? l.map((e) => `<div class="list-item">${appIcon(e.app)}<div class="grow"><div class="app-name ellipsis">${progLink(e.app, esc(fileName(e.app)))} ${e.count > 1 ? `<span class="pill">${e.count}×</span>` : ""} ${listedPill(e.listed)}</div><div class="app-path ellipsis">${dirIcon(e.direction)} ${esc(e.host || endpoint(e.remoteAddr, e.remotePort))}</div></div><div class="faint mono">${fmtTime(e.time)}</div></div>`).join("")
    : `<div class="empty">${icon("shield")}Noch nichts blockiert</div>`;
}

/** Markierung „Gegenstelle steht auf einer Blockliste“. */
function listedPill(list) {
  return list ? `<span class="pill hot" title="Steht auf der Blockliste „${esc(list)}“">${icon("ban")} Schad-Server</span>` : "";
}

function dirIcon(d) {
  return `<span class="dir">${icon(d === "in" ? "in" : "out")}${d === "in" ? "ein" : "aus"}</span>`;
}

async function setMode(mode) {
  if (mode === "lockdown" && !(await confirmBox("Alles blockieren?", "Der gesamte Netzwerkverkehr wird gesperrt – auch Browser, Updates und Spiele. Zurück geht es jederzeit über das Infobereich-Symbol.", "Alles blockieren", true))) return;
  if (mode === "off" && !(await confirmBox("Torwacht ausschalten?", "Ausgehender Verkehr ist dann wieder komplett erlaubt, und Torwacht fragt nicht mehr nach. Deine Regeln bleiben erhalten.", "Ausschalten"))) return;
  await act(() => api.call("setMode", { mode }), `Modus: ${MODE_INFO[mode].label}`);
  await pollStatus();
}

// ───────────────────────────── Verbindungen ─────────────────────────────

async function pageLive(c) {
  c.innerHTML = `<div class="page-head"><div class="grow"><h1>Verbindungen</h1><p>Offene Verbindungen und Datenrate je Programm, live.</p></div></div>
    <div class="toolbar">
      <div class="search">${icon("search")}<input type="search" id="lvQ" placeholder="Programm, Adresse, Host …" value="${esc(S.connFilter.q)}"></div>
      <label class="row muted" style="font-size:13px"><span class="switch"><input type="checkbox" id="lvListen" ${S.connFilter.listening ? "checked" : ""}><span class="track"></span></span> Lauschende Ports zeigen</label>
      <span class="grow"></span><span class="faint" id="lvCount"></span>
    </div>
    <div class="table-wrap" id="lvList"><div class="empty">Lädt …</div></div>`;
  $("#lvQ").oninput = (e) => { S.connFilter.q = e.target.value; loadLive(); };
  $("#lvListen").onchange = (e) => { S.connFilter.listening = e.target.checked; loadLive(); };
  await loadLive();
  every(2000, loadLive);
}

async function loadLive() {
  const box = $("#lvList");
  if (!box) return;
  const [conns, traffic] = await Promise.all([api.call("connections"), api.call("traffic").catch(() => [])]);
  const q = S.connFilter.q.trim().toLowerCase();
  const tmap = new Map(traffic.map((t) => [t.app.toLowerCase(), t]));
  const groups = new Map();
  for (const cn of conns) {
    if (!S.connFilter.listening && (cn.state === "Lauscht" || (cn.protocol === "udp" && !cn.remoteAddr))) continue;
    if (q && ![cn.app, cn.remoteAddr, cn.host, String(cn.remotePort)].some((v) => String(v || "").toLowerCase().includes(q))) continue;
    const k = cn.app.toLowerCase();
    if (!groups.has(k)) groups.set(k, { app: cn.app, list: [], t: tmap.get(k) });
    groups.get(k).list.push(cn);
  }
  // Programme mit Verkehr, aber ohne (gefilterte) Verbindung trotzdem zeigen
  for (const t of traffic) {
    const k = t.app.toLowerCase();
    if (!groups.has(k) && (t.rx + t.tx) > 0 && (!q || k.includes(q))) groups.set(k, { app: t.app, list: [], t });
  }
  const arr = [...groups.values()].sort((a, b) => ((b.t?.rx || 0) + (b.t?.tx || 0)) - ((a.t?.rx || 0) + (a.t?.tx || 0)) || b.list.length - a.list.length);
  $("#lvCount").textContent = `${arr.length} Programme · ${arr.reduce((n, g) => n + g.list.length, 0)} Verbindungen`;
  if (!arr.length) {
    box.innerHTML = `<div class="empty">${icon("live")}Keine passenden Verbindungen</div>`;
    return;
  }
  box.innerHTML = `<div class="table-scroll">${arr.map((g) => {
    const k = g.app.toLowerCase();
    const t = g.t;
    return `<div class="group ${S.openGroups.has(k) ? "open" : ""}" data-k="${esc(k)}">
      <div class="group-head">${icon("chev", "chev")}${appIcon(g.app)}
        <div class="grow"><div class="app-name ellipsis">${progLink(g.app, esc(fileName(g.app)))} <span class="pill">${g.list.length}</span> ${suspicionPill(g.app)} ${listedPill(g.list.find((x) => x.listed)?.listed)}</div><div class="app-path ellipsis">${esc(g.app)}</div></div>
        ${t ? sparkline(t.history) : ""}
        <div class="rate">${t ? `<div class="down">↓ ${fmtBytes(t.rx, true)}</div><div class="up">↑ ${fmtBytes(t.tx, true)}</div>` : `<div class="faint">–</div>`}</div>
        <div class="rate faint" title="Seit Dienststart">${t ? `Σ ${fmtBytes(t.rxTotal + t.txTotal)}` : ""}</div>
        <button class="btn small danger-text" data-block="${esc(g.app)}">${icon("ban")} Blockieren</button>
      </div>
      <div class="group-body">${g.list.map((cn) => `<div class="conn"><span class="ellipsis sel" title="${esc(cn.remoteAddr)}">${esc(cn.host || endpoint(cn.remoteAddr, cn.remotePort) || "–")} ${ccPill(cn.country)} ${listedPill(cn.listed)}</span><span class="mono">${cn.remotePort ? (cn.host ? cn.remotePort : "") : `lokal ${cn.localPort}`}</span><span class="faint">${protoLabel(cn.protocol)} · ${esc(cn.state || "–")}</span><span class="faint mono ellipsis">${esc(endpoint(cn.localAddr, cn.localPort))} · PID ${cn.pid}</span></div>`).join("") || `<div class="faint">Keine offenen Verbindungen – nur Datenverkehr gemessen.</div>`}</div>
    </div>`;
  }).join("")}</div>`;
  $$(".group-head", box).forEach((hd) => (hd.onclick = (e) => {
    if (e.target.closest("button")) return;
    const g = hd.parentElement;
    g.classList.toggle("open");
    g.classList.contains("open") ? S.openGroups.add(g.dataset.k) : S.openGroups.delete(g.dataset.k);
  }));
  $$("[data-block]", box).forEach((b) => (b.onclick = () => openRuleEditor(null, { app: b.dataset.block, action: "block", direction: "out", name: `${fileName(b.dataset.block)} – Blockieren (ausgehend)` })));
}

/** Verdachts-Hinweis je Programm – wird pro Pfad nur einmal beim Dienst erfragt. */
const suspicionCache = new Map();
function suspicionPill(path) {
  if (!/\\/.test(path || "")) return "";
  const key = path.toLowerCase();
  const v = suspicionCache.get(key);
  if (v === undefined) {
    suspicionCache.set(key, null);
    api.call("appInfo", { path }).then((i) => suspicionCache.set(key, i.suspicion || { level: "none" })).catch(() => {});
    return "";
  }
  if (!v || v.level === "none") return "";
  return `<span class="pill ${v.level === "danger" ? "hot" : "warn"}" title="${esc((v.reasons || []).join("\n"))}">${icon("warn")} ${v.level === "danger" ? "Gefahr" : "Verdächtig"}</span>`;
}

// ───────────────────────────── Protokoll ─────────────────────────────

async function pageLog(c) {
  c.innerHTML = `<div class="page-head"><div class="grow"><h1>Protokoll</h1><p>Blockierte Verbindungen, Nachfragen und automatische Freigaben. Wiederholungen werden zusammengefasst.</p></div>
      <button class="btn" id="lgClear">${icon("trash")} Leeren</button></div>
    <div class="toolbar">
      <div class="search">${icon("search")}<input type="search" id="lgQ" placeholder="Programm, Adresse, Host, Port …" value="${esc(S.logFilter.q)}"></div>
      <div class="seg" id="lgDir">${seg([["all", "Alle"], ["out", "Ausgehend"], ["in", "Eingehend"]], S.logFilter.dir)}</div>
      <select id="lgVerdict">${[["all", "Alle Ereignisse"], ["blocked", "Blockiert"], ["prompted", "Nachgefragt"], ["suspiciousBlocked", "Verdacht blockiert"], ["listBlocked", "Schad-Server (Blockliste)"], ["learned", "Gelernt"], ["autoAllowed", "Automatisch erlaubt"]].map(([v, l]) => `<option value="${v}" ${S.logFilter.verdict === v ? "selected" : ""}>${l}</option>`).join("")}</select>
      <span class="grow"></span><span class="faint" id="lgCount"></span>
    </div>
    <div class="table-wrap"><div class="table-scroll"><table>
      <colgroup><col style="width:88px"><col style="width:23%"><col style="width:86px"><col><col style="width:66px"><col style="width:58px"><col style="width:156px"><col style="width:142px"></colgroup>
      <thead><tr><th>Zeit</th><th>Programm</th><th>Richtung</th><th>Gegenstelle</th><th>Port</th><th>Prot.</th><th>Ereignis</th><th></th></tr></thead>
      <tbody id="lgBody"><tr><td colspan="8" class="empty">Lädt …</td></tr></tbody></table></div></div>`;
  $("#lgQ").oninput = (e) => { S.logFilter.q = e.target.value; drawLog(); };
  $$("#lgDir button").forEach((b) => (b.onclick = () => { S.logFilter.dir = b.dataset.v; $$("#lgDir button").forEach((x) => x.classList.toggle("on", x === b)); drawLog(); }));
  $("#lgVerdict").onchange = (e) => { S.logFilter.verdict = e.target.value; drawLog(); };
  $("#lgClear").onclick = async () => {
    if (await confirmBox("Protokoll leeren?", "Alle gespeicherten Einträge werden gelöscht.", "Leeren", true)) {
      await act(() => api.call("clearLog"), "Protokoll geleert");
      loadLog(true);
    }
  };
  S.logData = [];
  S.logSeq = -1;
  await loadLog(true);
  every(3000, () => loadLog(false));
}

function seg(opts, val) {
  return opts.map(([v, l]) => `<button data-v="${v}" class="${v === val ? "on" : ""}">${l}</button>`).join("");
}

async function loadLog(force) {
  if (!$("#lgBody")) return;
  if (!force && S.status && S.status.logSeq === S.logSeq) return;
  S.logData = await api.call("log", { since: 0, limit: 2000 });
  S.logSeq = S.status?.logSeq ?? 0;
  drawLog();
}

const VERDICT = { blocked: ["Blockiert", "hot"], prompted: ["Nachgefragt", "warn"], learned: ["Gelernt", "violet"], autoAllowed: ["Auto-erlaubt", "good"], suspiciousBlocked: ["Verdacht blockiert", "hot"], listBlocked: ["Schad-Server", "hot"] };

function drawLog() {
  const f = S.logFilter;
  const q = f.q.trim().toLowerCase();
  const rows = S.logData.filter((e) => (f.dir === "all" || e.direction === f.dir) && (f.verdict === "all" || e.verdict === f.verdict)
    && (!q || [e.app, e.remoteAddr, e.host, String(e.remotePort), String(e.localPort)].some((v) => String(v || "").toLowerCase().includes(q))));
  $("#lgCount").textContent = `${rows.length.toLocaleString("de-DE")} Einträge`;
  const shown = rows.slice(0, 600);
  $("#lgBody").innerHTML = shown.length ? shown.map((e, i) => {
    const [vl, vc] = VERDICT[e.verdict] || ["", ""];
    return `<tr>
      <td class="mono faint">${fmtTime(e.time)}</td>
      <td><div class="cell-app">${appIcon(e.app)}<div class="ellipsis"><div class="ellipsis">${progLink(e.app, esc(fileName(e.app)))}</div><div class="app-path ellipsis" title="${esc(e.app)}">${esc(e.app)}</div></div></div></td>
      <td>${dirIcon(e.direction)}</td>
      <td class="sel" title="${esc(e.remoteAddr)}${e.listed ? `\nBlockliste: ${esc(e.listed)}` : ""}">${e.host ? `${esc(e.host)} <span class="faint mono">${esc(e.remoteAddr)}</span>` : `<span class="mono">${esc(e.remoteAddr)}</span>`}${e.listed ? ` <span class="faint">· ${esc(e.listed)}</span>` : ""} ${ccPill(e.country)}</td>
      <td class="mono">${e.direction === "in" ? e.localPort : e.remotePort}</td>
      <td class="faint">${protoLabel(e.protocol)}</td>
      <td><span class="pill ${vc}">${vl}</span>${e.count > 1 ? ` <span class="faint">${e.count}×</span>` : ""}</td>
      <td style="text-align:right"><button class="btn small" data-allow="${i}">Erlauben…</button> <button class="btn small icon danger-text" data-blockrow="${i}" title="Blockieren…">${icon("ban")}</button></td></tr>`;
  }).join("") : `<tr><td colspan="8"><div class="empty">${icon("log")}Keine Einträge</div></td></tr>`;
  $$("[data-allow]").forEach((b) => (b.onclick = () => ruleFromEvent(shown[+b.dataset.allow], "allow")));
  $$("[data-blockrow]").forEach((b) => (b.onclick = () => ruleFromEvent(shown[+b.dataset.blockrow], "block")));
}

function ruleFromEvent(e, action) {
  const verb = action === "allow" ? "Erlauben" : "Blockieren";
  openRuleEditor(null, {
    name: `${fileName(e.app)} – ${verb} (${e.direction === "in" ? "eingehend" : "ausgehend"})`,
    app: /\\/.test(e.app) ? e.app : null,
    direction: e.direction,
    action,
    hintTarget: { addr: e.remoteAddr, port: e.direction === "in" ? e.localPort : e.remotePort, protocol: e.protocol },
  });
}

// ───────────────────────────── Regeln ─────────────────────────────

async function pageRules(c) {
  const f = S.ruleFilter;
  c.innerHTML = `<div class="page-head"><div class="grow"><h1>Regeln</h1><p>Alle Regeln der Windows-Firewall – von Torwacht, von anderen Programmen und von Windows selbst.</p></div>
      <button class="btn danger-text" id="rlDelete" disabled>${icon("trash")} Löschen</button>
      <button class="btn primary" id="rlNew">${icon("plus")} Neue Regel</button></div>
    <div class="toolbar">
      <div class="search">${icon("search")}<input type="search" id="rlQ" placeholder="Name, Programm, Port, Adresse …" value="${esc(f.q)}"></div>
      <div class="seg" id="rlOwner" title="Von wem stammt die Regel?">${seg([["mine", "Ohne Windows"], ["torwacht", "Torwacht"], ["other", "Andere"], ["system", "Windows"], ["all", "Alle"]], f.owner)}</div>
      <div class="seg" id="rlDir">${seg([["all", "Beide Richtungen"], ["out", "Ausgehend"], ["in", "Eingehend"]], f.dir)}</div>
      <div class="seg allow-block" id="rlAction">${seg([["all", "Erlauben + Blockieren"], ["allow", "Erlauben"], ["block", "Blockieren"]], f.action)}</div>
    </div>
    <div class="toolbar" style="margin-top:-4px">
      <label class="row muted" style="font-size:13px"><span class="switch"><input type="checkbox" id="rlGroup" ${f.group ? "checked" : ""}><span class="track"></span></span> Nach Programm gruppieren</label>
      <label class="row muted" style="font-size:13px"><span class="switch"><input type="checkbox" id="rlDis" ${f.showDisabled ? "checked" : ""}><span class="track"></span></span> Ausgeschaltete Regeln zeigen</label>
      <span class="grow"></span><span class="faint" id="rlCount"></span>
    </div>
    <div class="table-wrap"><div class="table-scroll"><table>
      <colgroup><col style="width:40px"><col style="width:64px"><col style="width:27%"><col style="width:20%"><col style="width:90px"><col style="width:104px"><col><col style="width:110px"></colgroup>
      <thead><tr><th><input type="checkbox" class="check" id="rlAll"></th><th>An</th><th>Name</th><th id="rlProgHead">Programm</th><th>Richtung</th><th>Aktion</th><th>Gilt für</th><th>Herkunft</th></tr></thead>
      <tbody id="rlBody"><tr><td colspan="8" class="empty">Lädt …</td></tr></tbody></table></div><div class="count-note" id="rlNote" style="display:none"></div></div>`;
  $("#rlQ").oninput = (e) => { f.q = e.target.value; drawRules(); };
  // Filter bleiben über Neustarts erhalten (die Suche nicht)
  const keep = () => localStorage.setItem("tw-rulefilter", JSON.stringify({ ...f, q: "" }));
  const segBind = (id, key) => $$(`#${id} button`).forEach((b) => (b.onclick = () => { f[key] = b.dataset.v; $$(`#${id} button`).forEach((x) => x.classList.toggle("on", x === b)); keep(); drawRules(); }));
  segBind("rlOwner", "owner");
  segBind("rlDir", "dir");
  segBind("rlAction", "action");
  $("#rlDis").onchange = (e) => { f.showDisabled = e.target.checked; keep(); drawRules(); };
  $("#rlGroup").onchange = (e) => { f.group = e.target.checked; keep(); drawRules(); };
  $("#rlNew").onclick = () => openRuleEditor(null, {});
  $("#rlDelete").onclick = deleteSelected;
  $("#rlAll").onchange = (e) => { S.visibleRules.forEach((r) => (e.target.checked ? S.selected.add(r.id) : S.selected.delete(r.id))); drawRules(); };
  await loadRules();
}

async function loadRules() {
  S.rules = await api.call("rules");
  drawRules();
}

/** Regeln der Blocklisten (und die Download-Freigabe des Dienstes) verwaltet Torwacht selbst. */
function isBlocklistRule(r) {
  return r.owner === "torwacht" && r.twId != null && r.twId >= 999999999;
}

function ruleTarget(r) {
  if (isBlocklistRule(r) && r.action === "block") return `${(r.remoteAddresses || "").split(",").filter(Boolean).length.toLocaleString("de-DE")} Adressbereiche aus den Blocklisten`;
  const parts = [protoLabel(r.protocol)];
  if (r.localPorts && r.localPorts !== "*") parts.push(`lokal ${r.localPorts}`);
  if (r.remotePorts && r.remotePorts !== "*") parts.push(`Port ${r.remotePorts}`);
  if (r.remoteAddresses && r.remoteAddresses !== "*") parts.push(r.remoteAddresses.length > 40 ? r.remoteAddresses.slice(0, 40) + "…" : r.remoteAddresses);
  if (r.service) parts.push(`Dienst ${r.service}`);
  return parts.join(" · ");
}

function drawRules() {
  const f = S.ruleFilter;
  const q = f.q.trim().toLowerCase();
  const ownerOk = (r) => f.owner === "all" || (f.owner === "mine" ? r.owner !== "system" : r.owner === f.owner);
  const all = (S.rules || []).filter((r) => ownerOk(r) && (f.dir === "all" || r.direction === f.dir) && (f.action === "all" || r.action === f.action) && (f.showDisabled || r.enabled)
    && (!q || [r.display, r.app, r.service, r.groupDisplay, r.remotePorts, r.localPorts, r.remoteAddresses, r.description].some((v) => String(v || "").toLowerCase().includes(q))));
  // Gruppe: Programm (Pfad), sonst Store-App, Dienst oder „alle Programme“
  const groupKey = (r) => (r.app ? "1" + normPath(r.app) : r.package ? "2" + r.package : r.service ? "3" + r.service.toLowerCase() : "4");
  const groupLabel = (r) => (r.app ? fileName(r.app) : r.package ? "Store-App" : r.service ? `Dienst ${r.service}` : "Alle Programme");
  if (f.group) {
    all.sort((a, b) => groupLabel(a).localeCompare(groupLabel(b), "de") || groupKey(a).localeCompare(groupKey(b)) || (a.display || "").localeCompare(b.display || "", "de"));
  } else {
    all.sort((a, b) => (a.owner === "torwacht" ? 0 : 1) - (b.owner === "torwacht" ? 0 : 1) || (a.display || "").localeCompare(b.display || "", "de"));
  }
  const shown = all.slice(0, 400);
  S.visibleRules = shown;
  const groups = new Set(all.map(groupKey)).size;
  $("#rlCount").textContent = `${all.length.toLocaleString("de-DE")} von ${(S.rules || []).length.toLocaleString("de-DE")} Regeln${f.group ? ` · ${groups.toLocaleString("de-DE")} Programme` : ""}`;
  $("#rlNote").style.display = all.length > shown.length ? "" : "none";
  $("#rlNote").textContent = `Die ersten ${shown.length} werden angezeigt – mit der Suche eingrenzen.`;
  const own = { torwacht: ["Torwacht", "violet"], system: ["Windows", ""], other: ["Andere", "info"] };
  const counts = new Map();
  all.forEach((r) => counts.set(groupKey(r), (counts.get(groupKey(r)) || 0) + 1));
  let lastGroup = null;
  let icons = 0;
  $("#rlBody").innerHTML = shown.length ? shown.map((r, i) => {
    let head = "";
    if (f.group && groupKey(r) !== lastGroup) {
      lastGroup = groupKey(r);
      const n = counts.get(lastGroup);
      head = `<tr class="grp-row"><td colspan="8"><div class="cell-app">${r.app && icons++ < 80 ? appIcon(r.app) : `<span class="app-icon">${icon(r.app ? "app" : "globe")}</span>`}
        <div class="grow ellipsis"><b>${r.app ? progLink(r.app, esc(groupLabel(r))) : esc(groupLabel(r))}</b> <span class="faint">· ${n} Regel${n === 1 ? "" : "n"}</span>${r.app ? ` <span class="app-path" title="${esc(r.app)}">${esc(r.app)}</span>` : ""}</div>
        ${r.app && /\\/.test(r.app) ? `<a class="prog-link small" data-prog="${esc(r.app)}">Details ${icon("chev")}</a>` : ""}</div></td></tr>`;
    }
    return `${head}<tr class="clickable ${r.enabled ? "" : "off"}" data-i="${i}">
      <td class="keep"><input type="checkbox" class="check" data-sel="${i}" ${S.selected.has(r.id) ? "checked" : ""}></td>
      <td class="keep"><label class="switch" data-sw="${i}"><input type="checkbox" ${r.enabled ? "checked" : ""}><span class="track"></span></label></td>
      <td><div class="clamp2" title="${esc(r.display)}">${esc(r.display)}</div>${r.groupDisplay && r.owner !== "torwacht" ? `<div class="app-path ellipsis">${esc(r.groupDisplay)}</div>` : ""}${r.expires != null ? `<div class="app-path">${icon("clock")} ${r.expires === 0 ? "bis zum Neustart" : fmtRelative(r.expires)}</div>` : ""}</td>
      <td>${f.group ? `<span class="faint">${r.service ? esc(r.service) : "–"}</span>` : r.app ? `<div class="cell-app">${icons++ < 120 ? appIcon(r.app) : `<span class="app-icon">${icon("app")}</span>`}<div class="ellipsis" title="${esc(r.app)}">${progLink(r.app, esc(fileName(r.app)))}</div></div>` : `<span class="faint">${r.package ? "Store-App" : "Alle Programme"}</span>`}</td>
      <td>${dirIcon(r.direction)}</td>
      <td><span class="pill ${r.action === "allow" ? "good" : "hot"}">${r.action === "allow" ? "Erlauben" : "Blockieren"}</span></td>
      <td class="faint ellipsis" title="${esc(ruleTarget(r))}">${esc(ruleTarget(r))}</td>
      <td><span class="pill ${isBlocklistRule(r) ? "hot" : own[r.owner][1]}">${isBlocklistRule(r) ? "Blockliste" : own[r.owner][0]}</span></td></tr>`;
  }).join("")
    : `<tr><td colspan="8"><div class="empty">${icon("rules")}Keine passenden Regeln${f.owner !== "all" ? " – „Alle“ zeigt auch Windows-Regeln" : ""}</div></td></tr>`;
  const head = $("#rlProgHead");
  if (head) head.textContent = f.group ? "Dienst" : "Programm";
  $$("#rlBody tr[data-i]").forEach((tr) => (tr.onclick = (e) => {
    if (e.target.closest("input, label")) return;
    const r = shown[+tr.dataset.i];
    if (isBlocklistRule(r)) {
      toast("Verwaltet Torwacht selbst", "Diese Regel gehört zu den Blocklisten – ein- und ausschalten lassen sie sich unter Einstellungen → Blocklisten.");
      return;
    }
    openRuleEditor(r);
  }));
  $$("#rlBody [data-sel]").forEach((cb) => (cb.onchange = () => { const r = shown[+cb.dataset.sel]; cb.checked ? S.selected.add(r.id) : S.selected.delete(r.id); updateDeleteBtn(); }));
  $$("#rlBody [data-sw] input").forEach((sw) => (sw.onchange = async () => {
    const r = shown[+sw.closest("[data-sw]").dataset.sw];
    try {
      await act(() => api.call("setRuleEnabled", { id: r.id, enabled: sw.checked }));
      r.enabled = sw.checked;
      sw.closest("tr").classList.toggle("off", !r.enabled);
    } catch { sw.checked = !sw.checked; }
  }));
  updateDeleteBtn();
}

function updateDeleteBtn() {
  const b = $("#rlDelete");
  if (!b) return;
  b.disabled = S.selected.size === 0;
  b.innerHTML = `${icon("trash")} Löschen${S.selected.size ? ` (${S.selected.size})` : ""}`;
}

async function deleteSelected() {
  const ids = [...S.selected];
  const sys = (S.rules || []).filter((r) => S.selected.has(r.id) && r.owner === "system").length;
  const text = `${ids.length} Regel(n) werden aus der Windows-Firewall entfernt.${sys ? `\n\nAchtung: ${sys} davon gehören zu Windows selbst.` : ""}\nVorher wird automatisch ein Schnappschuss angelegt.`;
  if (!(await confirmBox("Regeln löschen?", text, "Löschen", true))) return;
  const n = await act(() => api.call("deleteRules", { ids }));
  toast(`${n} Regel(n) gelöscht`, "", "good");
  S.selected.clear();
  loadRules();
}

/** Regel anlegen oder bearbeiten. `pre` = Vorbelegung für neue Regeln. */
function openRuleEditor(rule, pre = {}) {
  const r = rule || { name: "", description: "", app: null, service: null, direction: "out", action: "allow", enabled: true, protocol: "any", localPorts: "", remotePorts: "", remoteAddresses: "", profiles: 2147483647, ...pre };
  const isNew = !rule;
  const prof = r.profiles >= 2147483647 || r.profiles === 0 ? 7 : r.profiles;
  const proto = typeof r.protocol === "object" ? "any" : r.protocol;
  const body = h(`<div class="stack" style="gap:14px">
    ${rule && rule.owner === "system" ? `<div class="banner" style="margin:0">${icon("warn", "lead")}<div class="grow"><b>Windows-Regel</b><span>Änderungen an Windows-eigenen Regeln können Funktionen wie Netzwerkfreigaben beeinträchtigen.</span></div></div>` : ""}
    <label class="field">Name<input type="text" id="reName" value="${esc(r.display || r.name)}"></label>
    <label class="field">Programm<div class="row"><input type="text" id="reApp" class="grow" placeholder="Leer = alle Programme" value="${esc(r.app || "")}"><button class="btn" id="rePick">Durchsuchen</button></div></label>
    <label class="field">Dienst <span class="hint">nur bei svchost-Diensten, z. B. wuauserv</span><input type="text" id="reSvc" value="${esc(r.service || "")}"></label>
    <div class="grid cols-2">
      <label class="field">Richtung<div class="seg" id="reDir">${seg([["out", "Ausgehend"], ["in", "Eingehend"]], r.direction)}</div></label>
      <label class="field">Aktion<div class="seg allow-block" id="reAct">${seg([["allow", "Erlauben"], ["block", "Blockieren"]], r.action)}</div></label>
    </div>
    <div class="grid cols-2">
      <label class="field">Protokoll<select id="reProto">${[["any", "Alle"], ["tcp", "TCP"], ["udp", "UDP"], ["icmp4", "ICMPv4"], ["icmp6", "ICMPv6"]].map(([v, l]) => `<option value="${v}" ${proto === v ? "selected" : ""}>${l}</option>`).join("")}</select></label>
      <label class="field">Profile<div class="row" style="height:34px;gap:14px;color:var(--text)">${[[1, "Domäne"], [2, "Privat"], [4, "Öffentlich"]].map(([b, l]) => `<label class="row" style="gap:6px;font-weight:400"><input type="checkbox" class="check" data-prof="${b}" ${prof & b ? "checked" : ""}>${l}</label>`).join("")}</div></label>
    </div>
    <div class="grid cols-2" id="rePorts">
      <label class="field">Ziel-Ports <span class="hint">z. B. 80,443 oder 1000-2000</span><input type="text" id="reRP" value="${esc(r.remotePorts === "*" ? "" : r.remotePorts)}"></label>
      <label class="field">Lokale Ports<input type="text" id="reLP" value="${esc(r.localPorts === "*" ? "" : r.localPorts)}"></label>
    </div>
    <label class="field">Gegenstellen <span class="hint">Adressen, Bereiche oder Subnetze, kommagetrennt – leer = alle</span><input type="text" id="reRA" value="${esc(r.remoteAddresses === "*" ? "" : r.remoteAddresses)}"></label>
    ${pre.hintTarget ? `<button class="btn small" id="reOnlyTarget" style="align-self:flex-start">${icon("globe")} Nur ${esc(endpoint(pre.hintTarget.addr, pre.hintTarget.port))} eintragen</button>` : ""}
    ${isNew ? `<label class="field">Gültigkeit<select id="reMin"><option value="">Dauerhaft</option><option value="5">5 Minuten</option><option value="60">1 Stunde</option><option value="480">8 Stunden</option><option value="0">Bis zum Neustart</option></select></label>` : ""}
    <div class="setting" style="padding:4px 0;border:0"><div class="grow"><b>Aktiv</b></div><label class="switch"><input type="checkbox" id="reOn" ${r.enabled ? "checked" : ""}><span class="track"></span></label></div>
    ${rule ? `<div class="hint sel">Herkunft: ${esc({ torwacht: "Torwacht", system: "Windows", other: "anderes Programm / von Hand" }[rule.owner])}${rule.groupDisplay ? ` · Gruppe: ${esc(rule.groupDisplay)}` : ""}${rule.description ? `<br>${esc(rule.description)}` : ""}</div>` : ""}
  </div>`);
  const segPick = (id) => $$(`#${id} button`, body).forEach((b) => (b.onclick = (e) => { e.preventDefault(); $$(`#${id} button`, body).forEach((x) => x.classList.toggle("on", x === b)); }));
  segPick("reDir");
  segPick("reAct");
  const portsVis = () => ($("#rePorts", body).style.opacity = ["tcp", "udp"].includes($("#reProto", body).value) ? "1" : ".4");
  $("#reProto", body).onchange = portsVis;
  portsVis();
  $("#rePick", body).onclick = async (e) => { e.preventDefault(); const p = await api.invoke("pick_program"); if (p) $("#reApp", body).value = p; };
  $("#reOnlyTarget", body)?.addEventListener("click", (e) => {
    e.preventDefault();
    const t = pre.hintTarget;
    $("#reRA", body).value = t.addr;
    if (t.protocol === "tcp" || t.protocol === "udp") {
      $("#reProto", body).value = t.protocol;
      $(pre.direction === "in" ? "#reLP" : "#reRP", body).value = t.port;
    }
    portsVis();
  });
  const save = h(`<button class="btn primary">${icon("check")} ${isNew ? "Anlegen" : "Speichern"}</button>`);
  const cancel = h(`<button class="btn ghost">Abbrechen</button>`);
  const foot = [cancel, save];
  if (rule) foot.unshift(h(`<button class="btn danger-text" style="margin-right:auto">${icon("trash")} Löschen</button>`));
  cancel.onclick = closeDrawer;
  if (rule) foot[0].onclick = async () => {
    if (!(await confirmBox("Regel löschen?", `„${rule.display}“ wird aus der Windows-Firewall entfernt.`, "Löschen", true))) return;
    await act(() => api.call("deleteRules", { ids: [rule.id] }), "Regel gelöscht");
    closeDrawer();
    rulesChanged();
  };
  save.onclick = async () => {
    let profiles = 0;
    $$("[data-prof]", body).forEach((c) => c.checked && (profiles |= +c.dataset.prof));
    const min = $("#reMin", body)?.value;
    const nr = {
      name: $("#reName", body).value.trim() || "Torwacht-Regel",
      description: rule?.description?.replace(/\s*\[torwacht:\d+\]\s*$/, "") || "",
      app: $("#reApp", body).value.trim() || null,
      service: $("#reSvc", body).value.trim() || null,
      direction: $("#reDir .on", body).dataset.v,
      action: $("#reAct .on", body).dataset.v,
      enabled: $("#reOn", body).checked,
      protocol: $("#reProto", body).value,
      localPorts: $("#reLP", body).value.trim(),
      remotePorts: $("#reRP", body).value.trim(),
      remoteAddresses: $("#reRA", body).value.trim(),
      profiles: profiles === 7 || profiles === 0 ? 2147483647 : profiles,
      minutes: min === undefined || min === "" ? null : +min,
    };
    // Bei bearbeiteten Fremdregeln den Originalnamen behalten, wenn er nicht verändert wurde
    if (rule && rule.name.startsWith("@") && nr.name === rule.display) nr.name = rule.name;
    save.disabled = true;
    try {
      await act(() => (rule ? api.call("updateRule", { id: rule.id, rule: nr }) : api.call("addRule", { rule: nr })), rule ? "Regel gespeichert" : "Regel angelegt");
      closeDrawer();
      rulesChanged();
    } catch {
      save.disabled = false;
    }
  };
  openDrawer(isNew ? "Neue Regel" : "Regel bearbeiten", body, foot);
  setTimeout(() => $("#reName", body).focus(), 250);
}

// ───────────────────────────── Auswertung ─────────────────────────────

/** Tagesnummer (Ortszeit, vom Dienst) → Datum. */
function dayDate(day, opts) {
  return new Date(day * 86400000).toLocaleDateString("de-DE", { timeZone: "UTC", ...opts });
}

function deltaText(now, prev) {
  if (!prev) return "";
  const p = Math.round(((now - prev) / prev) * 100);
  if (Math.abs(p) < 5) return `<span class="delta">wie zuvor</span>`;
  return `<span class="delta">${p > 0 ? "+" : "−"}${Math.abs(p)} % zur Vorperiode</span>`;
}

async function pageReport(c) {
  S.reportRange = S.reportRange || "7";
  c.innerHTML = `<div class="page-head"><div class="grow"><h1>Auswertung</h1><p>Was deine Programme im Netz getan haben – und was Torwacht dabei aufgefallen ist.</p></div>
      <div class="seg" id="rpRange">${seg([["7", "Letzte 7 Tage"], ["prev", "Woche davor"], ["30", "30 Tage"]], S.reportRange)}</div></div>
    <div id="rpBody"><div class="empty">Lädt …</div></div>`;
  $$("#rpRange button").forEach((b) => (b.onclick = () => { S.reportRange = b.dataset.v; $$("#rpRange button").forEach((x) => x.classList.toggle("on", x === b)); loadReport(); }));
  S.geo = await api.call("geoStatus").catch(() => null);
  await loadReport();
  every(60000, loadReport);
}

async function loadReport() {
  const box = $("#rpBody");
  if (!box) return;
  const range = S.reportRange;
  const [days, offset] = range === "30" ? [30, 0] : range === "prev" ? [7, 7] : [7, 0];
  let r;
  try { r = await api.call("report", { days, offset }); } catch (e) { box.innerHTML = `<div class="banner hot">${icon("warn", "lead")}<div class="grow"><b>Auswertung nicht verfügbar</b><span>${esc(errText(e))}</span></div></div>`; return; }
  if (!$("#rpBody") || S.reportRange !== range) return;
  const t = r.totals;
  const p = r.previous;
  const span = `${dayDate(r.from, { day: "2-digit", month: "2-digit" })} – ${dayDate(r.to, { day: "2-digit", month: "2-digit", year: "numeric" })}`;
  const partial = r.recordedSince != null && r.recordedSince > r.from;
  const warn = r.findings.filter((f) => f.level === "warn" && !f.dismissed);
  const rest = r.findings.filter((f) => !(f.level === "warn" && !f.dismissed));
  const maxDay = Math.max(1, ...r.days.map((d) => d.rx + d.tx));
  const maxApp = Math.max(1, ...r.apps.map((a) => a.rx + a.tx));
  const maxCc = Math.max(1, ...r.countries.map((x) => x.rx + x.tx));
  const maxBlocked = Math.max(1, ...r.blockedApps.map((a) => a.blocked));
  const bytesBoth = (rx, tx) => `↓ ${fmtBytes(rx)} · ↑ ${fmtBytes(tx)}`;
  box.innerHTML = `
    ${partial ? `<div class="banner info">${icon("info", "lead")}<div class="grow"><b>Aufzeichnung läuft seit ${dayDate(r.recordedSince, { day: "2-digit", month: "long" })}</b><span>Für die Tage davor gibt es noch keine Daten – deshalb gilt in dieser ersten Zeit fast alles als „neu online“.</span></div></div>` : ""}
    <div class="card" style="margin-bottom:16px"><h2>Auffälligkeiten<span class="grow"></span><span class="faint" style="text-transform:none;letter-spacing:0;font-weight:500">${span}</span></h2>
      <div id="rpFindings">${warn.length ? warn.map(findingHtml).join("") : `<div class="row muted" style="padding:6px 0">${icon("check")} Keine auffälligen Uploads oder verdächtigen regelmäßigen Verbindungen.</div>`}</div>
      ${rest.length ? `<details style="margin-top:8px"><summary class="muted" style="cursor:pointer;font-size:13px">${rest.length} weitere Hinweise (signierte Programme, erledigt)</summary><div>${rest.map(findingHtml).join("")}</div></details>` : ""}
    </div>
    <div class="grid cols-4">
      <div class="card kpi"><div class="k-label">${icon("download")} Datenverkehr</div><div class="k-value">${fmtBytes(t.rx + t.tx)}</div><div class="k-sub">${bytesBoth(t.rx, t.tx)}${deltaText(t.rx + t.tx, p.rx + p.tx)}</div></div>
      <div class="card kpi clickable" data-go="log"><div class="k-label">${icon("ban")} Blockiert</div><div class="k-value">${t.blocked.toLocaleString("de-DE")}</div><div class="k-sub">Verbindungsversuche${deltaText(t.blocked, p.blocked)}</div></div>
      <div class="card kpi"><div class="k-label">${icon("warn")} Schad-Server</div><div class="k-value">${t.listed.toLocaleString("de-DE")}</div><div class="k-sub">${t.listed ? "Versuche zu Adressen auf Blocklisten" : "keine Treffer"}</div></div>
      <div class="card kpi"><div class="k-label">${icon("app")} Neu online</div><div class="k-value">${r.newApps.length}</div><div class="k-sub">Programme zum ersten Mal im Netz</div></div>
    </div>
    <div class="card" style="margin-top:16px"><h2>Datenverkehr je Tag</h2>
      <div class="bars">${r.days.map((d) => {
        const v = d.rx + d.tx;
        const h = v ? Math.max(2, Math.round((v / maxDay) * 120)) : 2;
        const label = r.days.length > 10 ? dayDate(d.day, { day: "2-digit" }) : dayDate(d.day, { weekday: "short", day: "2-digit" });
        return `<div class="bar-col" title="${esc(dayDate(d.day, { weekday: "long", day: "2-digit", month: "long" }))}\nEmpfangen: ${fmtBytes(d.rx)}\nGesendet: ${fmtBytes(d.tx)}\nBlockiert: ${d.blocked.toLocaleString("de-DE")}"><div class="bar ${v ? "" : "empty"}" style="height:${h}px"></div><span class="bar-lbl">${label}</span></div>`;
      }).join("")}</div>
      <div class="hint" style="margin-top:6px">Empfangen und gesendet zusammen; Zeiger auf einen Balken zeigt die Aufteilung.</div>
    </div>
    <div class="grid cols-2" style="margin-top:16px;align-items:start">
      <div class="card"><h2>Programme nach Datenmenge</h2>${r.apps.length ? r.apps.slice(0, 10).map((a) => `<div class="rank">
          <div class="cell-app" style="min-width:0">${appIcon(a.path)}<div class="ellipsis">${progLink(a.path, esc(fileName(a.path)))} <span class="faint" style="font-size:12px">· an ${a.days} Tag${a.days === 1 ? "" : "en"}</span></div></div>
          <div class="val">${fmtBytes(a.rx + a.tx)}</div>
          <div class="meter" title="${esc(bytesBoth(a.rx, a.tx))}"><i style="width:${((a.rx + a.tx) / maxApp) * 100}%"></i></div></div>`).join("") : `<div class="empty">${icon("chart")}Noch keine Daten</div>`}</div>
      <div class="card"><h2>Länder</h2>${r.countries.length ? r.countries.slice(0, 10).map((x) => `<div class="rank" title="Programme: ${esc(x.apps.join(", "))}">
          <div class="ellipsis">${ccPill(x.cc)} ${esc(countryName(x.cc))} <span class="faint" style="font-size:12px">· ${x.conns.toLocaleString("de-DE")} Verbindungen · ${x.apps.length} Programm${x.apps.length === 1 ? "" : "e"}</span></div>
          <div class="val">${fmtBytes(x.rx + x.tx)}</div>
          <div class="meter"><i style="width:${((x.rx + x.tx) / maxCc) * 100}%"></i></div></div>`).join("")
        : `<div class="empty">${icon("globe")}${S.geo?.entries ? "Noch keine Daten" : "Länder-Datenbank noch nicht geladen – siehe Einstellungen"}</div>`}</div>
    </div>
    <div class="grid cols-2" style="margin-top:16px;align-items:start">
      <div class="card"><h2>Neu online</h2>${r.newApps.length ? r.newApps.slice(0, 12).map((a) => `<div class="list-item">${appIcon(a.path)}<div class="grow" style="min-width:0"><div class="app-name ellipsis">${progLink(a.path, esc(fileName(a.path)))} ${suspicionPill(a.path)}</div><div class="app-path ellipsis">${esc(a.path)}</div></div><div class="faint" style="font-size:12.5px;text-align:right;white-space:nowrap">${dayDate(a.first, { weekday: "short", day: "2-digit", month: "2-digit" })}<br>${fmtBytes(a.rx + a.tx)}</div></div>`).join("")
        + (r.newApps.length > 12 ? `<div class="hint">… und ${r.newApps.length - 12} weitere</div>` : "") : `<div class="empty">${icon("check")}Keine neuen Programme</div>`}</div>
      <div class="card"><h2>Am häufigsten blockiert</h2>${r.blockedApps.length ? r.blockedApps.slice(0, 8).map((a) => `<div class="rank">
          <div class="cell-app" style="min-width:0">${appIcon(a.path)}<div class="ellipsis">${progLink(a.path, esc(fileName(a.path)))}</div></div>
          <div class="val">${a.blocked.toLocaleString("de-DE")}×</div>
          <div class="meter"><i style="width:${(a.blocked / maxBlocked) * 100}%;background:var(--text-3)"></i></div></div>`).join("") : `<div class="empty">${icon("shield")}Nichts blockiert</div>`}</div>
    </div>
    <div class="hint" style="margin-top:14px">Erfasst werden Datenmengen je Programm und Land, neue Verbindungen und Sperren – keine Inhalte. Gespeichert werden die letzten 62 Tage. Länderdaten: <span class="sel">IP Geolocation by DB-IP (db-ip.com), CC BY 4.0</span>.</div>`;
  $$("#rpBody [data-go]").forEach((x) => (x.onclick = () => go(x.dataset.go)));
  bindFindings(box, loadReport);
}

function findingHtml(f) {
  const k = f.kind || {};
  const done = f.dismissed;
  return `<div class="finding ${done ? "done" : ""}" data-fid="${f.id}" data-app="${esc(f.app)}">
    <span class="state-icon ${f.level === "warn" && !done ? "warn" : ""}">${icon(k.kind === "upload" ? "upload" : "pulse")}</span>
    <div class="grow" style="min-width:0"><b>${esc(f.title)}</b> <span class="faint" style="font-size:12px">· ${fmtTime(f.time)}</span>
      <div class="muted" style="font-size:13px;margin-top:2px">${esc(f.text)}</div>
      ${k.kind === "beacon" ? `<div class="app-path" style="margin-top:3px">${esc(k.host || k.remote)}:${k.port} ${ccPill(k.country)}</div>` : ""}
      <div class="acts">
        ${/\\/.test(f.app) ? `<button class="btn small" data-prog="${esc(f.app)}">${icon("app")} Programm ansehen</button>` : ""}
        ${done ? "" : `<button class="btn small" data-fdone>${icon("check")} Erledigt</button><button class="btn small ghost" data-fignore title="Für dieses Programm keine Verhaltens-Warnungen mehr">Nicht mehr melden</button>`}
      </div></div></div>`;
}

function bindFindings(root, reload) {
  $$("[data-fdone]", root).forEach((b) => (b.onclick = async () => {
    await act(() => api.call("dismissFinding", { id: +b.closest("[data-fid]").dataset.fid }));
    pollStatus();
    reload();
  }));
  $$("[data-fignore]", root).forEach((b) => (b.onclick = async () => {
    const app = b.closest("[data-fid]").dataset.app;
    if (!(await confirmBox("Nicht mehr melden?", `Für ${fileName(app)} kommen keine Verhaltens-Warnungen mehr. Rückgängig machen kannst du das in den Einstellungen.`, "Nicht mehr melden"))) return;
    await act(() => api.call("ignoreBehavior", { app }), "Wird nicht mehr gemeldet");
    pollStatus();
    reload();
  }));
}

// ───────────────────────────── Programm-Ansicht ─────────────────────────────

function openProgram(path) {
  if (!path) return;
  go("program:" + encodeURIComponent(path));
}

/** Programmname als Link zur Programm-Ansicht (nur für echte Pfade). */
function progLink(path, inner) {
  if (!/\\/.test(path || "")) return inner;
  return `<a class="prog-link" data-prog="${esc(path)}" title="Alles zu diesem Programm">${inner}</a>`;
}

/** Nach Änderungen an Regeln: die Seite neu laden, die gerade Regeln zeigt. */
function rulesChanged() {
  if (S.page === "rules") loadRules();
  if (S.page === "program") loadProgram(true);
}

/** Pfad vergleichbar machen (Groß/Klein, Umgebungsvariablen in Regeln). */
function normPath(p) {
  return String(p || "").toLowerCase()
    .replace(/^%systemroot%|^%windir%/, "c:\\windows")
    .replace(/^%programfiles\(x86\)%/, "c:\\program files (x86)")
    .replace(/^%programfiles%/, "c:\\program files")
    .replace(/^%systemdrive%/, "c:")
    .replace(/^\\\\\?\\/, "");
}

/** Regel gilt für das ganze Programm (keine Einschränkung auf Ports, Ziele oder Dienste)? */
function wholeProgram(r) {
  const none = (v) => !v || v === "*";
  return !r.service && none(r.remoteAddresses) && none(r.remotePorts) && none(r.localPorts) && (r.protocol === "any" || r.protocol == null);
}

/** Was gilt gerade für ausgehende Verbindungen dieses Programms? */
function programVerdict(rules, mode) {
  const out = rules.filter((r) => r.enabled && r.direction === "out");
  const whole = out.filter(wholeProgram);
  if (mode === "lockdown") return { kind: "hot", icon: "lockdown", title: "Gesperrt (Not-Aus)", text: "Im Modus „Alles blockieren“ ist jeder Verkehr gesperrt – unabhängig von den Regeln." };
  const block = whole.find((r) => r.action === "block");
  if (block) return { kind: "hot", icon: "ban", title: "Blockiert", text: `Die Regel „${block.display}“ sperrt alle ausgehenden Verbindungen. Block-Regeln gewinnen gegen Erlauben-Regeln.` };
  const allow = whole.find((r) => r.action === "allow");
  if (allow) return { kind: "good", icon: "check", title: "Darf ins Netz", text: `Erlaubt durch „${allow.display}“.` };
  if (out.length) return { kind: "info", icon: "rules", title: "Teilweise geregelt", text: "Es gibt Regeln nur für bestimmte Ports, Ziele oder Dienste. Alles andere folgt dem Modus." };
  if (mode === "ask") return { kind: "warn", icon: "ask", title: "Noch nicht entschieden", text: "Keine Regel – Torwacht fragt beim nächsten Verbindungsversuch nach. Bis dahin ist das Programm blockiert." };
  if (mode === "off") return { kind: "info", icon: "off", title: "Darf ins Netz", text: "Keine Regel – Torwacht ist ausgeschaltet, ausgehend ist alles erlaubt." };
  return { kind: "info", icon: "allowMost", title: "Darf ins Netz", text: `Keine Regel – im Modus „${MODE_INFO[mode]?.label || mode}“ ist ausgehend alles erlaubt.` };
}

async function pageProgram(c) {
  const path = S.program;
  if (!path) return go("live");
  const back = S.prevPage && S.prevPage !== "program" ? S.prevPage : "live";
  const backLabel = PAGES.find((p) => p.id === back)?.label || (back === "settings" ? "Einstellungen" : "Zurück");
  c.innerHTML = `
    <button class="btn ghost small" id="pgBack" style="margin:-6px 0 10px -8px" title="Alt+←">‹ ${esc(backLabel)}</button>
    <div class="page-head" style="align-items:center">
      ${appIcon(path, "big")}
      <div class="grow" style="min-width:0"><h1 class="ellipsis" id="pgTitle">${esc(fileName(path))}</h1><p class="ellipsis sel" title="${esc(path)}">${esc(path)}</p><div class="row wrap" id="pgBadges" style="margin-top:8px;gap:8px"></div></div>
      <div class="row" style="flex-shrink:0">
        ${/\\/.test(path) ? `<button class="btn" id="pgReveal">${icon("app")} Im Explorer</button><button class="btn" id="pgScan">${icon("shield")} Mit Defender prüfen</button>` : ""}
      </div>
    </div>
    <div id="pgScanOut" class="hint" style="margin:-8px 0 12px;font-size:13px;white-space:pre-line"></div>
    <div id="pgSus"></div>
    <div class="card" id="pgState" style="margin-bottom:16px"><div class="empty">Lädt …</div></div>
    <div class="grid cols-2" style="align-items:start">
      <div class="card"><h2>Verbindungen<span class="grow"></span><span id="pgRate" class="faint" style="text-transform:none;letter-spacing:0;font-weight:500"></span></h2><div id="pgConns"><div class="empty">Lädt …</div></div></div>
      <div class="card"><h2>Regeln<span class="grow"></span><button class="btn small" id="pgNewRule">${icon("plus")} Regel</button></h2><div id="pgRules"><div class="empty">Lädt …</div></div></div>
    </div>
    <div class="card" style="margin-top:16px"><h2>Protokoll<span class="grow"></span><button class="btn ghost small" id="pgAllLog">Im Protokoll zeigen ${icon("chev")}</button></h2><div id="pgLog"><div class="empty">Lädt …</div></div></div>`;
  $("#pgBack").onclick = () => go(back);
  $("#pgReveal")?.addEventListener("click", () => api.invoke("reveal", { path }).catch((e) => toast("Explorer", errText(e), "bad")));
  $("#pgScan")?.addEventListener("click", async () => {
    const b = $("#pgScan");
    b.disabled = true;
    b.innerHTML = `${icon("clock")} Prüft …`;
    try {
      const r = await api.call("defenderScan", { path });
      $("#pgScanOut").style.color = r.threat ? "var(--hot)" : r.clean ? "var(--good)" : "var(--warn)";
      $("#pgScanOut").textContent = r.message;
      b.innerHTML = `${icon(r.threat ? "warn" : r.clean ? "check" : "info")} ${r.threat ? "Bedrohung gefunden" : r.clean ? "Sauber" : "Nicht geprüft"}`;
    } catch (e) {
      toast("Defender", errText(e), "bad");
      b.innerHTML = `${icon("shield")} Mit Defender prüfen`;
      b.disabled = false;
    }
  });
  $("#pgNewRule").onclick = () => openRuleEditor(null, { app: path, name: `${S.pg?.info?.title || fileName(path)} – Regel` });
  $("#pgAllLog").onclick = () => { S.logFilter.q = fileName(path); go("log"); };
  S.pg = { path, info: null, rules: [], log: [], logSeq: -1 };
  await loadProgram(true);
  every(2000, () => loadProgram(false));
}

async function loadProgram(full) {
  const path = S.program;
  if (!$("#pgState") || !S.pg || S.pg.path !== path) return;
  const key = normPath(path);
  const pg = S.pg;
  const jobs = [api.call("connections").catch(() => []), api.call("traffic").catch(() => [])];
  if (full || !pg.info) jobs.push(api.call("appInfo", { path }).then((i) => (pg.info = i)).catch(() => null));
  if (full) jobs.push(api.call("rules").then((r) => (pg.rules = r.filter((x) => x.app && normPath(x.app) === key))).catch(() => null));
  if (full || (S.status && S.status.logSeq !== pg.logSeq)) {
    pg.logSeq = S.status?.logSeq ?? 0;
    jobs.push(api.call("log", { since: 0, limit: 60, app: path }).then((l) => (pg.log = l)).catch(() => null));
  }
  const [conns, traffic] = await Promise.all(jobs);
  if (!$("#pgState") || S.pg !== pg) return;
  const info = pg.info || {};
  const mine = conns.filter((x) => normPath(x.app) === key && (x.remoteAddr && x.remoteAddr !== "0.0.0.0" && x.remoteAddr !== "::" || x.state === "Lauscht"));
  const t = traffic.find((x) => normPath(x.app) === key);

  // Kopf
  if (full) {
    if (info.title) $("#pgTitle").textContent = info.title;
    const sig = info.signature || {};
    const badges = [];
    if (/\\/.test(path)) {
      badges.push(sig.valid && sig.signer ? `<span class="pill good">${icon("check")} ${esc(sig.signer)}</span>` : sig.signer ? `<span class="pill warn">${icon("warn")} Signatur ungültig: ${esc(sig.signer)}</span>` : `<span class="pill warn">${icon("warn")} Nicht signiert</span>`);
      if (info.exists === false) badges.push(`<span class="pill hot">Datei existiert nicht mehr</span>`);
    }
    if ((info.services || []).length) badges.push(`<span class="pill">Dienste: ${esc(info.services.join(", "))}</span>`);
    $("#pgBadges").innerHTML = badges.join("");
    const sus = info.suspicion;
    $("#pgSus").innerHTML = sus && sus.level !== "none"
      ? `<div class="banner ${sus.level === "danger" ? "hot" : ""}">${icon("warn", "lead")}<div class="grow"><b>${sus.level === "danger" ? "Gefahr: wahrscheinlich Schadsoftware" : "Verdächtig"}</b>${(sus.reasons || []).map((r) => `<span style="display:block">${esc(r)}</span>`).join("")}</div></div>`
      : "";
  }

  // Status + schnelle Aktionen
  const mode = S.status?.mode || "ask";
  const v = programVerdict(pg.rules, mode);
  const blocked = v.title === "Blockiert";
  const allowedByRule = pg.rules.some((r) => r.enabled && r.direction === "out" && r.action === "allow" && wholeProgram(r) && r.owner === "torwacht");
  const real = /\\/.test(path);
  const stateHtml = `<div class="row" style="gap:14px;align-items:flex-start">
      <span class="state-icon ${v.kind}">${icon(v.icon)}</span>
      <div class="grow"><b style="font-size:16px">${esc(v.title)}</b><div class="muted" style="margin-top:2px">${esc(v.text)}</div></div>
      ${real ? `<div class="row" style="flex-shrink:0">
        ${blocked ? "" : `<button class="btn bad" id="pgBlock">${icon("ban")} Blockieren</button>`}
        ${blocked || !allowedByRule ? `<button class="btn good" id="pgAllow">${icon("check")} ${blocked ? "Wieder erlauben" : "Erlauben"}</button>` : ""}
      </div>` : ""}
    </div>`;
  if ($("#pgState").dataset.sig !== stateHtml) {
    $("#pgState").dataset.sig = stateHtml;
    $("#pgState").innerHTML = stateHtml;
    $("#pgBlock")?.addEventListener("click", () => quickDecide(path, "block"));
    $("#pgAllow")?.addEventListener("click", () => quickDecide(path, "allow"));
  }

  // Verbindungen
  $("#pgRate").innerHTML = t ? `↓ ${fmtBytes(t.rx, true)} · ↑ ${fmtBytes(t.tx, true)} · Σ ${fmtBytes(t.rxTotal + t.txTotal)}` : "";
  $("#pgConns").innerHTML = (t ? `<div style="margin:-4px 0 8px">${sparkline(t.history, 520, 34)}</div>` : "")
    + (mine.length
      ? mine.slice(0, 40).map((x) => `<div class="list-item"><div class="grow" style="min-width:0"><div class="ellipsis sel">${x.state === "Lauscht" ? `Lauscht auf Port <b>${x.localPort}</b>` : esc(x.host || x.remoteAddr)} ${ccPill(x.country)} ${listedPill(x.listed)}</div>
          <div class="app-path ellipsis">${x.state === "Lauscht" ? esc(x.localAddr) : `${esc(endpoint(x.remoteAddr, x.remotePort))}`} · ${protoLabel(x.protocol)}${x.state ? ` · ${esc(x.state)}` : ""}</div></div></div>`).join("")
        + (mine.length > 40 ? `<div class="hint">… und ${mine.length - 40} weitere</div>` : "")
      : `<div class="empty">${icon("live")}Gerade keine offenen Verbindungen</div>`);

  // Regeln
  if (full) {
    const own = { torwacht: ["Torwacht", "violet"], system: ["Windows", ""], other: ["Andere", "info"] };
    $("#pgRules").innerHTML = pg.rules.length
      ? pg.rules.map((r, i) => `<div class="list-item clickable ${r.enabled ? "" : "off"}" data-ri="${i}">
          <label class="switch" data-rsw="${i}"><input type="checkbox" ${r.enabled ? "checked" : ""}><span class="track"></span></label>
          <div class="grow" style="min-width:0"><div class="clamp2" title="${esc(r.display)}">${esc(r.display)}</div><div class="app-path ellipsis">${dirIcon(r.direction)} · ${esc(ruleTarget(r))}${r.expires != null ? ` · ${r.expires === 0 ? "bis zum Neustart" : fmtRelative(r.expires)}` : ""}</div></div>
          <span class="pill ${r.action === "allow" ? "good" : "hot"}">${r.action === "allow" ? "Erlauben" : "Blockieren"}</span>
          <span class="pill ${own[r.owner][1]}">${own[r.owner][0]}</span></div>`).join("")
      : `<div class="empty">${icon("rules")}Keine Regeln für dieses Programm</div>`;
    $$("#pgRules [data-ri]").forEach((row) => (row.onclick = (e) => {
      if (e.target.closest("label")) return;
      openRuleEditor(pg.rules[+row.dataset.ri]);
    }));
    $$("#pgRules [data-rsw] input").forEach((sw) => (sw.onchange = async () => {
      const r = pg.rules[+sw.closest("[data-rsw]").dataset.rsw];
      try {
        await act(() => api.call("setRuleEnabled", { id: r.id, enabled: sw.checked }));
        loadProgram(true);
      } catch { sw.checked = !sw.checked; }
    }));
  }

  // Protokoll
  if (full || pg.logShown !== pg.log) {
    pg.logShown = pg.log;
    $("#pgLog").innerHTML = pg.log.length
      ? `<div class="table-scroll" style="max-height:340px"><table><colgroup><col style="width:92px"><col style="width:76px"><col><col style="width:70px"><col style="width:170px"></colgroup><tbody>${pg.log.map((e) => {
          const [vl, vc] = VERDICT[e.verdict] || ["", ""];
          return `<tr><td class="mono faint">${fmtTime(e.time)}</td><td>${dirIcon(e.direction)}</td>
            <td class="sel" title="${esc(e.remoteAddr)}">${e.host ? `${esc(e.host)} <span class="faint mono">${esc(e.remoteAddr)}</span>` : `<span class="mono">${esc(e.remoteAddr)}</span>`}</td>
            <td class="mono">${e.direction === "in" ? e.localPort : e.remotePort}</td>
            <td><span class="pill ${vc}">${vl}</span>${e.count > 1 ? ` <span class="faint">${e.count}×</span>` : ""}</td></tr>`;
        }).join("")}</tbody></table></div>`
      : `<div class="empty">${icon("log")}Keine Einträge – nichts blockiert oder nachgefragt</div>`;
  }
}

/** Ganzes Programm (ausgehend) mit einem Klick erlauben oder blockieren. Ersetzt gegenteilige Torwacht-Regeln. */
async function quickDecide(path, action) {
  const pg = S.pg;
  const title = pg?.info?.title || fileName(path);
  const opposite = pg.rules.filter((r) => r.owner === "torwacht" && !isBlocklistRule(r) && r.direction === "out" && wholeProgram(r) && r.action !== action);
  const foreign = pg.rules.filter((r) => r.owner !== "torwacht" && r.enabled && r.direction === "out" && wholeProgram(r) && r.action === "block");
  if (action === "allow" && foreign.length) {
    const ok = await confirmBox("Andere Regel sperrt weiter", `„${foreign[0].display}“ (${foreign[0].owner === "system" ? "Windows" : "anderes Programm"}) blockiert dieses Programm. Block-Regeln gewinnen – die Freigabe wirkt erst, wenn du diese Regel ausschaltest.\n\nFreigabe trotzdem anlegen?`, "Anlegen");
    if (!ok) return;
  }
  try {
    if (opposite.length) await api.call("deleteRules", { ids: opposite.map((r) => r.id) });
    await act(() => api.call("addRule", { rule: {
      name: `${title} – ${action === "allow" ? "Erlauben" : "Blockieren"} (ausgehend)`,
      description: "In der Programm-Ansicht von Torwacht angelegt.",
      app: path, service: null, direction: "out", action, enabled: true, protocol: "any",
      localPorts: "", remotePorts: "", remoteAddresses: "", profiles: 2147483647, minutes: null,
    } }), action === "allow" ? `${title} darf ins Netz` : `${title} ist blockiert`);
  } catch {}
  loadProgram(true);
}

// ───────────────────────────── Wächter ─────────────────────────────

async function pageWatch(c) {
  c.innerHTML = `<div class="page-head"><div class="grow"><h1>Wächter</h1><p>Torwacht meldet, wenn Installer oder andere Programme Firewall-Regeln anlegen, ändern oder löschen. Du entscheidest, ob es so bleibt.</p></div>
    <button class="btn" id="wAll">${icon("check")} Alle übernehmen</button></div>
    <div class="table-wrap" id="wList"><div class="empty">Lädt …</div></div>`;
  $("#wAll").onclick = async () => { await act(() => api.call("acceptAllChanges"), "Alle Änderungen übernommen"); loadWatch(); pollStatus(); };
  await loadWatch();
}

async function loadWatch() {
  const list = await api.call("changes");
  const box = $("#wList");
  if (!list.length) {
    box.innerHTML = `<div class="empty">${icon("watch")}Bisher keine fremden Änderungen an der Firewall.</div>`;
    return;
  }
  const open = list.filter((c) => c.state === "open");
  const done = list.filter((c) => c.state !== "open");
  const kinds = { added: ["Neue Regel", "plus"], modified: ["Geändert", "edit"], removed: ["Gelöscht", "trash"] };
  const row = (c) => {
    const r = c.after || c.before;
    const [kl, ki] = kinds[c.kind];
    let detail = `${r.direction === "in" ? "Eingehend" : "Ausgehend"} · ${r.action === "allow" ? "Erlauben" : "Blockieren"} · ${ruleTarget(r)}${r.app ? ` · ${fileName(r.app)}` : ""}`;
    if (c.kind === "modified" && c.before && c.after && c.before.enabled !== c.after.enabled) detail = `${c.after.enabled ? "Aktiviert" : "Deaktiviert"} · ${detail}`;
    const st = c.state === "accepted" ? `<span class="pill good">Übernommen</span>` : c.state === "reverted" ? `<span class="pill info">Rückgängig gemacht</span>` : "";
    return `<div class="change ${c.state !== "open" ? "done" : ""}">
      <div class="kind ${c.kind}">${icon(ki)}</div>
      <div class="what"><b>${kl}: ${esc(r.display || r.name)}</b><span>${esc(detail)}</span><br><span class="faint">${fmtDate(c.time)}${c.by ? ` · durch ${esc(fileName(c.by))}` : ""}</span></div>
      <div class="row">${c.state === "open" ? `<button class="btn small" data-rev="${c.id}">${icon("undo")} Rückgängig</button><button class="btn small primary" data-acc="${c.id}">${icon("check")} Übernehmen</button>` : st}</div></div>`;
  };
  box.innerHTML = open.map(row).join("") + (done.length ? `<div class="count-note">Bereits bearbeitet</div>` + done.slice(0, 50).map(row).join("") : "");
  $$("[data-acc]", box).forEach((b) => (b.onclick = async () => { await act(() => api.call("resolveChange", { id: +b.dataset.acc, accept: true })); loadWatch(); pollStatus(); }));
  $$("[data-rev]", box).forEach((b) => (b.onclick = async () => { await act(() => api.call("resolveChange", { id: +b.dataset.rev, accept: false }), "Änderung rückgängig gemacht"); loadWatch(); pollStatus(); }));
}

// ───────────────────────────── Aufräumen ─────────────────────────────

async function pageCleanup(c) {
  c.innerHTML = `<div class="page-head"><div class="grow"><h1>Aufräumen</h1><p>Regeln für gelöschte Programme, doppelte Regeln und vergessene Reste finden. Windows-eigene Regeln bleiben unangetastet.</p></div>
    <button class="btn" id="clScan">${icon("refresh")} Neu prüfen</button><button class="btn bad" id="clDel" disabled>${icon("trash")} Ausgewählte löschen</button></div>
    <div id="clBody"><div class="card empty">Prüfe Regeln …</div></div>`;
  $("#clScan").onclick = () => pageCleanup(c);
  const rep = await api.call("cleanup");
  const sel = new Set();
  const sections = [];
  const item = (r, checked, note = "") => {
    if (checked) sel.add(r.id);
    return `<label class="list-item" style="cursor:pointer"><input type="checkbox" class="check" data-id="${r.id}" ${checked ? "checked" : ""}>${r.app ? appIcon(r.app) : `<span class="app-icon">${icon("rules")}</span>`}
      <div class="grow"><div class="ellipsis"><b>${esc(r.display)}</b> <span class="pill ${r.action === "allow" ? "good" : "hot"}">${r.action === "allow" ? "Erlauben" : "Blockieren"}</span> ${dirIcon(r.direction)}</div><div class="app-path ellipsis">${esc(r.app || ruleTarget(r))}${note}</div></div></label>`;
  };
  if (rep.orphaned.length) sections.push(`<div class="card"><h2>${icon("app")} Programm existiert nicht mehr <span class="pill">${rep.orphaned.length}</span></h2><div class="list">${rep.orphaned.map((r) => item(r, true)).join("")}</div></div>`);
  if (rep.duplicates.length) sections.push(`<div class="card"><h2>${icon("rules")} Doppelte Regeln <span class="pill">${rep.duplicates.length} Gruppen</span></h2><p class="muted" style="margin-top:-6px">Gleiche Wirkung – die erste bleibt, die übrigen sind überflüssig.</p>${rep.duplicates.map((g) => `<div class="dup-group">${g.map((r, i) => item(r, i > 0, i === 0 ? " · bleibt" : "")).join("")}</div>`).join("")}</div>`);
  if (rep.expired.length) sections.push(`<div class="card"><h2>${icon("clock")} Abgelaufene befristete Regeln <span class="pill">${rep.expired.length}</span></h2><div class="list">${rep.expired.map((r) => item(r, true)).join("")}</div></div>`);
  if (rep.disabled.length) sections.push(`<div class="card"><h2>${icon("off")} Deaktivierte Torwacht-Regeln <span class="pill">${rep.disabled.length}</span></h2><div class="list">${rep.disabled.map((r) => item(r, false)).join("")}</div></div>`);
  $("#clBody").innerHTML = sections.length ? `<div class="stack" style="gap:16px">${sections.join("")}</div>` : `<div class="card empty">${icon("check")}Alles aufgeräumt – nichts zu tun.</div>`;
  const upd = () => { const b = $("#clDel"); b.disabled = !sel.size; b.innerHTML = `${icon("trash")} Ausgewählte löschen${sel.size ? ` (${sel.size})` : ""}`; };
  $$("[data-id]", $("#clBody")).forEach((cb) => (cb.onchange = () => { cb.checked ? sel.add(cb.dataset.id) : sel.delete(cb.dataset.id); upd(); }));
  upd();
  $("#clDel").onclick = async () => {
    if (!(await confirmBox("Ausgewählte Regeln löschen?", `${sel.size} Regel(n) werden entfernt. Vorher legt Torwacht automatisch einen Schnappschuss an.`, "Löschen", true))) return;
    const n = await act(() => api.call("deleteRules", { ids: [...sel] }));
    toast(`${n} Regel(n) entfernt`, "Ein Schnappschuss liegt unter „Sicherung“.", "good");
    pageCleanup(c);
  };
}

// ───────────────────────────── Sicherung ─────────────────────────────

async function pageBackup(c) {
  c.innerHTML = `<div class="page-head"><div class="grow"><h1>Sicherung</h1><p>Schnappschüsse der kompletten Firewall-Konfiguration. Vor größeren Änderungen legt Torwacht automatisch einen an.</p></div></div>
    <div class="grid cols-2" style="align-items:start">
      <div class="card"><h2>Schnappschüsse</h2>
        <div class="row" style="margin-bottom:12px"><input type="text" id="bkLabel" class="grow" placeholder="Bezeichnung, z. B. „Vor dem Spiele-Update“"><button class="btn primary" id="bkNew">${icon("plus")} Anlegen</button></div>
        <div class="list" id="bkList"><div class="empty">Lädt …</div></div></div>
      <div class="stack" style="gap:16px">
        <div class="card"><h2>Torwacht-Regeln übertragen</h2><p class="muted" style="margin-top:0">Nur die Regeln von Torwacht als Datei – etwa für einen zweiten Rechner oder nach einer Neuinstallation.</p>
          <div class="row"><button class="btn" id="bkExport">${icon("download")} Exportieren</button><button class="btn" id="bkImport">${icon("upload")} Importieren</button></div></div>
        <div class="card"><h2>Gut zu wissen</h2><p class="muted" style="margin:0">Ein Schnappschuss enthält alle Regeln und Standardaktionen der Windows-Firewall (Format von <code class="k">netsh advfirewall export</code>). Beim Wiederherstellen wird der heutige Stand vorher selbst gesichert – du kannst also jederzeit zurück.</p></div>
      </div></div>`;
  const load = async () => {
    const list = await api.call("snapshots");
    $("#bkList").innerHTML = list.length ? list.map((s) => `<div class="list-item"><span class="app-icon">${icon(s.automatic ? "clock" : "backup")}</span><div class="grow"><div class="app-name ellipsis">${esc(s.label || "Schnappschuss")}</div><div class="app-path">${fmtDate(s.time)} · ${s.rules ? `${s.rules} Regeln · ` : ""}${s.automatic ? "automatisch" : "von Hand"}</div></div>
      <button class="btn small" data-restore="${s.id}">${icon("undo")} Wiederherstellen</button><button class="btn small icon ghost" data-del="${s.id}" title="Löschen">${icon("trash")}</button></div>`).join("") : `<div class="empty">${icon("backup")}Noch keine Schnappschüsse</div>`;
    $$("[data-restore]").forEach((b) => (b.onclick = async () => {
      const s = list.find((x) => x.id === b.dataset.restore);
      if (!(await confirmBox("Schnappschuss wiederherstellen?", `Die Firewall wird auf den Stand „${s.label}“ vom ${fmtDate(s.time)} zurückgesetzt. Der aktuelle Stand wird vorher gesichert.`, "Wiederherstellen"))) return;
      await act(() => api.call("restoreSnapshot", { id: s.id }), "Schnappschuss wiederhergestellt");
      load();
    }));
    $$("[data-del]").forEach((b) => (b.onclick = async () => {
      if (!(await confirmBox("Schnappschuss löschen?", "Die Sicherung wird endgültig entfernt.", "Löschen", true))) return;
      await act(() => api.call("deleteSnapshot", { id: b.dataset.del }));
      load();
    }));
  };
  $("#bkNew").onclick = async () => {
    await act(() => api.call("createSnapshot", { label: $("#bkLabel").value }), "Schnappschuss angelegt");
    $("#bkLabel").value = "";
    load();
  };
  $("#bkExport").onclick = async () => {
    const text = await act(() => api.call("exportRules"));
    const d = new Date();
    if (await api.invoke("export_file", { name: `torwacht-regeln-${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, "0")}-${String(d.getDate()).padStart(2, "0")}.json`, text })) toast("Regeln exportiert", "", "good");
  };
  $("#bkImport").onclick = async () => {
    const text = await api.invoke("import_file");
    if (!text) return;
    const n = await act(() => api.call("importRules", { json: text }));
    toast(`${n} Regel(n) importiert`, "Bereits vorhandene wurden übersprungen.", "good");
  };
  await load();
}

// ───────────────────────────── Einstellungen ─────────────────────────────

async function pageSettings(c) {
  const st = await api.call("settings");
  const s = S.status || {};
  const toggle = (key, title, text) => `<div class="setting"><div class="grow"><b>${title}</b><span>${text}</span></div><label class="switch"><input type="checkbox" data-key="${key}" ${st[key] ? "checked" : ""}><span class="track"></span></label></div>`;
  c.innerHTML = `<div class="page-head"><div class="grow"><h1>Einstellungen</h1></div></div>
    <div class="grid cols-2" style="align-items:start">
      <div class="stack" style="gap:16px">
        <div class="card"><h2>Nachfragen</h2>
          ${toggle("promptInbound", "Auch bei eingehenden Verbindungen fragen", "Sonst werden eingehende Versuche nur protokolliert – im Heimnetz meist viel Rauschen (mDNS, UPnP).")}
          ${toggle("autoAllowWindows", "Windows-Programme automatisch erlauben", "Von Microsoft signierte Programme im Windows-Ordner bekommen ohne Nachfrage eine Freigabe.")}
          ${toggle("resolveHosts", "Hostnamen auflösen", "Zeigt zu Adressen auch dann einen Namen, wenn das Programm ihn nicht selbst angefragt hat (Rückwärtsauflösung per DNS). Angefragte Namen erscheinen immer.")}
          <div class="setting"><div class="grow"><b>Dauer des Lernmodus</b><span>Danach schaltet Torwacht automatisch auf „Nachfragen“.</span></div><select data-num="learnMinutes">${[5, 10, 15, 30, 60, 120].map((m) => `<option value="${m}" ${st.learnMinutes === m ? "selected" : ""}>${m} Minuten</option>`).join("")}</select></div>
        </div>
        <div class="card"><h2>Verdachts-Hinweise</h2>
          ${toggle("suspicion", "Verdächtige Programme erkennen", "Warnt bei getarnten Systemprogrammen, unsignierten Programmen aus Downloads/Temp/AppData und bei Windows-Werkzeugen wie PowerShell oder certutil, die ins Internet wollen. Verdächtige Programme werden nie automatisch freigegeben.")}
          ${toggle("blockDangerous", "Gefährliche Programme sofort blockieren", "Programme, die sich als Windows-Systemprogramm tarnen, werden ohne Nachfrage blockiert und ihre Verbindungen getrennt.")}
        </div>
        <div class="card"><h2>Blocklisten<span class="grow"></span><button class="btn small" id="blUpdate">${icon("refresh")} Jetzt aktualisieren</button></h2>
          <p class="muted" style="margin-top:-6px">Sperrt Verbindungen zu bekannten Schad-Servern – egal welches Programm es versucht und unabhängig von allen Erlauben-Regeln. Die Listen werden täglich neu geladen; Treffer erscheinen im Protokoll als „Schad-Server“.</p>
          ${toggle("blocklists", "Bekannte Schad-Server sperren", "Gilt in allen Modi außer „Aus“. Bestehende Verbindungen zu gelisteten Adressen werden getrennt.")}
          <div id="blLists"></div>
          <div class="setting" style="flex-direction:column;align-items:stretch;gap:8px"><div class="grow"><b>Eigene Listen</b><span>Adresse einer Textliste – eine IP oder ein Netz pro Zeile, Kommentare mit # oder ;. Eine URL pro Zeile.</span></div>
            <textarea id="blUrls" rows="2" placeholder="https://beispiel.org/blockliste.txt" spellcheck="false">${esc((st.blocklistUrls || []).join("\n"))}</textarea></div>
          <div class="setting"><div class="grow"><b>Adresse prüfen</b><span id="blCheckOut">Steht eine IP-Adresse auf einer der Listen?</span></div>
            <input type="text" id="blCheck" placeholder="z. B. 1.10.16.5" style="width:170px"><button class="btn small" id="blCheckBtn">Prüfen</button></div>
        </div>
      </div>
      <div class="stack" style="gap:16px">
        <div class="card"><h2>Spielmodus</h2>
          <p class="muted" style="margin-top:-6px">Keine Nachfrage-Fenster und Warnungen mitten im Spiel: Torwacht sammelt sie und zeigt sie gebündelt, sobald du fertig bist. Unbekannte Programme bleiben solange blockiert – nur wenn das Spiel selbst ins Netz will, fragt Torwacht trotzdem.</p>
          ${toggle("quietFullscreen", "Automatisch bei Vollbild", "Greift bei Spielen, Präsentationen und Videos im Vollbild – so wie Windows seine eigenen Benachrichtigungen zurückhält.")}
          <div class="setting"><div class="grow"><b>Von Hand</b><span id="qmText">${quietText()}</span></div><button class="btn small" id="qmBtn">${S.quiet?.manualUntil ? "Beenden" : "1 Stunde einschalten"}</button></div>
        </div>
        <div class="card"><h2>Schutz</h2>
          ${toggle("hashCheck", "Hash-Schutz", "Prüft regelmäßig, ob sich freigegebene Programme verändert haben. Wenn ja, wird die Freigabe ausgesetzt und nachgefragt.")}
          ${toggle("acceptSignedUpdates", "Signierte Updates übernehmen", "Ein verändertes Programm mit gültiger Signatur desselben Herausgebers gilt als normales Update.")}
          ${toggle("watcher", "Regel-Wächter", "Meldet Änderungen anderer Programme an der Firewall.")}
          ${toggle("autoSnapshots", "Automatische Schnappschüsse", "Vor Löschen, Import und Wiederherstellen sowie einmal täglich.")}
        </div>
        <div class="card"><h2>Verhalten & Länder</h2>
          ${toggle("behavior", "Verhaltens-Warnungen", "Meldet, wenn ein Programm ungewöhnlich viel hochlädt oder sich in festen Abständen beim selben Server meldet. Regelmäßige Verbindungen signierter Programme landen nur leise in der Auswertung.")}
          <div class="setting"><div class="grow"><b>Upload-Warnung ab</b><span>Gesendet ins Internet innerhalb von 15 Minuten. Für unsignierte oder verdächtige Programme gilt höchstens 50 MB.</span></div><select data-num="uploadAlertMb">${[100, 250, 500, 1000, 2000].map((m) => `<option value="${m}" ${st.uploadAlertMb === m ? "selected" : ""}>${m >= 1000 ? m / 1000 + " GB" : m + " MB"}</option>`).join("")}</select></div>
          <div class="setting" style="flex-direction:column;align-items:stretch;gap:8px"><div class="grow"><b>Nicht melden für</b><span>Programme, die du freigestellt hast (z. B. Cloud-Sicherung).</span></div><div class="row wrap" id="bhIgnore"></div></div>
          ${toggle("geo", "Länder anzeigen", "Lädt monatlich eine freie Länder-Datenbank (DB-IP Lite, etwa 5 MB) und zeigt zu jeder Adresse das Land – in Verbindungen, Protokoll, Nachfragen und Auswertung. Die Zuordnung passiert auf deinem Rechner, es werden keine Adressen verschickt.")}
          <div class="setting" style="padding-top:8px"><div class="grow"><span id="geoInfo">…</span></div><button class="btn small" id="geoUpdate">${icon("refresh")} Neu laden</button></div>
        </div>
        <div class="card"><h2>Netzwerk-Profile<span class="grow"></span><button class="btn small" id="npAdd">${icon("plus")} Profil</button></h2>
          <p class="muted" style="margin-top:-6px">Modus je nach Netzwerk automatisch wechseln – z. B. „Alles blockieren“ in öffentlichen WLANs. Passen mehrere, gewinnt der vorsichtigere.</p>
          <div id="npList" class="stack"></div>
          <div class="hint" style="margin-top:10px">Gerade verbunden: ${(s.networks || []).map((n) => `<b>${esc(n.name)}</b> (${n.category})`).join(", ") || "–"}</div></div>
        <div class="card"><h2>Darstellung & Protokoll</h2>
          <div class="setting"><div class="grow"><b>Design</b></div><div class="seg" id="themeSeg">${seg([["dark", "Dunkel"], ["light", "Hell"]], localStorage.getItem("tw-theme") || "dark")}</div></div>
          <div class="setting"><div class="grow"><b>Protokoll-Einträge behalten</b><span>Im Speicher des Dienstes; gesichert werden die letzten 5000.</span></div><select data-num="logLimit">${[5000, 20000, 50000, 100000].map((m) => `<option value="${m}" ${st.logLimit === m ? "selected" : ""}>${m.toLocaleString("de-DE")}</option>`).join("")}</select></div>
          <div class="setting"><div class="grow"><b>Windows-Überwachung</b><span>„Filterplattformverbindung – Fehler“ (Ereignis 5157)</span></div>${s.auditEnabled ? `<span class="pill good">${icon("check")} aktiv</span>` : `<button class="btn small primary" id="stAudit">Einschalten</button>`}</div>
        </div>
        <div class="card"><h2>Über</h2><div class="row"><img src="logo.png" width="40" height="40" alt=""><div><b>Torwacht ${esc(s.version || "")}</b><div class="muted">Firewall-Steuerung für Windows · Rust + Tauri</div></div></div></div>
      </div></div>`;

  const save = async () => {
    try {
      const r = await api.call("saveSettings", { settings: st });
      Object.assign(st, r);
      toast("Gespeichert", "", "good");
    } catch (e) { toast("Speichern fehlgeschlagen", errText(e), "bad"); }
  };
  $$("[data-key]", c).forEach((cb) => (cb.onchange = () => { st[cb.dataset.key] = cb.checked; save(); }));
  $$("[data-num]", c).forEach((sel) => (sel.onchange = () => { st[sel.dataset.num] = +sel.value; save(); }));
  $$("#themeSeg button").forEach((b) => (b.onclick = () => { $$("#themeSeg button").forEach((x) => x.classList.toggle("on", x === b)); setTheme(b.dataset.v); }));
  $("#stAudit")?.addEventListener("click", async () => { await act(() => api.call("enableAudit"), "Überwachung eingeschaltet"); await pollStatus(); pageSettings(c); });

  const drawProfiles = () => {
    const box = $("#npList");
    box.innerHTML = st.netProfiles.length ? st.netProfiles.map((p, i) => `<div class="stack" data-np="${i}" style="gap:8px;padding:10px 12px;border:1px solid var(--line);border-radius:12px;background:var(--bg-2)">
        <div class="row">
          <label class="switch"><input type="checkbox" data-f="enabled" ${p.enabled ? "checked" : ""}><span class="track"></span></label>
          <input type="text" class="grow" data-f="network" placeholder="Netzwerkname (leer = jedes)" value="${esc(p.network)}" list="npNets">
          <button class="btn small icon ghost" data-rm="${i}" title="Profil entfernen">${icon("trash")}</button></div>
        <div class="row" style="padding-left:48px">
          <select data-f="category" style="flex:1"><option value="">jede Netzwerkart</option>${[["private", "Privat"], ["public", "Öffentlich"], ["domain", "Domäne"]].map(([v, l]) => `<option value="${v}" ${p.category === v ? "selected" : ""}>${l}</option>`).join("")}</select>
          <span class="faint">→</span>
          <select data-f="mode" style="flex:1">${["ask", "allowMost", "lockdown", "off"].map((m) => `<option value="${m}" ${p.mode === m ? "selected" : ""}>${MODE_INFO[m].label}</option>`).join("")}</select></div>
      </div>`).join("") + `<datalist id="npNets">${(s.networks || []).map((n) => `<option value="${esc(n.name)}">`).join("")}</datalist>`
      : `<div class="faint">Keine Profile – der Modus gilt in jedem Netzwerk.</div>`;
    $$("[data-np]", box).forEach((row) => {
      const p = st.netProfiles[+row.dataset.np];
      $$("[data-f]", row).forEach((el) => (el.onchange = () => { p[el.dataset.f] = el.type === "checkbox" ? el.checked : el.value; save(); }));
    });
    $$("[data-rm]", box).forEach((b) => (b.onclick = () => { st.netProfiles.splice(+b.dataset.rm, 1); drawProfiles(); save(); }));
  };
  $("#npAdd").onclick = () => {
    const cur = (s.networks || [])[0];
    st.netProfiles.push({ id: "np" + Date.now(), network: cur?.name || "", category: "", mode: "ask", enabled: true });
    drawProfiles();
    save();
  };
  drawProfiles();

  // Verhalten: freigestellte Programme
  const drawIgnore = () => {
    const box = $("#bhIgnore");
    const list = st.behaviorIgnore || [];
    box.innerHTML = list.length
      ? list.map((p, i) => `<span class="pill" title="${esc(p)}">${esc(fileName(p))} <button class="btn ghost small icon" data-bhrm="${i}" style="height:18px;width:18px;padding:0" title="Wieder melden">${icon("x")}</button></span>`).join("")
      : `<span class="hint">Keine – alle Programme werden geprüft.</span>`;
    $$("[data-bhrm]", box).forEach((b) => (b.onclick = () => { st.behaviorIgnore.splice(+b.dataset.bhrm, 1); drawIgnore(); save(); }));
  };
  drawIgnore();

  // Länder-Datenbank
  const drawGeo = async () => {
    const g = await api.call("geoStatus").catch(() => null);
    if (!$("#geoInfo") || !g) return;
    S.geo = g;
    $("#geoInfo").innerHTML = !g.enabled ? "Ausgeschaltet."
      : g.updating ? `${icon("clock")} Wird geladen …`
      : g.entries ? `Stand ${esc(g.month || "")} · ${g.entries.toLocaleString("de-DE")} Adressbereiche${g.error ? ` · <span style="color:var(--warn)">letzter Versuch: ${esc(g.error)}</span>` : ""}`
      : g.error ? `<span style="color:var(--warn)">${esc(g.error)}</span>` : "Noch nicht geladen – das passiert automatisch im Hintergrund.";
    $("#geoUpdate").disabled = !g.enabled || g.updating;
  };
  $("#geoUpdate").onclick = async () => { try { await api.call("updateGeo"); } catch (e) { toast("Neu laden nicht möglich", errText(e), "bad"); } drawGeo(); };
  $("[data-key=geo]", c).addEventListener("change", () => setTimeout(drawGeo, 500));
  drawGeo();
  let tickGeo = 1;
  every(3000, () => { if (S.geo?.updating || tickGeo++ % 10 === 0) drawGeo(); });

  // Spielmodus von Hand
  $("#qmBtn").onclick = async () => {
    await api.invoke("set_quiet", { minutes: S.quiet?.manualUntil ? 0 : 60 });
    setTimeout(async () => {
      await pollStatus();
      $("#qmText").textContent = quietText();
      $("#qmBtn").textContent = S.quiet?.manualUntil ? "Beenden" : "1 Stunde einschalten";
    }, 300);
  };

  // Blocklisten
  const drawLists = async () => {
    const box = $("#blLists");
    if (!box) return;
    let b;
    try { b = await api.call("blocklists"); } catch (e) { box.innerHTML = `<div class="hint">${esc(errText(e))}</div>`; return; }
    const line = (l) => {
      if (!l.enabled) return "aus";
      if (l.error && !l.updated) return `<span style="color:var(--warn)">${esc(l.error)}</span>`;
      const parts = [];
      if (l.updated) parts.push(`${l.entries.toLocaleString("de-DE")} ${l.entries === 1 ? "Eintrag" : "Einträge"} · Stand ${fmtDate(l.updated)}`);
      else parts.push(b.updating ? "wird geladen …" : "noch nicht geladen");
      if (l.skipped) parts.push(`${l.skipped} verworfen`);
      if (l.error) parts.push(`<span style="color:var(--warn)">letzter Versuch: ${esc(l.error)}</span>`);
      return parts.join(" · ");
    };
    box.innerHTML = b.lists.map((l) => `<div class="setting" style="padding:10px 0 10px 16px">
        <div class="grow"><b style="font-weight:500">${esc(l.name)}</b><span>${esc(l.about)}</span><span class="hint" style="display:block;margin-top:2px">${line(l)}</span></div>
        ${l.custom ? `<button class="btn small icon ghost" data-blrm="${esc(l.urls[0])}" title="Liste entfernen">${icon("trash")}</button>`
          : `<label class="switch"><input type="checkbox" data-blsrc="${esc(l.id)}" ${l.enabled ? "checked" : ""} ${st.blocklists ? "" : "disabled"}><span class="track"></span></label>`}
      </div>`).join("")
      + `<div class="hint" style="padding:8px 0 4px">${!b.enabled ? "Blocklisten sind ausgeschaltet." : !b.active ? "Im Modus „Aus“ sind die Sperren aufgehoben." : b.entries ? `Gesperrt: ${b.entries.toLocaleString("de-DE")} Netzbereiche in ${b.rules} Regel${b.rules === 1 ? "" : "n"} je Richtung${b.hitsToday ? ` · heute ${b.hitsToday} Treffer` : ""}.` : b.updating ? "Listen werden geladen …" : "Noch keine Liste geladen."}${b.updating ? ` ${icon("clock")}` : ""}</div>`;
    $$("[data-blsrc]", box).forEach((cb) => (cb.onchange = () => {
      const set = new Set(st.blocklistSources || []);
      cb.checked ? set.add(cb.dataset.blsrc) : set.delete(cb.dataset.blsrc);
      st.blocklistSources = [...set];
      save().then(drawLists);
    }));
    $$("[data-blrm]", box).forEach((x) => (x.onclick = () => {
      st.blocklistUrls = (st.blocklistUrls || []).filter((u) => u.trim() !== x.dataset.blrm);
      $("#blUrls").value = st.blocklistUrls.join("\n");
      save().then(drawLists);
    }));
    $("#blUpdate").disabled = b.updating || !b.enabled;
  };
  $("[data-key=blocklists]", c).addEventListener("change", () => setTimeout(drawLists, 400));
  $("#blUrls").onchange = () => {
    const urls = $("#blUrls").value.split(/\s*\n\s*/).map((u) => u.trim()).filter(Boolean);
    const bad = urls.filter((u) => !/^https?:\/\/[^\s/]+/i.test(u));
    if (bad.length) { toast("Ungültige Adresse", `${bad[0]} – erwartet wird https://…`, "bad"); return; }
    st.blocklistUrls = urls;
    save().then(drawLists);
  };
  $("#blUpdate").onclick = async () => {
    try { await api.call("updateBlocklists"); toast("Listen werden geladen", "Das dauert meist nur ein paar Sekunden."); } catch (e) { toast("Aktualisieren nicht möglich", errText(e), "bad"); }
    drawLists();
  };
  const check = async () => {
    const addr = $("#blCheck").value.trim();
    if (!addr) return;
    const out = $("#blCheckOut");
    try {
      const hit = await api.call("checkAddress", { addr });
      out.innerHTML = hit ? `<span style="color:var(--hot)">${icon("ban")} ${esc(addr)} steht auf „${esc(hit)}“ und wird gesperrt.</span>` : `<span style="color:var(--good)">${icon("check")} ${esc(addr)} steht auf keiner Liste.</span>`;
    } catch (e) { out.innerHTML = `<span style="color:var(--warn)">${esc(errText(e))}</span>`; }
  };
  $("#blCheckBtn").onclick = check;
  $("#blCheck").onkeydown = (e) => { if (e.key === "Enter") check(); };
  drawLists();
  let tick = 0;
  // Während des Ladens alle 2 s, sonst alle 20 s aktualisieren
  every(2000, () => { tick++; if ($("#blLists")?.innerHTML.includes("wird geladen") || $("#blUpdate")?.disabled || tick % 10 === 0) drawLists(); });
}

function quietText() {
  const q = S.quiet;
  if (q?.manualUntil) return `Aktiv bis ${new Date(q.manualUntil).toLocaleTimeString("de-DE", { hour: "2-digit", minute: "2-digit" })} Uhr – auch ohne Vollbild. Geht auch über das Infobereich-Symbol.`;
  if (q?.active) return "Gerade aktiv, weil ein Programm im Vollbild läuft.";
  return "Zum Beispiel für ein Spiel im Fenstermodus. Auch über das Infobereich-Symbol.";
}

function setTheme(t) {
  localStorage.setItem("tw-theme", t);
  document.documentElement.dataset.theme = t;
}

// ───────────────────────────── Modus-Menü ─────────────────────────────

function modeMenu() {
  const old = $("#modeMenu");
  if (old) { old.remove(); return; }
  const chip = $("#modeChip").getBoundingClientRect();
  const m = h(`<div id="modeMenu" class="card" style="position:fixed;z-index:70;top:${chip.bottom + 6}px;right:${window.innerWidth - chip.right}px;width:280px;padding:6px;box-shadow:var(--shadow)"></div>`);
  m.innerHTML = ["ask", "allowMost", "learn", "lockdown", "off"].map((k) => `<button class="nav-item" style="width:100%;height:auto;padding:9px 10px;--mc:${MODE_INFO[k].color}" data-mode="${k}"><span class="dot"></span><div style="display:flex;flex-direction:column;align-items:flex-start;white-space:normal"><b style="color:var(--text)">${MODE_INFO[k].label}</b><span style="font-size:12px">${modeShort(k)}</span></div></button>`).join("");
  document.body.appendChild(m);
  $$("[data-mode]", m).forEach((b) => (b.onclick = () => { m.remove(); setMode(b.dataset.mode); }));
  setTimeout(() => document.addEventListener("click", function off(e) { if (!m.contains(e.target)) { m.remove(); document.removeEventListener("click", off); } }), 0);
}

// ───────────────────────────── Schnellsuche (Strg+K) ─────────────────────────────

const QS = { data: null, loadedAt: 0, items: [], sel: 0 };

/** Feste Einträge: Seiten, Einstellungsbereiche und Befehle. */
function qsStatic() {
  const pages = [...PAGES, { id: "settings", label: "Einstellungen", icon: "settings" }].map((p) => ({ group: "Seiten", icon: p.icon, label: p.label, sub: "Seite öffnen", run: () => go(p.id) }));
  const sections = [
    ["Blocklisten", "Schad-Server sperren, Listen aktualisieren, Adresse prüfen", "blocklists"],
    ["Spielmodus", "Nachfragen bei Vollbild zurückhalten", "quietFullscreen"],
    ["Verdachts-Hinweise", "Verdächtige Programme erkennen", "suspicion"],
    ["Netzwerk-Profile", "Modus je Netzwerk", "npAdd"],
    ["Hash-Schutz", "Veränderte Programme erkennen", "hashCheck"],
  ].map(([label, sub, anchor]) => ({ group: "Einstellungen", icon: "settings", label, sub, run: () => { go("settings"); setTimeout(() => { const el = $(`[data-key=${anchor}]`) || $(`#${anchor}`); el?.closest(".card")?.scrollIntoView({ behavior: "smooth", block: "start" }); }, 350); } }));
  const modes = ["ask", "allowMost", "learn", "lockdown", "off"].map((m) => ({ group: "Befehle", icon: m, label: `Modus: ${MODE_INFO[m].label}`, sub: modeShort(m), run: () => setMode(m) }));
  const cmds = [
    { group: "Befehle", icon: "game", label: S.quiet?.manualUntil ? "Spielmodus beenden" : "Spielmodus für 1 Stunde", sub: "Nachfragen und Warnungen sammeln", run: async () => { await api.invoke("set_quiet", { minutes: S.quiet?.manualUntil ? 0 : 60 }); setTimeout(pollStatus, 300); } },
    { group: "Befehle", icon: "refresh", label: "Blocklisten jetzt aktualisieren", sub: "Listen neu herunterladen", run: () => act(() => api.call("updateBlocklists"), "Listen werden geladen") },
    { group: "Befehle", icon: "backup", label: "Schnappschuss anlegen", sub: "Aktuelle Firewall sichern", run: () => act(() => api.call("createSnapshot", { label: "Von Hand (Schnellsuche)" }), "Schnappschuss angelegt") },
    { group: "Befehle", icon: "plus", label: "Neue Regel", sub: "Regel-Editor öffnen", run: () => { go("rules"); setTimeout(() => openRuleEditor(null, {}), 300); } },
    { group: "Befehle", icon: "ask", label: "Offene Nachfragen zeigen", sub: "Nachfrage-Fenster öffnen", run: () => api.invoke("open_prompts") },
  ];
  return [...pages, ...sections, ...modes, ...cmds];
}

/** Programme, Regeln und Adressen beim Dienst holen (höchstens alle 20 s neu). */
async function qsLoad() {
  if (QS.data && Date.now() - QS.loadedAt < 20000) return QS.data;
  const [rules, conns, log] = await Promise.all([
    S.rules ? Promise.resolve(S.rules) : api.call("rules").catch(() => []),
    api.call("connections").catch(() => []),
    api.call("log", { since: 0, limit: 3000 }).catch(() => []),
  ]);
  const progs = new Map();
  const addProg = (p, why) => {
    if (!/\\/.test(p || "")) return;
    const k = normPath(p);
    const e = progs.get(k) || { path: p, why: new Set() };
    e.why.add(why);
    progs.set(k, e);
  };
  rules.forEach((r) => addProg(r.app, "Regeln"));
  conns.forEach((c) => addProg(c.app, "verbunden"));
  log.forEach((e) => addProg(e.app, "im Protokoll"));
  const addrs = new Map();
  const addAddr = (addr, host, from) => {
    if (!addr || addr === "0.0.0.0" || addr === "::" || addr.startsWith("127.") || addr === "::1") return;
    const e = addrs.get(addr) || { addr, host: null, from };
    if (host) e.host = host;
    if (from === "live") e.from = "live";
    addrs.set(addr, e);
  };
  conns.forEach((c) => addAddr(c.remoteAddr, c.host, "live"));
  log.forEach((e) => addAddr(e.remoteAddr, e.host, "log"));
  QS.data = { rules, progs: [...progs.values()], addrs: [...addrs.values()] };
  QS.loadedAt = Date.now();
  return QS.data;
}

function qsMatch(q, ...fields) {
  // Alle Wörter der Suche müssen vorkommen; Treffer am Anfang des ersten Feldes zählen mehr.
  const words = q.split(/\s+/).filter(Boolean);
  const hay = fields.map((x) => String(x || "").toLowerCase());
  const all = hay.join(" ");
  if (!words.every((w) => all.includes(w))) return 0;
  return hay[0].startsWith(words[0]) ? 3 : hay[0].includes(words[0]) ? 2 : 1;
}

function qsSearch(q) {
  q = q.trim().toLowerCase();
  const stat = qsStatic();
  if (!q) return stat.filter((x) => x.group === "Seiten" || x.group === "Befehle").slice(0, 20);
  const res = [];
  const add = (list, max) => res.push(...list.filter((x) => x.score > 0).sort((a, b) => b.score - a.score).slice(0, max));
  add(stat.map((x) => ({ ...x, score: qsMatch(q, x.label, x.sub) })), 6);
  const d = QS.data;
  if (d) {
    add(d.progs.map((p) => ({ group: "Programme", icon: "app", path: p.path, label: fileName(p.path), sub: `${p.path} · ${[...p.why].join(", ")}`, score: qsMatch(q, fileName(p.path), p.path), run: () => openProgram(p.path) })), 8);
    add(d.rules.map((r) => ({ group: "Regeln", icon: r.action === "block" ? "ban" : "check", label: r.display, sub: `${r.action === "allow" ? "Erlauben" : "Blockieren"} · ${r.direction === "in" ? "eingehend" : "ausgehend"}${r.app ? ` · ${fileName(r.app)}` : ""}`, score: qsMatch(q, r.display, r.app, r.service, r.remotePorts),
      run: () => { if (isBlocklistRule(r)) { go("settings"); return; } go("rules"); setTimeout(() => openRuleEditor(r), 300); } })), 6);
    add(d.addrs.map((a) => ({ group: "Adressen", icon: "globe", label: a.host || a.addr, sub: `${a.host ? a.addr + " · " : ""}${a.from === "live" ? "offene Verbindung" : "im Protokoll"}`, score: qsMatch(q, a.host, a.addr),
      run: () => { if (a.from === "live") { S.connFilter.q = a.addr; go("live"); } else { S.logFilter.q = a.addr; go("log"); } } })), 6);
  }
  return res;
}

async function openQuickSearch() {
  if ($("#qs")) { $("#qsIn").select(); return; }
  closeDrawer();
  const box = h(`<div id="qs" class="qs-backdrop"><div class="qs">
      <div class="qs-input">${icon("search")}<input id="qsIn" placeholder="Programm, Regel, Adresse oder Befehl …" autocomplete="off" spellcheck="false"><kbd>Esc</kbd></div>
      <div class="qs-list" id="qsList"></div>
      <div class="qs-foot"><span><kbd>↑</kbd><kbd>↓</kbd> wählen</span><span><kbd>Enter</kbd> öffnen</span><span id="qsState"></span></div>
    </div></div>`);
  document.body.appendChild(box);
  const input = $("#qsIn");
  const close = () => box.remove();
  const draw = () => {
    QS.items = qsSearch(input.value);
    QS.sel = Math.min(QS.sel, Math.max(0, QS.items.length - 1));
    let last = "";
    $("#qsList").innerHTML = QS.items.length
      ? QS.items.map((x, i) => {
          const g = x.group !== last ? `<div class="qs-group">${esc(x.group)}</div>` : "";
          last = x.group;
          const ic = x.path ? appIcon(x.path) : `<span class="app-icon">${icon(x.icon || "chev")}</span>`;
          return `${g}<div class="qs-item ${i === QS.sel ? "sel" : ""}" data-i="${i}">${ic}<div class="grow" style="min-width:0"><div class="ellipsis">${esc(x.label)}</div><div class="app-path ellipsis">${esc(x.sub || "")}</div></div></div>`;
        }).join("")
      : `<div class="empty" style="padding:22px">${icon("search")}Nichts gefunden</div>`;
    $$("#qsList .qs-item").forEach((el) => {
      el.onmouseenter = () => { QS.sel = +el.dataset.i; $$("#qsList .qs-item").forEach((x) => x.classList.toggle("sel", x === el)); };
      el.onclick = () => pick(+el.dataset.i);
    });
  };
  const pick = (i) => {
    const x = QS.items[i];
    if (!x) return;
    close();
    x.run();
  };
  input.oninput = () => { QS.sel = 0; draw(); };
  input.onkeydown = (e) => {
    if (e.key === "Escape") { e.preventDefault(); close(); }
    else if (e.key === "ArrowDown") { e.preventDefault(); QS.sel = Math.min(QS.items.length - 1, QS.sel + 1); draw(); $("#qsList .sel")?.scrollIntoView({ block: "nearest" }); }
    else if (e.key === "ArrowUp") { e.preventDefault(); QS.sel = Math.max(0, QS.sel - 1); draw(); $("#qsList .sel")?.scrollIntoView({ block: "nearest" }); }
    else if (e.key === "Enter") { e.preventDefault(); pick(QS.sel); }
  };
  box.onclick = (e) => { if (e.target === box) close(); };
  QS.sel = 0;
  draw();
  input.focus();
  $("#qsState").textContent = QS.data ? "" : "lädt Programme und Regeln …";
  await qsLoad().catch(() => null);
  if ($("#qs")) { $("#qsState").textContent = ""; draw(); }
}

// ───────────────────────────── Start ─────────────────────────────

(function init() {
  setTheme(localStorage.getItem("tw-theme") || "dark");
  if (localStorage.getItem("tw-collapsed")) $("#app").classList.add("collapsed");
  const start = location.hash.slice(1);
  if (start.startsWith("program:")) {
    S.program = decodeURIComponent(start.slice(8));
    S.page = "program";
    S.prevPage = "live";
  } else if (start === "settings" || PAGES.some((p) => p.id === start)) S.page = start;
  try { Object.assign(S.ruleFilter, JSON.parse(localStorage.getItem("tw-rulefilter") || "{}"), { q: "" }); } catch {}
  // Programmnamen überall anklickbar: öffnet die Programm-Ansicht (vor anderen Klick-Handlern, z. B. Gruppe aufklappen)
  document.addEventListener("click", (e) => {
    const a = e.target.closest("[data-prog]");
    if (!a) return;
    e.preventDefault();
    e.stopPropagation();
    openProgram(a.dataset.prog);
  }, true);
  $("#qsBtn").onclick = openQuickSearch;
  const w = api.win();
  $("#winMin").onclick = () => w?.minimize();
  $("#winMax").onclick = () => w?.toggleMaximize();
  // Schließen beendet das Fenster samt WebView (spart mehrere hundert MB); Torwacht bleibt im Infobereich.
  $("#winClose").onclick = () => (w ? w.close() : null);
  $("#modeChip").onclick = (e) => { e.stopPropagation(); modeMenu(); };
  api.listen("navigate", (p) => go(p));
  api.listen("notice", (n) => toast(n.title, n.text, n.level === "warn" ? "warn" : "info"));
  document.addEventListener("keydown", (e) => {
    if (e.ctrlKey && e.key.toLowerCase() === "k") { e.preventDefault(); openQuickSearch(); return; }
    if ($("#qs")) return; // die Schnellsuche behandelt ihre Tasten selbst
    if (e.key === "Escape") { closeDrawer(); $("#modalBackdrop").classList.remove("show"); }
    if (e.ctrlKey && e.key.toLowerCase() === "f") { const s = $(".content input[type=search]"); if (s) { e.preventDefault(); s.focus(); } }
    // Alt+← in der Programm-Ansicht: zurück
    if (e.altKey && e.key === "ArrowLeft" && S.page === "program") go(S.prevPage || "live");
  });
  renderNav();
  renderTitle();
  pollStatus().then(render);
  setInterval(() => { if (!document.hidden) pollStatus(); }, 2000);
  // Nach dem Wiederherstellen sofort aktualisieren statt bis zu 2 s zu warten
  document.addEventListener("visibilitychange", () => { if (!document.hidden) pollStatus(); });
})();
