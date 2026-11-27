// Torwacht – Nachfrage-Fenster (unten rechts, über allen Fenstern).
"use strict";

const P = { list: [], index: 0, target: "app", duration: "always", busy: false, quiet: null };

const DURATIONS = [
  ["always", "Immer"],
  ["60", "1 Stunde"],
  ["reboot", "Bis Neustart"],
  ["5", "5 Minuten"],
];

async function load() {
  try {
    let list = await api.call("prompts");
    // Spielmodus: Nur die Nachfrage des Spiels zeigen, der Rest wartet bis danach.
    P.quiet = await api.invoke("quiet_state").catch(() => null);
    if (P.quiet?.active && P.quiet.focusApp) {
      const f = P.quiet.focusApp.toLowerCase();
      list = list.filter((p) => String(p.event?.app || p.app?.path || "").toLowerCase() === f);
    }
    const curId = P.list[P.index]?.id;
    P.list = list.sort((a, b) => a.time - b.time);
    const keep = P.list.findIndex((p) => p.id === curId);
    if (keep >= 0) P.index = keep;
    else {
      P.index = Math.min(P.index, Math.max(0, P.list.length - 1));
      P.target = "app";
      P.duration = "always";
    }
    draw();
  } catch (e) {
    $("#pMain").innerHTML = `<div class="banner hot">${icon("warn", "lead")}<div class="grow"><b>${L("Dienst nicht erreichbar")}</b><span>${esc(errText(e))}</span></div></div>`;
    $("#pFoot").innerHTML = "";
  }
}

function sigBadge(sig) {
  if (sig.valid && sig.signer) return `<span class="pill good sig">${icon("check")} ${esc(sig.signer)}</span>`;
  if (sig.signer) return `<span class="pill warn sig">${icon("warn")} ${L("Signatur ungültig: {s}", { s: esc(sig.signer) })}</span>`;
  return `<span class="pill warn sig">${icon("warn")} ${L("Nicht signiert")}</span>`;
}

function draw() {
  const p = P.list[P.index];
  const n = P.list.length;
  const gaming = P.quiet?.active && P.quiet.focusApp ? `<span class="pill violet" title="${L("Andere Nachfragen warten, bis das Vollbild endet")}">${L("Spielmodus")}</span>` : "";
  $("#pQueue").innerHTML = (n > 1
    ? `<button class="btn ghost small icon" id="qPrev" ${P.index === 0 ? "disabled" : ""}>‹</button><span>${L("{i} von {n}", { i: P.index + 1, n })}</span><button class="btn ghost small icon" id="qNext" ${P.index >= n - 1 ? "disabled" : ""}>›</button>`
    : "") + gaming;
  $("#qPrev")?.addEventListener("click", () => { P.index--; P.target = "app"; draw(); });
  $("#qNext")?.addEventListener("click", () => { P.index++; P.target = "app"; draw(); });
  if (!p) {
    $("#pTitle").textContent = "Torwacht";
    $("#pMain").innerHTML = P.quiet?.active
      ? `<div class="empty" style="margin:auto">${icon("check")}${L("Erledigt. Weitere Nachfragen warten, bis du fertig gespielt hast.")}</div>`
      : `<div class="empty" style="margin:auto">${icon("check")}${L("Keine offenen Nachfragen.")}</div>`;
    $("#pFoot").innerHTML = "";
    setTimeout(() => api.invoke("hide_prompt"), 900);
    return;
  }
  if (p.kind.kind === "changed") return drawChanged(p);
  const ev = p.event;
  const out = ev.direction === "out";
  const sus = p.app.suspicion || { level: "none", reasons: [] };
  const danger = sus.level === "danger";
  const flagged = sus.level !== "none";
  document.documentElement.style.setProperty("--pc", flagged ? (danger ? "var(--hot)" : "var(--warn)") : out ? "var(--a2)" : "var(--warn)");
  $("#pTitle").textContent = L(p.active ? "Verdächtiges Programm im Netz" : flagged ? "Verdächtige Verbindung" : out ? "Neue ausgehende Verbindung" : "Eingehende Verbindung");
  const target = endpoint(ev.remoteAddr, ev.remotePort);
  const services = p.app.services || [];
  const targets = [
    ["app", L("Ganzes Programm"), L("alle Ziele")],
    ["remote", L("Nur {x}", { x: ev.host ? esc(ev.host) : esc(target) }), ev.host ? esc(target) : ""],
    ["port", L("Nur Port {p}", { p: out ? ev.remotePort : ev.localPort }), protoLabel(ev.protocol)],
    ...services.map((s) => ["svc:" + s, L("Nur Dienst {s}", { s: esc(s) }), L("im Hostprozess")]),
  ];
  if (!["tcp", "udp"].includes(ev.protocol)) targets.splice(2, 1);
  $("#pMain").innerHTML = `
    <div class="p-app">${appIcon(ev.app, "big")}<div class="grow"><h2>${esc(p.app.title || fileName(ev.app))}</h2><div class="path">${esc(ev.app)}</div>
      <div class="row" style="margin-top:6px;gap:8px">${sigBadge(p.app.signature)}<button class="btn small" id="pScan" style="height:24px;font-size:12px">${icon("shield")} ${L("Mit Defender prüfen")}</button></div>
      <div id="pScanResult" style="font-size:12.5px;white-space:pre-line;margin-top:4px"></div></div></div>
    ${flagged ? `<div class="banner ${danger ? "hot" : ""}" style="margin:0">${icon("warn", "lead")}<div class="grow"><b>${L(danger ? "Gefahr: wahrscheinlich Schadsoftware" : "Verdächtig")}</b>${susReasons(sus).map((r) => `<span style="display:block">${esc(r)}</span>`).join("")}${p.active ? `<span style="display:block;margin-top:4px">${L("<b style=\"display:inline\">Die Verbindung besteht bereits.</b> Blockieren trennt sie.")}</span>` : ""}</div></div>` : ""}

    <dl class="p-details">
      <dt>${L(out ? "Ziel" : "Von")}</dt><dd><b>${esc(ev.host || ev.remoteAddr)}</b>${ev.country ? ` ${ccPill(ev.country)} <span class="faint">${esc(countryName(ev.country))}</span>` : ""}${ev.host ? ` <span class="faint mono">${esc(ev.remoteAddr)}</span>` : ""}</dd>
      <dt>Port</dt><dd><span class="mono">${out ? ev.remotePort : L("{p} (lokal)", { p: ev.localPort })}</span> · ${protoLabel(ev.protocol)} · ${L("{n}× seit {t}", { n: p.attempts, t: fmtTime(p.time) })}</dd>
      ${services.length ? `<dt>${L("Dienste")}</dt><dd>${services.map(esc).join(", ")}</dd>` : ""}
      ${p.otherTargets.length ? `<dt>${L("Auch")}</dt><dd class="mono" style="font-size:12px">${p.otherTargets.slice(0, 2).map(esc).join(", ")}${p.otherTargets.length > 2 ? ` <span class="faint">+${p.otherTargets.length - 2}</span>` : ""}</dd>` : ""}
    </dl>
    <div class="p-options">
      <div class="opt-label">${L("Gilt für")}</div>
      <div class="radio-list" id="pTargets">${targets.map(([v, l, s]) => `<label class="${P.target === v ? "on" : ""}"><input type="radio" name="t" value="${v}" ${P.target === v ? "checked" : ""}>${l}<small>${s}</small></label>`).join("")}</div>
      <div class="opt-label">${L("Wie lange")}</div>
      <div class="seg" id="pDur" style="align-self:flex-start">${DURATIONS.map(([v, l]) => `<button data-v="${v}" class="${P.duration === v ? "on" : ""}">${L(l)}</button>`).join("")}</div>
    </div>`;
  $$("#pTargets input").forEach((r) => (r.onchange = () => { P.target = r.value; $$("#pTargets label").forEach((l) => l.classList.toggle("on", l.contains(r))); }));
  $$("#pDur button").forEach((b) => (b.onclick = () => { P.duration = b.dataset.v; $$("#pDur button").forEach((x) => x.classList.toggle("on", x === b)); }));
  // Bei Verdacht: Blockieren ist die Hauptaktion, Erlauben braucht einen zweiten Klick.
  $("#pFoot").innerHTML = flagged
    ? `<div class="main-actions"><button class="btn" id="pAllow">${icon("check")} ${L("Trotzdem erlauben")}</button><button class="btn bad" id="pBlock">${icon("ban")} ${L("Blockieren")}</button></div>
       <div class="sub-actions"><button class="btn ghost small" id="pIgnore" title="${L("Keine Regel anlegen, bis zum Dienstneustart nicht mehr fragen")}">${L("Ignorieren")}</button><button class="btn ghost small" id="pOpen">${L("In Torwacht öffnen")}</button><button class="btn ghost small" id="pLater">${L("Später")}</button></div>`
    : `<div class="main-actions"><button class="btn bad" id="pBlock">${icon("ban")} ${L("Blockieren")}</button><button class="btn good" id="pAllow">${icon("check")} ${L("Erlauben")}</button></div>
       <div class="sub-actions"><button class="btn ghost small" id="pIgnore" title="${L("Keine Regel anlegen, bis zum Dienstneustart nicht mehr fragen")}">${L("Ignorieren")}</button><button class="btn ghost small" id="pOpen">${L("In Torwacht öffnen")}</button><button class="btn ghost small" id="pLater">${L("Später")}</button></div>`;
  let armed = false;
  $("#pAllow").onclick = () => {
    if (flagged && !armed) {
      armed = true;
      $("#pAllow").innerHTML = `${icon("warn")} ${L("Wirklich erlauben?")}`;
      $("#pAllow").classList.add("good");
      return;
    }
    decide("allow");
  };
  $("#pScan").onclick = () => scanWithDefender(ev.app);
  $("#pBlock").onclick = () => decide("block");
  $("#pIgnore").onclick = () => decide("block", true);
  $("#pLater").onclick = later;
  $("#pOpen").onclick = () => api.invoke("show_main", { page: "program:" + encodeURIComponent(ev.app) });
}

function drawChanged(p) {
  const { old: o, new: nw } = p.kind;
  document.documentElement.style.setProperty("--pc", "var(--hot)");
  $("#pTitle").textContent = L("Programm hat sich verändert");
  const row = (label, a, b) => `<span class="h">${label}</span><span class="sel">${a}</span><span class="sel">${b}</span>`;
  $("#pMain").innerHTML = `
    <div class="p-app">${appIcon(p.app.path, "big")}<div class="grow"><h2>${esc(p.app.title)}</h2><div class="path">${esc(p.app.path)}</div></div></div>
    <div class="banner hot" style="margin:0">${icon("warn", "lead")}<div class="grow"><b>${L("Die Programmdatei ist nicht mehr dieselbe")}</b><span>${L("Die Freigabe ist ausgesetzt. Bei einem Update, das du selbst installiert hast, kannst du sie fortsetzen.")}</span></div></div>
    <div class="compare">
      <span></span><span class="h">${L("Vorher")}</span><span class="h">${L("Jetzt")}</span>
      ${row(L("Herausgeber"), o.signature.signer ? esc(o.signature.signer) : "–", nw.signature.signer ? esc(nw.signature.signer) : `<span style="color:var(--warn)">${L("nicht signiert")}</span>`)}
      ${row(L("Signatur"), o.signature.valid ? L("gültig") : "–", nw.signature.valid ? L("gültig") : `<span style="color:var(--hot)">${L("ungültig/fehlt")}</span>`)}
      ${row(L("Größe"), fmtBytes(o.size), fmtBytes(nw.size))}
      ${row("SHA-256", `<span class="mono">${esc(o.sha256.slice(0, 12))}…</span>`, `<span class="mono">${esc(nw.sha256.slice(0, 12))}…</span>`)}
    </div>`;
  $("#pFoot").innerHTML = `
    <div class="main-actions"><button class="btn bad" id="pBlock">${icon("ban")} ${L("Blockieren")}</button><button class="btn good" id="pAllow">${icon("check")} ${L("Weiter erlauben")}</button></div>
    <div class="sub-actions"><span></span><button class="btn ghost small" id="pLater">${L("Später")}</button></div>`;
  $("#pAllow").onclick = () => decide("allow");
  $("#pBlock").onclick = () => decide("block");
  $("#pLater").onclick = later;
}

async function scanWithDefender(path) {
  const btn = $("#pScan");
  const out = $("#pScanResult");
  btn.disabled = true;
  btn.innerHTML = `${icon("clock")} ${L("Prüft …")}`;
  out.textContent = "";
  try {
    const r = await api.call("defenderScan", { path });
    out.style.color = r.threat ? "var(--hot)" : r.clean ? "var(--good)" : "var(--warn)";
    out.textContent = r.message;
    btn.innerHTML = `${icon(r.threat ? "warn" : r.clean ? "check" : "info")} ${L(r.threat ? "Bedrohung!" : r.clean ? "Sauber" : "Nicht geprüft")}`;
  } catch (e) {
    out.style.color = "var(--warn)";
    out.textContent = errText(e);
    btn.innerHTML = `${icon("shield")} ${L("Mit Defender prüfen")}`;
    btn.disabled = false;
  }
}

async function decide(action, ignore = false) {
  if (P.busy) return;
  const p = P.list[P.index];
  if (!p) return;
  let target = { kind: "app" };
  if (P.target === "remote") target = { kind: "remote" };
  else if (P.target === "port") target = { kind: "port" };
  else if (P.target.startsWith("svc:")) target = { kind: "service", name: P.target.slice(4) };
  const duration = P.duration === "always" ? { kind: "always" } : P.duration === "reboot" ? { kind: "untilReboot" } : { kind: "minutes", minutes: +P.duration };
  P.busy = true;
  $$("#pFoot button").forEach((b) => (b.disabled = true));
  try {
    await api.call("decide", { id: p.id, decision: { action, duration, target, ignore } });
    P.target = "app";
    P.duration = "always";
    await load();
  } catch (e) {
    toast(L("Das hat nicht geklappt"), errText(e), "bad");
    $$("#pFoot button").forEach((b) => (b.disabled = false));
  } finally {
    P.busy = false;
  }
}

function later() {
  api.invoke("hide_prompt");
}

(function init() {
  document.documentElement.dataset.theme = localStorage.getItem("tw-theme") || "dark";
  $("#pClose").onclick = later;
  api.listen("prompts-changed", load);
  document.addEventListener("keydown", (e) => { if (e.key === "Escape") later(); });
  initLang().then(load);
  setInterval(() => { if (!document.hidden) load(); }, 4000);
})();
