// Gemeinsame Helfer für Hauptfenster und Nachfrage-Fenster.
"use strict";

const T = window.__TAURI__ || null;

const api = {
  /** Anfrage an den Dienst (siehe torwacht_core::ipc::Request). */
  call(cmd, args = {}) {
    if (!T) return window.__mock.call({ cmd, ...args });
    return T.core.invoke("call", { req: { cmd, ...args } });
  },
  invoke(name, args = {}) {
    if (!T) return window.__mock.invoke(name, args);
    return T.core.invoke(name, args);
  },
  listen(event, cb) {
    if (T) T.event.listen(event, (e) => cb(e.payload));
  },
  win() {
    return T ? T.window.getCurrentWindow() : null;
  },
};

const $ = (sel, root = document) => root.querySelector(sel);
const $$ = (sel, root = document) => Array.from(root.querySelectorAll(sel));

function esc(s) {
  return String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}

function h(html) {
  const t = document.createElement("template");
  t.innerHTML = html.trim();
  return t.content.firstElementChild;
}

const ICONS = {
  shield: '<path d="M12 3l8 3v6c0 4.5-3.2 8-8 9-4.8-1-8-4.5-8-9V6z"/>',
  ask: '<path d="M12 3l8 3v6c0 4.5-3.2 8-8 9-4.8-1-8-4.5-8-9V6z"/><path d="M9.8 9.6a2.3 2.3 0 0 1 4.4.9c0 1.5-2.2 1.9-2.2 3.2"/><path d="M12 16.6h.01"/>',
  allowMost: '<path d="M12 3l8 3v6c0 4.5-3.2 8-8 9-4.8-1-8-4.5-8-9V6z"/><path d="M8.5 12.2l2.4 2.4 4.8-5"/>',
  learn: '<path d="M3 9l9-5 9 5-9 5z"/><path d="M7 11.3V16c0 1.2 2.2 2.6 5 2.6s5-1.4 5-2.6v-4.7"/><path d="M21 9v5"/>',
  lockdown: '<rect x="5" y="10.5" width="14" height="10" rx="2.5"/><path d="M8 10.5V8a4 4 0 0 1 8 0v2.5"/><path d="M12 14.5v2.5"/>',
  off: '<path d="M12 3v8"/><path d="M6.4 6.6a8 8 0 1 0 11.2 0"/>',
  overview: '<rect x="3" y="3" width="7.5" height="9" rx="2"/><rect x="13.5" y="3" width="7.5" height="5.5" rx="2"/><rect x="3" y="15" width="7.5" height="6" rx="2"/><rect x="13.5" y="11.5" width="7.5" height="9.5" rx="2"/>',
  live: '<path d="M3 12h4l3 7 4-14 3 7h4"/>',
  log: '<path d="M8 6h13M8 12h13M8 18h13"/><path d="M3.5 6h.01M3.5 12h.01M3.5 18h.01"/>',
  rules: '<path d="M4 6h10M4 12h16M4 18h7"/><circle cx="17" cy="6" r="2.2"/><circle cx="14" cy="18" r="2.2"/>',
  watch: '<path d="M2.5 12s3.5-6.5 9.5-6.5S21.5 12 21.5 12 18 18.5 12 18.5 2.5 12 2.5 12z"/><circle cx="12" cy="12" r="3"/>',
  broom: '<path d="M14.5 3.5l6 6"/><path d="M17.5 6.5l-6.8 6.8"/><path d="M10.7 13.3c-2.2-.8-4.8.2-6.2 2.6L3 18.5 5.5 21l2.6-1.5c2.4-1.4 3.4-4 2.6-6.2z"/>',
  backup: '<path d="M4 7c0-1.7 3.6-3 8-3s8 1.3 8 3-3.6 3-8 3-8-1.3-8-3z"/><path d="M4 7v10c0 1.7 3.6 3 8 3s8-1.3 8-3V7"/><path d="M4 12c0 1.7 3.6 3 8 3s8-1.3 8-3"/>',
  settings: '<circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.7 1.7 0 0 0 .3 1.8l.1.1a2 2 0 1 1-2.8 2.8l-.1-.1a1.7 1.7 0 0 0-1.8-.3 1.7 1.7 0 0 0-1 1.5V21a2 2 0 1 1-4 0v-.1a1.7 1.7 0 0 0-1.1-1.5 1.7 1.7 0 0 0-1.8.3l-.1.1a2 2 0 1 1-2.8-2.8l.1-.1a1.7 1.7 0 0 0 .3-1.8 1.7 1.7 0 0 0-1.5-1H3a2 2 0 1 1 0-4h.1a1.7 1.7 0 0 0 1.5-1.1 1.7 1.7 0 0 0-.3-1.8l-.1-.1a2 2 0 1 1 2.8-2.8l.1.1a1.7 1.7 0 0 0 1.8.3H9a1.7 1.7 0 0 0 1-1.5V3a2 2 0 1 1 4 0v.1a1.7 1.7 0 0 0 1 1.5 1.7 1.7 0 0 0 1.8-.3l.1-.1a2 2 0 1 1 2.8 2.8l-.1.1a1.7 1.7 0 0 0-.3 1.8V9a1.7 1.7 0 0 0 1.5 1H21a2 2 0 1 1 0 4h-.1a1.7 1.7 0 0 0-1.5 1z"/>',
  search: '<circle cx="11" cy="11" r="6.5"/><path d="M16 16l4.5 4.5"/>',
  plus: '<path d="M12 5v14M5 12h14"/>',
  trash: '<path d="M4 7h16"/><path d="M9.5 7V4.5h5V7"/><path d="M6.5 7l1 13h9l1-13"/>',
  edit: '<path d="M4 20h4L19 9l-4-4L4 16z"/><path d="M13.5 6.5l4 4"/>',
  x: '<path d="M6 6l12 12M18 6L6 18"/>',
  check: '<path d="M5 12.5l4.5 4.5L19 7.5"/>',
  undo: '<path d="M9 14L4 9l5-5"/><path d="M4 9h10.5a5.5 5.5 0 0 1 0 11H11"/>',
  warn: '<path d="M12 3.5L2.5 20h19z"/><path d="M12 10v4.5"/><path d="M12 17.5h.01"/>',
  info: '<circle cx="12" cy="12" r="9"/><path d="M12 11v5.5"/><path d="M12 7.6h.01"/>',
  out: '<path d="M7 17L17 7"/><path d="M8 7h9v9"/>',
  in: '<path d="M17 7L7 17"/><path d="M16 17H7V8"/>',
  chev: '<path d="M9 6l6 6-6 6"/>',
  app: '<rect x="3.5" y="4.5" width="17" height="15" rx="2.5"/><path d="M3.5 8.5h17"/>',
  globe: '<circle cx="12" cy="12" r="9"/><path d="M3 12h18"/><path d="M12 3c2.5 2.6 3.8 5.6 3.8 9s-1.3 6.4-3.8 9c-2.5-2.6-3.8-5.6-3.8-9S9.5 5.6 12 3z"/>',
  wifi: '<path d="M2.5 9a14 14 0 0 1 19 0"/><path d="M5.8 12.4a9.2 9.2 0 0 1 12.4 0"/><path d="M9 15.7a4.5 4.5 0 0 1 6 0"/><path d="M12 19h.01"/>',
  ban: '<circle cx="12" cy="12" r="9"/><path d="M5.6 5.6l12.8 12.8"/>',
  download: '<path d="M12 4v11"/><path d="M7 10.5l5 5 5-5"/><path d="M5 20h14"/>',
  upload: '<path d="M12 16V5"/><path d="M7 9.5l5-5 5 5"/><path d="M5 20h14"/>',
  clock: '<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3.5 2"/>',
  key: '<circle cx="8" cy="15" r="4"/><path d="M11 12l9-9"/><path d="M16 7l3 3"/>',
  collapse: '<rect x="3" y="4" width="18" height="16" rx="3"/><path d="M9 4v16"/>',
  plug: '<path d="M9 7V3M15 7V3"/><path d="M6 7h12v4a6 6 0 0 1-12 0z"/><path d="M12 17v4"/>',
  refresh: '<path d="M20 12a8 8 0 1 1-2.3-5.6"/><path d="M20 4v5h-5"/>',
  chart: '<path d="M4 20V11"/><path d="M10 20V5"/><path d="M16 20v-6"/><path d="M21 20H3"/>',
  pulse: '<circle cx="12" cy="12" r="2.5"/><path d="M6.3 6.3a8 8 0 0 0 0 11.4M17.7 6.3a8 8 0 0 1 0 11.4"/><path d="M3.5 3.5a12 12 0 0 0 0 17M20.5 3.5a12 12 0 0 1 0 17"/>',
  game: '<path d="M7.5 7h9a5 5 0 0 1 4.9 6l-.6 3a2.6 2.6 0 0 1-4.5 1.2L14.6 15H9.4l-1.7 2.2a2.6 2.6 0 0 1-4.5-1.2l-.6-3a5 5 0 0 1 4.9-6z"/><path d="M8 10v3M6.5 11.5h3"/><path d="M15.5 10.5h.01M17.5 12.5h.01"/>',
};

function icon(name, cls = "") {
  return `<svg viewBox="0 0 24 24" class="${cls}">${ICONS[name] || ""}</svg>`;
}

const modeEntry = (label, color, text) => ({ get label() { return L(label); }, color, get text() { return L(text); } });
const MODE_INFO = {
  ask: modeEntry("Nachfragen", "var(--mode-ask)", "Unbekannte Programme werden blockiert und Torwacht fragt nach, ob sie ins Netz dürfen."),
  allowMost: modeEntry("Vieles erlauben", "var(--mode-allowMost)", "Ausgehend ist alles erlaubt, nur deine Block-Regeln greifen. Bequem, aber weniger Kontrolle."),
  learn: modeEntry("Lernmodus", "var(--mode-learn)", "Alles ist erlaubt, und jedes Programm mit Verbindungen bekommt automatisch eine Freigabe. Ideal für die Einrichtung."),
  lockdown: modeEntry("Alles blockieren", "var(--mode-lockdown)", "Not-Aus: Der gesamte Verkehr ist gesperrt, ein- wie ausgehend – unabhängig von allen Regeln."),
  off: modeEntry("Aus", "var(--mode-off)", "Torwacht greift nicht ein: Windows-Standard, ausgehend erlaubt, keine Nachfragen und keine Wächter-Meldungen."),
};

function fmtBytes(n, perSec = false) {
  const u = perSec ? ["B/s", "KB/s", "MB/s", "GB/s"] : ["B", "KB", "MB", "GB", "TB"];
  let i = 0;
  n = Number(n) || 0;
  while (n >= 1024 && i < u.length - 1) { n /= 1024; i++; }
  return `${n >= 100 || i === 0 ? Math.round(n) : dec(n, 1)} ${u[i]}`;
}

function fmtTime(ms) {
  if (!ms) return "";
  const d = new Date(ms);
  const today = new Date();
  const same = d.toDateString() === today.toDateString();
  const t = d.toLocaleTimeString(locale(), { hour: "2-digit", minute: "2-digit", second: "2-digit" });
  return same ? t : `${d.toLocaleDateString(locale(), { day: "2-digit", month: "2-digit" })} ${t.slice(0, 5)}`;
}

function fmtDate(ms) {
  return new Date(ms).toLocaleString(locale(), { day: "2-digit", month: "2-digit", year: "numeric", hour: "2-digit", minute: "2-digit" });
}

function fmtRelative(sec) {
  const d = sec - Date.now() / 1000;
  if (d <= 0) return L("abgelaufen");
  if (d < 90) return L("noch {v} s", { v: Math.round(d) });
  if (d < 5400) return L("noch {v} min", { v: Math.round(d / 60) });
  return L("noch {v} h", { v: dec(d / 3600, 1) });
}

function fileName(p) {
  return String(p || "").split(/[\\/]/).pop();
}

function protoLabel(p) {
  if (p == null || p === "any") return L("Alle");
  if (typeof p === "object" && "other" in p) return `Prot. ${p.other}`;
  return { tcp: "TCP", udp: "UDP", icmp4: "ICMPv4", icmp6: "ICMPv6" }[p] || String(p);
}

function endpoint(addr, port) {
  if (!addr) return "";
  const a = addr.includes(":") ? `[${addr}]` : addr;
  return port ? `${a}:${port}` : a;
}

/** Programmsymbol: zwischengespeichert, Platzhalter bis es da ist. */
const iconCache = new Map();
function appIcon(path, cls = "") {
  const id = "ic" + Math.random().toString(36).slice(2, 9);
  const fallback = `<span class="app-icon ${cls}" id="${id}">${icon(/\\/.test(path || "") ? "app" : "globe")}</span>`;
  if (!path || !/\\/.test(path)) return fallback;
  const key = path.toLowerCase();
  const fill = (url) => {
    const el = document.getElementById(id);
    if (el && url) el.innerHTML = `<img src="${url}" alt="">`;
  };
  if (iconCache.has(key)) {
    const v = iconCache.get(key);
    if (typeof v === "string") return `<span class="app-icon ${cls}"><img src="${v}" alt=""></span>`;
    if (v && v.then) v.then((u) => setTimeout(() => fill(u)));
    return fallback;
  }
  const p = api.invoke("app_icon", { path }).catch(() => null).then((u) => {
    iconCache.set(key, u || null);
    return u;
  });
  iconCache.set(key, p);
  p.then((u) => setTimeout(() => fill(u)));
  return fallback;
}

/** Kleine Verlaufslinie als SVG. */
function sparkline(values, w = 120, hgt = 28) {
  const max = Math.max(1, ...values);
  const n = values.length;
  if (!n) return "";
  const step = w / Math.max(1, n - 1);
  const pts = values.map((v, i) => `${(i * step).toFixed(1)},${(hgt - 2 - (v / max) * (hgt - 4)).toFixed(1)}`);
  const id = "g" + Math.random().toString(36).slice(2, 8);
  return `<svg class="spark" viewBox="0 0 ${w} ${hgt}" preserveAspectRatio="none">
    <defs><linearGradient id="${id}" x1="0" x2="0" y1="0" y2="1"><stop offset="0" stop-color="var(--a2)" stop-opacity=".45"/><stop offset="1" stop-color="var(--a2)" stop-opacity="0"/></linearGradient></defs>
    <path d="M0,${hgt} L${pts.join(" L")} L${w},${hgt} Z" fill="url(#${id})"/>
    <path d="M${pts.join(" L")}" fill="none" stroke="var(--a1)" stroke-width="1.5" stroke-linejoin="round"/>
  </svg>`;
}

function toast(title, text = "", kind = "info") {
  const box = document.getElementById("toasts");
  if (!box) return;
  const ic = { info: "info", warn: "warn", bad: "warn", good: "check" }[kind] || "info";
  const el = h(`<div class="toast ${kind}">${icon(ic)}<div><b>${esc(title)}</b>${text ? `<span>${esc(text)}</span>` : ""}</div></div>`);
  box.appendChild(el);
  setTimeout(() => { el.style.transition = "opacity .3s"; el.style.opacity = "0"; }, 4200);
  setTimeout(() => el.remove(), 4600);
}

function errText(e) {
  return String(e?.message || e || L("Unbekannter Fehler")).replace(/^offline:/, "");
}

/** Ländername in der Sprache der Oberfläche („DE“ → „Deutschland“ / „Germany“). */
const regionNames = {};
function countryName(cc) {
  if (!cc) return "";
  const lang = I18N.lang;
  try {
    regionNames[lang] ??= new Intl.DisplayNames([lang], { type: "region" });
    return regionNames[lang].of(cc) || cc;
  } catch { return cc; }
}

/** Verdachts-Hinweise in der Sprache der Oberfläche. Der Dienst liefert neben den deutschen Texten (`reasons`)
 *  die Merkmale (`flags`); daraus entsteht der Text hier neu. Unbekanntes fällt auf den Text des Dienstes zurück. */
function susReasons(sus) {
  if (!sus) return [];
  const flags = sus.flags || [];
  if (!flags.length) return sus.reasons || [];
  return flags.map((f, i) => {
    switch (f.kind) {
      case "masquerade": return L("Trägt den Namen des Windows-Programms {name}, liegt aber nicht in {expected} – typische Tarnung von Schadsoftware.", f);
      case "lookalike": return L("Der Name ähnelt dem Windows-Programm {like} zum Verwechseln.", f);
      case "lolbin": return L("{name} ist ein Windows-Werkzeug, das Angreifer oft missbrauchen, um Schadcode aus dem Internet nachzuladen.", f);
      case "unsignedUserDir": return L("Nicht signiert und gestartet aus „{place}“ – dort landen Downloads und Schadsoftware gleichermaßen.", { place: L(f.place) });
      case "unsignedSystemFile": return L("Liegt im Windows-Ordner, hat aber keine gültige Signatur.");
      case "badSignature": return L("Die Signatur von „{signer}“ ist ungültig – die Datei wurde womöglich verändert.", f);
      default: return (sus.reasons || [])[i] || "";
    }
  }).filter(Boolean);
}

/** Kleines Länderkürzel mit Namen als Tooltip. */
function ccPill(cc) {
  return cc ? `<span class="cc" title="${esc(countryName(cc))}">${esc(cc)}</span>` : "";
}
