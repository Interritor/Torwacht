// Sprache der Oberfläche. Deutsch ist die Ausgangssprache: Jeder Text steht im Code auf Deutsch und dient zugleich
// als Schlüssel für die englische Übersetzung (en-*.js). Fehlt eine Übersetzung, erscheint der deutsche Text.
//
//   L("Regeln")                          → "Rules"
//   L("{n} von {total} Regeln", { n, total })
//   Ln(count, "1 Eintrag", "{n} Einträge") → Einzahl/Mehrzahl, {n} wird ersetzt
"use strict";

const I18N = { lang: "de", en: {}, missing: new Set() };

/** Englische Texte ergänzen (aus en-*.js). */
function addEn(dict) {
  Object.assign(I18N.en, dict);
}

/** Einstellung („auto“, „de“, „en“) → Sprache. `?lang=en` in der Adresse gewinnt (Browser-Vorschau). */
function detectLang(setting) {
  const forced = new URLSearchParams(location.search).get("lang");
  if (forced === "de" || forced === "en") return forced;
  if (setting === "de" || setting === "en") return setting;
  return String(navigator.language || "de").toLowerCase().startsWith("de") ? "de" : "en";
}

function setLang(lang) {
  I18N.lang = lang === "en" ? "en" : "de";
  document.documentElement.lang = I18N.lang;
}

/** Sprache aus den Einstellungen des Dienstes übernehmen. Vor dem ersten Zeichnen aufrufen. */
async function initLang() {
  let s = null;
  try { s = await api.call("settings"); } catch { /* Dienst nicht erreichbar: Systemsprache */ }
  setLang(detectLang(s?.language));
  translateStatic();
}

function L(s, vars) {
  let r = s;
  if (I18N.lang === "en") {
    r = I18N.en[s];
    if (r == null) {
      r = s;
      if (!I18N.missing.has(s)) { I18N.missing.add(s); console.debug("i18n: fehlt", JSON.stringify(s)); }
    }
  }
  if (vars) r = r.replace(/\{(\w+)\}/g, (m, k) => (k in vars ? vars[k] : m));
  return r;
}

/** Einzahl/Mehrzahl: `one` bei genau 1, sonst `many`. `{n}` ist die (formatierte) Zahl. */
function Ln(n, one, many, vars = {}) {
  return L(Number(n) === 1 ? one : many, { n: num(n), ...vars });
}

/** Gebietsschema für Datum und Zahlen. */
function locale() {
  return I18N.lang === "en" ? "en-GB" : "de-DE";
}

/** Zahl mit Tausendertrennzeichen in der aktuellen Sprache. */
function num(n) {
  return Number(n || 0).toLocaleString(locale());
}

/** Kommazahl mit `digits` Nachkommastellen. */
function dec(n, digits = 1) {
  return Number(n || 0).toLocaleString(locale(), { minimumFractionDigits: digits, maximumFractionDigits: digits });
}

/** Feste Texte in den HTML-Dateien: `data-l` (Textinhalt) und `data-l-title` (Tooltip). */
function translateStatic(root = document) {
  root.querySelectorAll("[data-l]").forEach((el) => { el.textContent = L(el.dataset.l); });
  root.querySelectorAll("[data-l-title]").forEach((el) => { el.title = L(el.dataset.lTitle); });
  const tl = document.querySelector("title[data-l]");
  if (tl) document.title = L(tl.dataset.l);
}
