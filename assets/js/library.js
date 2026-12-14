// theycallmethreat.sh library: filter, search, copy and export indicators.
import { loadLibrary, defang, typeLabel, el, kindClass, countBy, TYPES, KINDS, CONF, SITE } from "./core.js";

const DEFAULTS = { type: "", kind: "", status: "", actor: "", sort: "last", view: "defanged", q: "" };
const STATUSES = ["active", "inactive", "unknown"];
const SORTS = { last: "last-seen", first: "first-seen", conf: "confidence" };

let lib = null;
let state = { ...DEFAULTS };
let shown = [];

const $ = (id) => document.getElementById(id);

/* ---------- state <-> url hash ---------- */

function readHash() {
  const p = new URLSearchParams(location.hash.slice(1));
  const s = { ...DEFAULTS };
  for (const k of Object.keys(DEFAULTS)) if (p.has(k)) s[k] = p.get(k);
  if (p.get("raw") === "1") s.view = "raw";
  return s;
}

function writeHash() {
  const p = new URLSearchParams();
  for (const [k, v] of Object.entries(state)) if (v && v !== DEFAULTS[k]) p.set(k, v);
  const h = p.toString();
  history.replaceState(null, "", h ? `#${h}` : location.pathname + location.search);
}

/* ---------- filtering ---------- */

function haystack(i) {
  const a = i.actorRef;
  return [
    i.id, i.value, defang(i.type, i.value), i.type, typeLabel(i), i.note, i.source,
    ...(i.tags || []),
    a ? a.id : "unattributed", a ? a.name : "", ...(a ? a.aliases || [] : []),
  ].join("\n").toLowerCase();
}

function matches(i) {
  if (state.type && i.type !== state.type) return false;
  if (state.kind && (!i.actorRef || i.actorRef.kind !== state.kind)) return false;
  if (state.status && i.status !== state.status) return false;
  if (state.actor && (i.actor || "unattributed") !== state.actor) return false;
  const terms = state.q.toLowerCase().split(/\s+/).filter(Boolean);
  if (!terms.length) return true;
  const hay = i._hay;
  return terms.every((t) => hay.includes(t));
}

function sorter(a, b) {
  if (state.sort === "conf") return (CONF[b.confidence] || 0) - (CONF[a.confidence] || 0) || recent(a, b);
  if (state.sort === "first") return (b.first_seen || "").localeCompare(a.first_seen || "") || b.id.localeCompare(a.id);
  return recent(a, b);
}
function recent(a, b) {
  return (b.last_seen || b.first_seen || "").localeCompare(a.last_seen || a.first_seen || "") || b.id.localeCompare(a.id);
}

/* ---------- controls ---------- */

function radioSet(fieldsetId, name, options, counts) {
  const fs = $(fieldsetId);
  for (const [value, label] of options) {
    const input = el("input", { type: "radio", name, value });
    const kids = [el("span", {}, label, counts && value in counts ? el("span", { class: "count", text: counts[value] }) : null)];
    fs.append(el("label", {}, input, ...kids));
  }
  fs.addEventListener("change", (e) => {
    if (e.target.name !== name) return;
    state[name] = e.target.value;
    update();
  });
}

function syncControls() {
  for (const name of ["type", "kind", "status", "sort", "view"]) {
    for (const r of document.querySelectorAll(`input[name="${name}"]`)) r.checked = r.value === state[name];
  }
  $("actor").value = state.actor;
  if ($("q").value !== state.q) $("q").value = state.q;
}

function composed() {
  const parts = [el("span", { text: "threat ls" })];
  const flag = (f, v) => parts.push(" ", el("span", { class: "flag", text: `--${f}` }), v === undefined ? "" : el("span", { class: "val", text: `=${v}` }));
  if (state.type) flag("type", state.type);
  if (state.kind) flag("kind", state.kind);
  if (state.status) flag("status", state.status);
  if (state.actor) flag("actor", state.actor);
  if (state.sort !== DEFAULTS.sort) flag("sort", SORTS[state.sort]);
  if (state.view === "raw") flag("raw");
  $("composed").replaceChildren(...parts);
}

function commandString() {
  let s = "threat ls";
  if (state.type) s += ` --type=${state.type}`;
  if (state.kind) s += ` --kind=${state.kind}`;
  if (state.status) s += ` --status=${state.status}`;
  if (state.actor) s += ` --actor=${state.actor}`;
  if (state.q) s += ` | grep -i "${state.q.replace(/"/g, '\\"')}"`;
  return s;
}

/* ---------- rendering ---------- */

const show = (i) => (state.view === "raw" ? i.value : defang(i.type, i.value));

function confBar(c) {
  const n = CONF[c] || 0;
  return el("td", { class: "conf", title: `confidence: ${c || "unknown"}` },
    el("span", { class: "dim", text: "[" }),
    ...[1, 2, 3].map((k) => el("i", { class: k <= n ? "on" : "", text: k <= n ? "#" : "-" })),
    el("span", { class: "dim", text: "] " }),
    c || "unknown");
}

function copyButton(getText, label = "copy") {
  const b = el("button", { type: "button", class: "copy" }, label);
  b.addEventListener("click", async () => {
    const text = getText();
    try {
      await navigator.clipboard.writeText(text);
    } catch {
      const ta = el("textarea", { class: "sr-only" }, text);
      document.body.append(ta);
      ta.select();
      document.execCommand("copy");
      ta.remove();
    }
    b.textContent = "copied";
    b.classList.add("done");
    setTimeout(() => { b.textContent = label; b.classList.remove("done"); }, 1400);
  });
  b.setAttribute("aria-label", `${label}: ${getText()}`);
  return b;
}

function sourceNode(src) {
  if (/^https?:\/\//i.test(src || "")) return el("a", { href: src, rel: "noopener noreferrer nofollow", target: "_blank" }, src);
  return src || "not given";
}

function detailRow(i, id) {
  const a = i.actorRef;
  const row = el("tr", { class: "detail", id, hidden: true },
    el("td", { colspan: "7" },
      el("dl", {},
        el("dt", { text: "id" }), el("dd", { text: i.id }),
        el("dt", { text: "raw value" }), el("dd", {}, el("span", { class: "rawval", text: i.value }), " ", copyButton(() => i.value, "copy raw")),
        el("dt", { text: "note" }), el("dd", { text: i.note || "none" }),
        el("dt", { text: "status" }), el("dd", { text: i.status || "unknown" }),
        el("dt", { text: "tags" }), el("dd", { text: (i.tags || []).join(", ") || "none" }),
        el("dt", { text: "source" }), el("dd", {}, sourceNode(i.source)),
        a ? [el("dt", { text: "actor" }), el("dd", {}, el("span", { class: kindClass(a), text: `[${a.kind}] ` }), a.name, a.aliases && a.aliases.length ? el("span", { class: "dim", text: `  aka ${a.aliases.join(", ")}` }) : null)] : null,
        i.sample ? [el("dt", { text: "sample" }), el("dd", { text: "yes, this entry is made up" })] : null)));
  return row;
}

function renderRows() {
  const body = $("rows");
  if (!shown.length) {
    const reset = el("button", { type: "button", class: "linkish", onclick: () => { state = { ...DEFAULTS }; update(); } }, "reset all flags");
    body.replaceChildren(el("tr", {}, el("td", { colspan: "7", class: "empty" },
      el("span", { class: "c", text: "# no indicator matches. drop a flag or shorten the search." }),
      el("span", {}, el("span", { class: "p", text: "$ " }), reset))));
    return;
  }
  const frag = document.createDocumentFragment();
  for (const i of shown) {
    const did = `d-${i.id}`;
    const a = i.actorRef;
    const toggle = el("button", { type: "button", "aria-expanded": "false", "aria-controls": did, title: "show details" }, show(i));
    const detail = detailRow(i, did);
    toggle.addEventListener("click", () => {
      const open = toggle.getAttribute("aria-expanded") !== "true";
      toggle.setAttribute("aria-expanded", String(open));
      detail.hidden = !open;
    });
    const last = el("td", { class: "d", "data-label": "last" }, i.last_seen || "", i.status === "inactive" ? el("span", { class: "dim", text: " inactive" }) : null);
    frag.append(
      el("tr", { class: `ioc-row st-${i.status || "unknown"}` },
        el("td", { class: "val" }, toggle),
        el("td", { class: "t", text: typeLabel(i) }),
        el("td", { class: "actor" }, a
          ? el("a", { href: `#actor=${encodeURIComponent(a.id)}`, class: kindClass(a), title: `${a.kind}: show all from ${a.name}` }, a.name)
          : el("span", { class: "kind-none", text: "unattributed" })),
        confBar(i.confidence),
        el("td", { class: "d", "data-label": "first", text: i.first_seen || "" }),
        last,
        el("td", { class: "act" }, copyButton(() => show(i)))),
      detail);
  }
  body.replaceChildren(frag);

  // a search for exactly one id opens that entry
  if (shown.length === 1 && state.q.toUpperCase() === shown[0].id) {
    body.querySelector(".val button").click();
  }
}

function update() {
  shown = lib.indicators.filter(matches).sort(sorter);
  syncControls();
  composed();
  writeHash();
  const total = lib.indicators.length;
  $("count").textContent = shown.length === total
    ? `# all ${total} indicators`
    : `# ${shown.length} of ${total} indicators`;
  for (const b of document.querySelectorAll("[data-export]")) b.disabled = !shown.length;
  renderRows();
}

function renderActors() {
  const per = countBy(lib.indicators, (i) => i.actor || "");
  $("actor-list").replaceChildren(...[...lib.actors.values()].map((a) =>
    el("li", { class: "actor-card", id: `actor-${a.id}` },
      el("span", { class: `kind ${kindClass(a)}`, text: `[${a.kind}]` }),
      el("div", {},
        el("h3", { text: a.name }),
        a.aliases && a.aliases.length ? el("p", { class: "aka" }, "aka ", el("span", { text: a.aliases.join(", ") })) : null,
        a.summary ? el("p", { class: "sum", text: a.summary }) : null,
        el("p", { class: "refs" },
          `origin: ${a.origin || "unknown"}, confidence: ${a.confidence || "unknown"}`,
          ...(a.refs || []).flatMap((r) => [el("br"), el("a", { href: r, rel: "noopener noreferrer nofollow", target: "_blank" }, r)]))),
      el("a", { class: "count", href: `#actor=${encodeURIComponent(a.id)}` }, `${per[a.id] || 0} indicators`))));
}

/* ---------- export ---------- */

function download(name, type, text) {
  const url = URL.createObjectURL(new Blob([text], { type }));
  const a = el("a", { href: url, download: name });
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

const csvCell = (v) => {
  const s = String(v ?? "");
  return /[",\n\r]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
};
const shQuote = (v) => `'${String(v).replace(/'/g, "'\\''")}'`;
const shComment = (v) => String(v ?? "").replace(/[\r\n]+/g, " ");

function exportAs(kind) {
  const stamp = new Date().toISOString().replace(/\.\d+Z$/, "Z");
  const rows = shown;
  if (kind === "txt") {
    download("iocs.txt", "text/plain", rows.map((i) => i.value).join("\n") + "\n");
  } else if (kind === "csv") {
    const head = ["id", "type", "value", "actor", "actor_name", "kind", "confidence", "status", "first_seen", "last_seen", "tags", "source", "note"];
    const lines = rows.map((i) => [i.id, i.type, i.value, i.actor || "", i.actorRef?.name || "", i.actorRef?.kind || "", i.confidence, i.status, i.first_seen, i.last_seen, (i.tags || []).join(" "), i.source, i.note].map(csvCell).join(","));
    download("iocs.csv", "text/csv", [head.join(","), ...lines].join("\n") + "\n");
  } else if (kind === "json") {
    const out = {
      source: `${SITE}/library/`,
      exported: stamp,
      filter: commandString(),
      indicators: rows.map(({ actorRef, _hay, ...i }) => ({ ...i, actor_name: actorRef?.name || null, actor_kind: actorRef?.kind || null })),
    };
    download("iocs.json", "application/json", JSON.stringify(out, null, 2) + "\n");
  } else if (kind === "sh") {
    const out = [
      "#!/usr/bin/env bash",
      "# theycallmethreat.sh library export",
      `# source:    ${SITE}/library/`,
      `# exported:  ${stamp}`,
      `# filter:    ${shComment(commandString())}`,
      "# usage:     source iocs.sh && printf '%s\\n' \"${THREAT_IP[@]}\"",
      "",
    ];
    for (const t of TYPES) {
      const of = rows.filter((i) => i.type === t);
      if (!of.length) continue;
      out.push(`THREAT_${t.toUpperCase()}=(`);
      for (const i of of) out.push(`  ${shQuote(i.value)}  # ${i.id} ${shComment(i.actorRef?.name || "unattributed")}, ${i.confidence}, ${i.status}`);
      out.push(")", "");
    }
    download("iocs.sh", "text/x-shellscript", out.join("\n"));
  }
}

/* ---------- boot ---------- */

function boot(data) {
  lib = data;
  for (const i of lib.indicators) i._hay = haystack(i);
  const n = lib.indicators.length;
  $("lib-summary").textContent = `# ${n} indicators from ${lib.actors.size} actors, updated ${lib.updated}. click a value for details.`;

  const samples = lib.indicators.filter((i) => i.sample).length;
  if (samples) {
    const note = $("sample-note");
    note.className = "sample-note";
    note.replaceChildren(
      el("b", { text: "sample data. " }),
      `${samples} of ${n} entries are made up to show how the library works: documentation-only IPs (RFC 5737 and RFC 3849), .example and .invalid domains, hashes of harmless strings. Do not block them, they protect nothing.`);
    note.hidden = false;
  }

  const typeCounts = countBy(lib.indicators, (i) => i.type);
  radioSet("f-type", "type", [["", "all"], ...TYPES.filter((t) => typeCounts[t]).map((t) => [t, t])], { "": n, ...typeCounts });
  const kindCounts = countBy(lib.indicators, (i) => i.actorRef?.kind || "");
  radioSet("f-kind", "kind", [["", "all"], ...KINDS.map((k) => [k, k])], { ...kindCounts, "": n });
  radioSet("f-status", "status", [["", "all"], ...STATUSES.map((s) => [s, s])], { ...countBy(lib.indicators, (i) => i.status), "": n });
  radioSet("f-sort", "sort", Object.entries(SORTS));
  radioSet("f-view", "view", [["defanged", "defanged"], ["raw", "raw"]]);

  const sel = $("actor");
  for (const a of lib.actors.values()) sel.append(el("option", { value: a.id }, `${a.name} [${a.kind}]`));
  if (lib.indicators.some((i) => !i.actor)) sel.append(el("option", { value: "unattributed" }, "unattributed"));
  sel.addEventListener("change", () => { state.actor = sel.value; update(); });

  let t;
  $("q").addEventListener("input", (e) => {
    clearTimeout(t);
    t = setTimeout(() => { state.q = e.target.value.trim(); update(); }, 90);
  });
  $("filters").addEventListener("submit", (e) => e.preventDefault());

  for (const b of document.querySelectorAll("[data-export]")) b.addEventListener("click", () => exportAs(b.dataset.export));

  window.addEventListener("hashchange", () => {
    state = readHash();
    update();
    $("filters").scrollIntoView({ block: "start" });
  });

  renderActors();
  state = readHash();
  update();
}

loadLibrary("../data/threats.json").then(boot).catch((err) => {
  $("lib-summary").textContent = `# ${err.message}`;
  $("count").textContent = "# no data";
  $("rows").replaceChildren(el("tr", {}, el("td", { colspan: "7", class: "empty" },
    el("span", { class: "c", text: "# the library did not load. the raw file is at " }),
    el("a", { href: "../data/threats.json" }, "data/threats.json"))));
});
