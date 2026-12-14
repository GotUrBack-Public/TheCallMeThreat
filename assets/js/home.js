// theycallmethreat.sh main page: fills stats(), latest() and actors() from the library.
import { loadLibrary, defang, typeLabel, el, kindClass, countBy, TYPES } from "./core.js";

const line = (cls, ...children) => el("div", { class: `l in1 ${cls}` }, ...children);

function fill(id, nodes) {
  const box = document.getElementById(id);
  box.replaceChildren(...nodes);
}

function render({ updated, actors, indicators }) {
  const n = indicators.length;
  document.getElementById("summary").textContent =
    `# ${n} indicator${n === 1 ? "" : "s"}, ${actors.size} actor${actors.size === 1 ? "" : "s"}, updated ${updated}`;

  // stats: wc -l library/*
  const counts = countBy(indicators, (i) => i.type);
  const width = String(n).length;
  const pad = (x) => String(x).padStart(width, " ");
  fill("stats", [
    ...TYPES.filter((t) => counts[t]).map((t) =>
      line("o", el("a", { class: "row stats", href: `library/#type=${t}` },
        el("span", { class: "n", text: pad(counts[t]) }),
        el("span", { text: t }))),
    ),
    line("o", el("span", { class: "row stats" },
      el("span", { class: "n", text: pad(n) }),
      el("span", { class: "dim", text: "total" }))),
  ]);

  // latest: the last 8 additions, oldest first like real tail output
  const latest = [...indicators].sort((a, b) => a.id.localeCompare(b.id)).slice(-8);
  fill("latest", latest.length ? latest.map((i) =>
    line("o", el("span", { class: "row" },
      el("span", { class: "dim", text: i.first_seen || "" }),
      el("span", { class: "ty", text: typeLabel(i) }),
      el("span", {},
        el("a", { class: "v", href: `library/#q=${encodeURIComponent(i.id)}`, title: `${i.id}: open in the library` }, defang(i.type, i.value)),
        " ",
        el("span", { class: "c", text: "# " }),
        el("span", { class: kindClass(i.actorRef), text: i.actorRef ? i.actorRef.name : "unattributed" }))))
  ) : [line("c", "# nothing published yet")]);

  // actors
  const perActor = countBy(indicators, (i) => i.actor || "");
  fill("actors", [...actors.values()].map((a) =>
    line("o", el("a", { class: "row actor", href: `library/#actor=${encodeURIComponent(a.id)}` },
      el("span", { class: kindClass(a), text: `[${a.kind}]` }),
      el("span", { class: "v", text: a.name }),
      el("span", { class: "aka" },
        el("span", { class: "c", text: a.aliases && a.aliases.length ? "aka " : "" }),
        el("span", { text: (a.aliases || []).join(", ") }),
        el("span", { class: "c ct", text: `  # ${perActor[a.id] || 0} iocs` }))))
  ));
}

loadLibrary("data/threats.json").then(render).catch((err) => {
  document.getElementById("summary").textContent = "# could not load the library";
  fill("stats", [line("c", `# ${err.message}`)]);
});
