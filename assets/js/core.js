// theycallmethreat.sh: shared bits for the main page and the library.

export const TYPES = ["ip", "domain", "url", "hash", "email", "software", "alias", "wallet"];
export const KINDS = ["state", "crew", "scam"];
export const CONF = { low: 1, medium: 2, high: 3 };
export const SITE = "https://theycallmethreat.sh";

export async function loadLibrary(path) {
  if (location.protocol === "file:") {
    throw new Error("Browsers block data loading from file://. Run ./threat.sh serve and open http://localhost:8080.");
  }
  const res = await fetch(path, { cache: "no-cache" });
  if (!res.ok) throw new Error(`Could not load ${path} (HTTP ${res.status}).`);
  const data = await res.json();
  const actors = new Map((data.actors || []).map((a) => [a.id, a]));
  const indicators = (data.indicators || []).map((i) => ({
    ...i,
    actorRef: i.actor ? actors.get(i.actor) || null : null,
  }));
  return { updated: data.updated, actors, indicators };
}

// Defanging keeps values readable but unclickable.
// 198.51.100.23 -> 198.51.100[.]23, https://a.example/x -> hxxps://a[.]example/x
export function defang(type, value) {
  const v = String(value);
  const lastDot = (s) => {
    const i = s.lastIndexOf(".");
    return i < 0 ? s : `${s.slice(0, i)}[.]${s.slice(i + 1)}`;
  };
  switch (type) {
    case "ip":
      return v.includes(":") ? v.replace(":", "[:]") : lastDot(v);
    case "domain":
      return lastDot(v);
    case "email": {
      const [local, host = ""] = v.split("@");
      return `${local}[@]${lastDot(host)}`;
    }
    case "url": {
      const m = v.match(/^([a-z][a-z0-9+.-]*):\/\/([^/?#]*)(.*)$/i);
      if (!m) return v.replace(/\./g, "[.]");
      const scheme = m[1].toLowerCase().replace(/^http/, "hxxp").replace(/^ftp/, "fxp");
      return `${scheme}://${lastDot(m[2])}${m[3]}`;
    }
    default:
      return v;
  }
}

export function hashKind(value) {
  return { 32: "md5", 40: "sha1", 64: "sha256" }[String(value).length] || "hash";
}

export function typeLabel(ioc) {
  return ioc.type === "hash" ? hashKind(ioc.value) : ioc.type;
}

export function el(tag, attrs = {}, ...children) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v === null || v === undefined || v === false) continue;
    if (k === "class") node.className = v;
    else if (k === "text") node.textContent = v;
    else if (k.startsWith("on")) node.addEventListener(k.slice(2), v);
    else node.setAttribute(k, v === true ? "" : v);
  }
  for (const c of children.flat()) {
    if (c === null || c === undefined || c === false) continue;
    node.append(c instanceof Node ? c : document.createTextNode(String(c)));
  }
  return node;
}

export function kindClass(actor) {
  return actor ? `kind-${actor.kind}` : "kind-none";
}

export function byNewest(a, b) {
  const la = a.last_seen || a.first_seen || "";
  const lb = b.last_seen || b.first_seen || "";
  return lb.localeCompare(la) || b.id.localeCompare(a.id);
}

export function countBy(list, key) {
  const out = {};
  for (const x of list) out[key(x)] = (out[key(x)] || 0) + 1;
  return out;
}
