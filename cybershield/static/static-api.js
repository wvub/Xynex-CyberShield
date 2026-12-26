"use strict";
/* Stands in for the server on the static site. Answers the same requests as cybershield/app.py from
   published data files; the watchlist lives in this browser, and scanned text never leaves the page.
   Matching rules mirror cybershield/extract.py and store.py. */
const staticApi = (() => {
  const SEVERITIES = ["critical", "high", "medium", "low"];
  const BACKFILL_DAYS = 90;
  const STORE = "cybershield-watchlist";

  /* Normalising */
  const refang = (text) => text.replace(/\bhxxp(s?)(?=\[?:)/gi, "http$1").replace(/\[\.\]|\(\.\)|\{\.\}|\[dot\]/gi, ".")
    .replaceAll("[:]", ":").replaceAll("[://]", "://");
  const URL_RE = /\bhttps?:\/\/[^\s"'<>|\\^`{}]+/gi;
  const CVE_RE = /\bCVE-\d{4}-\d{4,}\b/gi;
  const IPV4_RE = /(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?!\d|\.\d)/g;
  const IPV6_RE = /(?<![\w:.])[0-9A-Fa-f:.]{3,45}(?![\w:])/g;
  const DOMAIN_RE = /(?<![\w.-])(?:[a-z0-9_](?:[a-z0-9_-]{0,62})\.)+[a-z][a-z0-9-]{1,62}(?![\w-])/gi;
  const whole = (re, text) => { const m = text.match(new RegExp(re.source, "i")); return m !== null && m[0] === text; };

  function normalizeIp(text) {
    text = text.trim().replace(/^\[|\]$/g, "");
    if (/^(?:\d{1,3}\.){3}\d{1,3}$/.test(text)) {
      return text.split(".").every((p) => p === String(Number(p)) && Number(p) < 256) ? text : null;
    }
    if (!/^[0-9a-f:.]+$/i.test(text) || !text.includes(":")) return null;
    try { return new URL(`http://[${text}]/`).hostname.slice(1, -1); } catch { return null; }
  }
  function normalizeUrl(text) {
    try {
      const url = new URL(text.trim());
      if (!/^https?:$/.test(url.protocol)) return null;
      const host = url.hostname.replace(/^\[|\]$/g, "").replace(/\.$/, "");
      if (!host) return null;
      return { value: `${url.protocol}//${url.host.replace(/\.(?=$|:)/, "")}${url.pathname}${url.search}`, host };
    } catch { return null; }
  }
  /* An address as { bits, number }, so ranges can be compared. */
  function ipNumber(ip) {
    if (!ip.includes(":")) return { bits: 32, number: ip.split(".").reduce((n, p) => (n << 8n) | BigInt(p), 0n) };
    const [head, tail] = ip.split("::");
    const parts = (s) => (s ? s.split(":") : []);
    const left = parts(head), right = parts(tail);
    const groups = tail === undefined ? left : [...left, ...Array(8 - left.length - right.length).fill("0"), ...right];
    return { bits: 128, number: groups.reduce((n, g) => (n << 16n) | BigInt("0x" + g), 0n) };
  }
  function normalizeCidr(text) {
    const [address, size, extra] = text.split("/");
    const ip = normalizeIp(address);
    if (!ip || extra !== undefined || !/^\d{1,3}$/.test(size ?? "")) return null;
    const { bits, number } = ipNumber(ip);
    if (Number(size) > bits) return null;
    const shift = BigInt(bits - Number(size)), base = (number >> shift) << shift;
    const groups = [];
    for (let at = bits, step = bits === 32 ? 8 : 16; at > 0; at -= step) groups.push((base >> BigInt(at - step)) & ((1n << BigInt(step)) - 1n));
    const network = bits === 32 ? groups.join(".") : normalizeIp(groups.map((g) => g.toString(16)).join(":"));
    return `${network}/${Number(size)}`;
  }
  function classify(text) {
    text = refang(text.trim());
    const url = normalizeUrl(text), ip = normalizeIp(text), cidr = text.includes("/") ? normalizeCidr(text) : null;
    if (url) return ["url", url.value];
    if (whole(CVE_RE, text)) return ["cve", text.toUpperCase()];
    if (ip) return ["ip", ip];
    if (cidr) return ["cidr", cidr];
    const domain = text.replace(/\.$/, "");
    return whole(DOMAIN_RE, domain) ? ["domain", domain.toLowerCase()] : ["keyword", text];
  }
  function extract(text) {
    const found = new Map();
    const add = (kind, value, line) => {
      const key = kind + " " + value, entry = found.get(key);
      if (entry) entry.count++; else found.set(key, { kind, value, count: 1, line });
    };
    text.split(/\r\n|\r|\n/).forEach((raw, index) => {
      const number = index + 1;
      let line = refang(raw);
      for (const [match] of line.matchAll(URL_RE)) {
        const url = normalizeUrl(match.replace(/[.,;:!?)\]]+$/, ""));
        if (url) { add("url", url.value, number); add(normalizeIp(url.host) ? "ip" : "domain", url.host, number); }
      }
      line = line.replace(URL_RE, " ");
      for (const [match] of line.matchAll(CVE_RE)) add("cve", match.toUpperCase(), number);
      for (const [match] of line.matchAll(IPV4_RE)) { const ip = normalizeIp(match); if (ip) add("ip", ip, number); }
      for (const [match] of line.matchAll(IPV6_RE)) {
        const ip = match.split(":").length > 2 && normalizeIp(match.replace(/\.+$/, ""));
        if (ip) add("ip", ip, number);
      }
      for (const [match] of line.matchAll(DOMAIN_RE)) add("domain", match.toLowerCase(), number);
    });
    return found;
  }

  /* Published data. site.json is always revalidated; the big files are fetched once per publish. */
  let site = null, cache = {};
  async function load(path, options) {
    const response = await fetch(path, options);
    if (!response.ok) throw new Error(`Couldn't load the threat data (HTTP ${response.status}). Try again shortly.`);
    return response.json();
  }
  async function refresh() {
    const latest = await load("data/site.json", { cache: "no-cache" });
    const changed = latest.generated !== site?.generated;
    if (changed) { site = latest; cache = {}; }
    return changed;
  }
  const once = (name, build) => {
    const mine = cache;
    return mine[name] ??= load(`data/${name}.json?v=${encodeURIComponent(site.generated)}`).then(build)
      .catch((error) => { delete mine[name]; throw error; });
  };
  const getHistory = () => once("history", (history) => history); // shared by two routes, so it is kept whole
  const getVulns = () => once("vulns", (rows) => {
    const byCve = new Map(rows.map((v) => [v.cve, v]));
    return { rows, byCve };
  });
  const getIndicators = () => once("indicators", (packed) => {
    const byKey = new Map(), hosts = new Map();
    const rows = packed.map(([type, raw, score, severity, first_seen, sources, country]) => {
      const url = type === "url" ? normalizeUrl(refang(raw)) : null;
      const row = { type, value: url ? url.value : normalizeIp(raw) ?? raw, host: url ? url.host : "", score, severity, first_seen, country,
        sources: sources.map(([source, threat, detail]) => ({ source, threat, detail })) };
      byKey.set(type + " " + row.value, row);
      if (row.host) hosts.set(row.host, (hosts.get(row.host) ?? 0) + 1);
      return row;
    });
    return { rows, byKey, hosts };
  });

  /* Watchlist: { next, items: [{ id, kind, value, note, created, acked: [ref] }] } */
  function readWatchlist() {
    try {
      const saved = JSON.parse(localStorage.getItem(STORE));
      if (Array.isArray(saved?.items)) return saved;
    } catch { /* unreadable or blocked storage: start empty */ }
    return { next: 1, items: [] };
  }
  function saveWatchlist(list) {
    try { localStorage.setItem(STORE, JSON.stringify(list)); } catch {
      throw new Error("Your browser is blocking storage for this site, so the watchlist can't be saved.");
    }
  }
  const escapeRe = (text) => text.replace(/[.*+?^${}()|[\]\\\/-]/g, "\\$&");
  function matcher(watch) {
    if (watch.kind === "url") return (i) => i.type === "url" && i.value === watch.value;
    if (watch.kind === "domain") return (i) => i.host === watch.value || i.host.endsWith("." + watch.value);
    const [address, size] = watch.value.split("/"), network = ipNumber(address);
    const shift = BigInt(network.bits - Number(size ?? network.bits));
    return (i) => {
      const ip = i.type === "ip" ? i.value : normalizeIp(i.host);
      if (!ip) return false;
      const { bits, number } = ipNumber(ip);
      return bits === network.bits && number >> shift === network.number >> shift;
    };
  }
  async function alertsFor(watch) {
    const alert = (ref, ts, severity, title, detail) => ({ id: `${watch.id}|${ref}`, ref, ts, severity,
      title: `${watch.value}: ${title}`, detail, acked: watch.acked.includes(ref) });
    if (watch.kind === "keyword" || watch.kind === "cve") {
      const word = new RegExp(`(?<!\\w)${escapeRe(watch.value)}(?!\\w)`, "i");
      const since = new Date(Date.now() - BACKFILL_DAYS * 864e5).toISOString().slice(0, 10);
      return (await getVulns()).rows
        .filter((v) => (watch.kind === "cve" || v.date_added >= since) && word.test(`${v.cve} | ${v.vendor} ${v.product} | ${v.name}`))
        .map((v) => alert(v.cve, v.date_added + "T00:00:00Z", v.severity, `${v.cve} exploited in the wild`, v.name));
    }
    return (await getIndicators()).rows.filter(matcher(watch))
      .map((i) => alert(i.value, i.first_seen, i.severity, i.value, `${i.sources[0].threat} · ${i.sources[0].detail}`));
  }
  const allAlerts = async () => (await Promise.all(readWatchlist().items.map(alertsFor))).flat();
  async function openAlerts() {
    return (await allAlerts()).filter((a) => !a.acked)
      .sort((a, b) => SEVERITIES.indexOf(a.severity) - SEVERITIES.indexOf(b.severity) || b.ts.localeCompare(a.ts));
  }

  const page = (rows, q) => ({ total: rows.length, items: rows.slice(Number(q.offset), Number(q.offset) + Number(q.limit)) });
  const routes = {
    "GET session": () => ({ public: false, admin: true, ephemeral: false, static: true, generated: site.generated }),
    "GET feeds": () => site.feeds,
    "GET events": () => site.events,
    "GET world": () => site.world,
    "GET predictions": () => site.predictions,
    "GET reports": async () => (await getHistory()).reports,
    "GET history": () => getHistory(),
    "GET summary": async ({ query }) => {
      const open = await openAlerts();
      return { ...site.summary[query.period], open_alerts: open.length, critical_alerts: open.filter((a) => a.severity === "critical").length };
    },
    "GET vulns": async ({ query }) => {
      const q = query.q.trim().toLowerCase();
      const rows = (await getVulns()).rows.filter((v) => (!query.ransomware || v.ransomware)
        && `${v.cve} ${v.vendor} ${v.product} ${v.name}`.toLowerCase().includes(q));
      if (query.sort === "chance") rows.sort((a, b) => (b.chance ?? -1) - (a.chance ?? -1));
      return page(rows, query);
    },
    "GET indicators": async ({ query }) => {
      const q = refang(query.q.trim()).toLowerCase();
      return page((await getIndicators()).rows.filter((i) => (!query.type || i.type === query.type)
        && (!query.severity || i.severity === query.severity) && (!query.country || i.country === query.country) && i.value.toLowerCase().includes(q)), query);
    },
    "POST scan": async ({ body }) => {
      const [{ byCve }, { byKey, hosts }] = await Promise.all([getVulns(), getIndicators()]);
      const found = extract(body.text), hits = [];
      for (const [key, seen] of found) {
        const vuln = seen.kind === "cve" ? byCve.get(seen.value) : null, known = byKey.get(key), urls = hosts.get(seen.value);
        if (vuln) hits.push({ ...seen, severity: vuln.severity, reason: vuln.name });
        else if (known) hits.push({ ...seen, severity: known.severity, reason: known.sources.map((s) => `${s.threat} (${s.source}: ${s.detail})`).join("; ") });
        else if (urls && seen.kind !== "url") hits.push({ ...seen, severity: "medium", reason: `Hosts ${urls} known malware URL${urls === 1 ? "" : "s"}` });
      }
      hits.sort((a, b) => SEVERITIES.indexOf(a.severity) - SEVERITIES.indexOf(b.severity) || b.count - a.count);
      return { checked: found.size, hits };
    },
    "GET alerts": async () => (await openAlerts()).slice(0, 100),
    "POST alerts/ack": async () => {
      const list = readWatchlist();
      for (const watch of list.items) watch.acked = (await alertsFor(watch)).map((a) => a.ref);
      saveWatchlist(list);
    },
    "POST alerts/:id/ack": ({ id }) => {
      const list = readWatchlist(), at = id.indexOf("|");
      list.items.find((w) => String(w.id) === id.slice(0, at))?.acked.push(id.slice(at + 1));
      saveWatchlist(list);
    },
    "GET watchlist": () => Promise.all(readWatchlist().items.map(async (w) => ({ ...w, alerts: (await alertsFor(w)).length })).reverse()),
    "POST watchlist": async ({ body }) => {
      if (body.value.trim().length < 2) throw new Error("Enter at least 2 characters.");
      const [kind, value] = classify(body.value), list = readWatchlist();
      if (list.items.some((w) => w.kind === kind && w.value === value)) throw new Error(`${value} is already on the watchlist`);
      const watch = { id: list.next++, kind, value, note: body.note.trim(), created: new Date().toISOString(), acked: [] };
      const alerts = await alertsFor(watch);
      list.items.push(watch);
      saveWatchlist(list);
      return { ...watch, alerts };
    },
    "DELETE watchlist/:id": ({ id }) => {
      const list = readWatchlist();
      list.items = list.items.filter((w) => String(w.id) !== id);
      saveWatchlist(list);
    },
  };

  async function request(path, { method = "GET", body } = {}) {
    if (!site) await refresh();
    const [route, search] = path.split("?");
    const query = { q: "", ...Object.fromEntries(new URLSearchParams(search)) };
    const exact = routes[`${method} ${route}`];
    if (exact) return exact({ query, body });
    const [area, id, ...rest] = route.split("/");
    return routes[[`${method} ${area}`, ":id", ...rest].join("/")]({ id: decodeURIComponent(id) });
  }
  return { request, refresh, extract, classify, generated: () => site.generated };
})();
