"use strict";
const $ = (id) => document.getElementById(id);
const PAGE = 50;

/* Everything from feeds is attacker-influenced, so the DOM is only ever built from text nodes. */
function el(tag, props = {}, ...children) {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(props)) {
    if (key in node) node[key] = value; else node.setAttribute(key, value);
  }
  node.append(...children.filter((c) => c !== null && c !== undefined));
  return node;
}
function svg(tag, attrs = {}, ...children) {
  const node = document.createElementNS("http://www.w3.org/2000/svg", tag);
  for (const [key, value] of Object.entries(attrs)) node.setAttribute(key, value);
  node.append(...children);
  return node;
}

/* static-api.js is only present on the static site, where there is no server to ask. */
const isStatic = typeof staticApi !== "undefined";

async function api(path, options = {}) {
  if (isStatic) return staticApi.request(path, options);
  if (options.body) options = { ...options, body: JSON.stringify(options.body), headers: { "Content-Type": "application/json" } };
  let response;
  try {
    response = await fetch("/api/" + path, options);
  } catch {
    throw new Error("Can't reach the CyberShield server. Check that it is running.");
  }
  if (!response.ok) {
    const body = await response.json().catch(() => null);
    throw new Error(typeof body?.detail === "string" ? body.detail : `Request failed (HTTP ${response.status})`);
  }
  return response.status === 204 ? null : response.json();
}
function showError(error) {
  $("error").textContent = error ? error.message : "";
  $("error").hidden = !error;
}
/* Run an async UI action, surfacing failures instead of losing them. */
const act = (fn) => async (...args) => {
  try { await fn(...args); showError(null); } catch (error) { showError(error); }
};

let session = { public: false, admin: false };
/* Visitors see malware URLs in unclickable form, so nobody (and no crawler) follows one by accident. */
const shown = (value) => (session.admin && !session.static) || !/^https?:/.test(value) ? value
  : value.replace(/^http/, "hxxp").replace(/^(hxxps?:\/\/)([^/]+)/, (_, scheme, host) => scheme + host.replaceAll(".", "[.]"));

const number = (n) => n.toLocaleString("en");
const plural = (n, word, many = word + "s") => `${number(n)} ${n === 1 ? word : many}`;
const capital = (s) => s[0].toUpperCase() + s.slice(1);
const day = (iso, options = { day: "numeric", month: "short", year: "numeric" }) =>
  iso ? new Date(iso + "T00:00:00Z").toLocaleDateString("en", { ...options, timeZone: "UTC" }) : "";
function ago(iso) {
  const minutes = Math.max(0, Math.round((Date.now() - new Date(iso)) / 60000));
  if (minutes < 1) return "just now";
  if (minutes < 60) return `${minutes} min ago`;
  if (minutes < 1440) return `${Math.round(minutes / 60)} h ago`;
  return `${Math.round(minutes / 1440)} d ago`;
}
const time = (iso) => el("time", { dateTime: iso, title: new Date(iso).toLocaleString() }, ago(iso));
const badge = (level, label = capital(level)) => el("span", { className: `badge ${level}` }, el("i"), label);

/* Charts */
const tip = $("tooltip");
function showTip(value, label, x, y) {
  tip.replaceChildren(el("strong", {}, value), label);
  tip.hidden = false;
  const box = tip.getBoundingClientRect();
  tip.style.left = Math.max(8, Math.min(x + 14, innerWidth - box.width - 8)) + "px";
  tip.style.top = Math.max(8, y - box.height - 10) + "px";
}
function tooltip(node, value, label) {
  const show = (x, y) => showTip(value, label, x, y);
  node.addEventListener("pointermove", (e) => show(e.clientX, e.clientY));
  node.addEventListener("pointerleave", () => { tip.hidden = true; });
  node.addEventListener("focus", () => { const r = node.getBoundingClientRect(); show(r.left, r.top + 20); });
  node.addEventListener("blur", () => { tip.hidden = true; });
}
function niceStep(max) {
  const raw = Math.max(1, max / 4), power = 10 ** Math.floor(Math.log10(raw));
  return [1, 2, 5, 10].map((m) => m * power).find((s) => s >= raw);
}
let trendData = null;
function drawTrend() {
  if (!trendData || !$("trend").clientWidth) return;
  const { trend, period } = trendData;
  const width = $("trend").clientWidth, height = 230, left = 34, bottom = 24, top = 10;
  const max = Math.max(...trend.map((b) => b.count));
  const step = niceStep(max), ceiling = Math.max(step, Math.ceil(max / step) * step);
  const y = (v) => top + (height - top - bottom) * (1 - v / ceiling);
  const slot = (width - left) / trend.length, bar = Math.min(24, slot - 2);
  const short = period === "12m" ? { month: "short" } : { day: "numeric", month: "short" };
  const name = (b) => period === "30d" ? day(b.start) : period === "90d" ? `Week from ${day(b.start)}`
    : day(b.start, { month: "long", year: "numeric" });
  const chart = svg("svg", { class: "chart", viewBox: `0 0 ${width} ${height}`, role: "group", "aria-label": $("trend-title").textContent });
  for (let v = 0; v <= ceiling; v += step) {
    const line = svg("line", { x1: left, x2: width, y1: y(v), y2: y(v), class: v ? "grid-line" : "axis-line" });
    chart.append(line, svg("text", { x: left - 8, y: y(v) + 4, "text-anchor": "end" }, String(v)));
  }
  const every = Math.ceil(60 / slot);
  trend.forEach((b, i) => {
    const x = left + slot * i + (slot - bar) / 2, h = y(0) - y(b.count), r = Math.min(4, h, bar / 2);
    const group = svg("g");
    if (b.count) group.append(svg("path", { class: "bar", d: `M${x},${y(0)}v${r - h}q0,${-r} ${r},${-r}h${bar - 2 * r}q${r},0 ${r},${r}v${h - r}z` }));
    const hit = svg("rect", { class: "hit", x: left + slot * i, y: top, width: slot, height: height - top - bottom, tabindex: 0, role: "img", "aria-label": `${name(b)}: ${b.count}` });
    tooltip(hit, plural(b.count, "vulnerability", "vulnerabilities"), name(b));
    group.append(hit);
    chart.append(group);
    if (i % every === 0) chart.append(svg("text", { x: left + slot * (i + .5), y: height - 6, "text-anchor": "middle" }, day(b.start, short)));
  });
  $("trend").replaceChildren(chart);
  $("trend-table").replaceChildren(table(["Period", "Added"], trend.map((b) => [name(b), number(b.count)])));
}
function bars(target, rows, empty) {
  const max = Math.max(1, ...rows.map((r) => r.count));
  target.replaceChildren(...rows.map((r) => {
    const fill = el("div", { className: `fill ${r.level || ""}` });
    fill.style.width = r.count ? `max(2px, ${(r.count / max) * 82}%)` : "0";
    return el("div", { className: "row" }, r.level ? badge(r.level) : el("span", { className: "name" }, r.name),
      el("div", { className: "track" }, fill, el("span", { className: "count" }, number(r.count))));
  }));
  if (!rows.length) target.append(el("p", { className: "empty" }, empty));
}

/* Tables: a cell is a string, a node, or [className, content...] */
function table(heads, rows) {
  const cell = (c) => Array.isArray(c) ? el("td", { className: c[0] }, ...c.slice(1)) : el("td", {}, c);
  /* On phones each row becomes a card, which drops the browser's own table roles, so they are spelled out. */
  const labelled = (c, i) => { const node = cell(c); node.dataset.label = heads[i]; node.setAttribute("role", "cell"); return node; };
  return el("table", { role: "table" }, el("thead", { role: "rowgroup" }, el("tr", { role: "row" }, ...heads.map((h) => el("th", { scope: "col", role: "columnheader" }, h)))),
    el("tbody", { role: "rowgroup" }, ...rows.map((r) => el("tr", { role: "row" }, ...r.map(labelled)))));
}
/* A bar for a share from 0 to 1, next to the number it shows */
function gauge(share, kind) {
  const fill = el("i");
  fill.style.width = share ? `max(2px, ${share * 100}%)` : "0";
  if (kind === "heat") fill.style.backgroundSize = `${100 / Math.max(share, .01)}% 100%`; // the colour shows how far along the whole bar it is
  return el("span", { className: `gauge ${kind}${share >= .5 ? " hot" : ""}` }, fill);
}
/* Counts up to a number once, the first time it is shown */
const counted = new Map();
function countUp(node, to, text) {
  const first = !counted.has(node);
  counted.set(node, node.textContent = text(to));
  if (!first || calm.matches || document.hidden) return;
  const from = Math.max(10 ** Math.floor(Math.log10(to)), Math.round(to * .6)), start = performance.now(); // same number of digits, so nothing moves
  const step = (at) => {
    const t = Math.min(1, Math.max(0, at - start) / 1100);
    node.textContent = t < 1 ? text(Math.round(from + (to - from) * (1 - (1 - t) ** 3))) : counted.get(node);
    if (t < 1) requestAnimationFrame(step);
  };
  step(start);
}
const detail = (text) => el("div", { className: "detail" }, text);

/* World */
const regions = new Intl.DisplayNames(["en"], { type: "region" });
const countryName = (code) => code ? regions.of(code) : "Unknown";
const FEW_ADDRESSES = 100000; // below this one listing swings the rate wildly, so none is shown
const rate = (c) => c.addresses < FEW_ADDRESSES ? null : c.total / c.addresses * 1e6;
const decimal = (n) => n === null ? "–" : n.toLocaleString("en", { maximumFractionDigits: n < 10 ? 1 : 0 });
let world = null, chosen = null;
const watching = {
  onHover(code, e) {
    if (!code || !world) { tip.hidden = true; return; }
    const c = world.countries.find((x) => x.code === code);
    showTip(countryName(code), !c?.total ? "No listed addresses" : plural(c.total, "listed address", "listed addresses"), e.clientX, e.clientY);
  },
  onPick: (code) => { if (world) visitCountry(code); },
};
/* The globe, or the flat map for those who prefer it or whose browser can't draw the globe */
const flatMap = createWorldMap($("map"), watching);
const globe = createGlobe($("globe"), { ...watching, onFail: () => { $("flat").hidden = true; showFlat(true); } });
let isFlat = !globe || saved("cybershield-map") === "flat", aimedAt = null;
const worldMap = () => isFlat ? flatMap : globe;
function saved(key) { try { return localStorage.getItem(key); } catch { return null; } }
function showFlat(flat) {
  isFlat = flat;
  $("globe").hidden = $("zoom-in").hidden = $("zoom-out").hidden = flat;
  $("map").hidden = !flat;
  $("flat").textContent = flat ? "Globe" : "Flat map";
  tip.hidden = true;
  if (!world) return;
  worldMap().select(chosen);
  act(() => worldMap().show(world))();
}
$("flat").hidden = !globe;
$("flat").addEventListener("click", () => {
  showFlat(!isFlat);
  try { localStorage.setItem("cybershield-map", isFlat ? "flat" : "globe"); } catch { /* storage is blocked: the choice lasts until reload */ }
});
$("zoom-in").addEventListener("click", () => globe.zoom(1.4));
$("zoom-out").addEventListener("click", () => globe.zoom(1 / 1.4));
function visitCountry(code) {
  pickCountry(code);
  aimedAt = code;
  globe?.fly(code);
}
async function getWorld() {
  world = await api("world");
  $("located").textContent = `, ${day(world.located, { month: "long", year: "numeric" })}`;
  const filter = $("country-filter"), kept = filter.value;
  filter.replaceChildren(filter.options[0], ...world.countries.filter((c) => c.total)
    .map((c) => el("option", { value: c.code }, countryName(c.code))).sort((a, b) => a.textContent.localeCompare(b.textContent)));
  filter.value = kept;
  if (filter.selectedIndex < 0) filter.value = "";
}
async function loadWorld() {
  await getWorld();
  const listed = world.countries.filter((c) => c.total), all = listed.reduce((n, c) => n + c.total, world.unknown);
  if (all) countUp($("headline"), all, (n) => `${number(n)} hostile addresses across ${plural(listed.length, "country", "countries")}`);
  else $("headline").textContent = "Malicious addresses around the world";
  const most = Math.max(1, ...listed.map((c) => c.total));
  $("top-countries").replaceChildren(...listed.slice(0, 10).map((c) => {
    const fill = el("span", { className: "fill" });
    fill.style.width = `${c.total / most * 100}%`;
    return el("button", { type: "button", onclick: () => visitCountry(c.code) }, el("span", {}, countryName(c.code)),
      el("span", { className: "track" }, fill), el("span", { className: "count" }, number(c.total)));
  }));
  if (!listed.length) $("top-countries").append(el("p", { className: "empty" }, "No addresses loaded yet."));
  pickCountry(chosen ?? listed[0]?.code);
  await worldMap().show(world);
  if (globe && chosen !== aimedAt) { globe.fly(chosen, true); aimedAt = chosen; }
}
function pickCountry(code) {
  const c = world.countries.find((x) => x.code === code);
  $("country").hidden = !c;
  if (!c) return;
  chosen = code;
  worldMap().select(code);
  const rank = world.countries.indexOf(c) + 1, all = world.countries.reduce((n, x) => n + x.total, world.unknown);
  const worst = world.worst.filter((w) => w.country === code), perMillion = rate(c);
  const levels = el("div", { className: "bars" });
  bars(levels, ["critical", "high", "medium", "low"].filter((level) => c[level]).map((level) => ({ level, count: c[level] })), "Nothing listed here right now.");
  $("country").replaceChildren(
    el("div", { className: "card-head" }, el("h2", { className: "big" }, countryName(code)), c.total ? el("span", { className: "note" }, `Number ${number(rank)} in the world`) : null),
    el("p", { className: "lede" }, c.total ? `${plural(c.total, "listed address", "listed addresses")}, ${decimal(c.total / all * 100)}% of the total` : "None of its addresses are on a threat list.",
      c.total && perMillion !== null ? `. That is ${decimal(perMillion)} of every million addresses it has.` : ""),
    ...(c.total ? [levels] : []),
    ...(worst.length ? [el("h3", {}, "Most dangerous here"), el("ul", { className: "worst" }, ...worst.slice(0, 4).map((w) =>
      el("li", {}, el("span", { className: "mono" }, w.value), el("span", {}, `Score ${w.score}`))))] : []),
    ...(c.total ? [el("button", { type: "button", onclick: () => {
      const form = $("indicators-form");
      form.reset();
      form.elements.type.value = "ip";
      form.elements.country.value = code;
      loadIndicators.restart();
      location.hash = "indicators";
    } }, c.total === 1 ? "See the address" : `See all ${number(c.total)} addresses`)] : []));
}
$("motion").addEventListener("click", (e) => {
  const paused = e.target.getAttribute("aria-pressed") !== "true";
  e.target.setAttribute("aria-pressed", paused);
  for (const map of [flatMap, globe]) map?.pause(paused);
});
$("check-form").addEventListener("submit", (e) => {
  e.preventDefault();
  $("scan-text").value = $("check").value;
  location.hash = "scan";
  $("scan-form").requestSubmit();
});
async function loadCountries() {
  await getWorld();
  drawCountries();
}
function drawCountries() {
  const { q, sort } = Object.fromEntries(new FormData($("countries-form")));
  const all = world.countries.reduce((n, c) => n + c.total, world.unknown), most = Math.max(1, ...world.countries.map((c) => c.total));
  const rows = world.countries.map((c, i) => ({ ...c, rank: c.total ? i + 1 : null, name: countryName(c.code), rate: rate(c) }))
    .filter((c) => c.name.toLowerCase().includes(q.trim().toLowerCase()) || c.code.toLowerCase() === q.trim().toLowerCase());
  rows.sort((a, b) => sort === "name" ? a.name.localeCompare(b.name) : (b[sort] ?? -1) - (a[sort] ?? -1) || b.total - a.total || a.name.localeCompare(b.name));
  $("countries-table").replaceChildren(rows.length ? table(["Rank", "Country", "Listed", "Critical", "High", "Medium", "Share", "Per million"], rows.map((c) => [
    ["num", c.rank ? number(c.rank) : "–"],
    ["nowrap", el("button", { type: "button", className: "link", onclick: () => { chosen = c.code; location.hash = "overview"; scrollTo(0, 0); } }, c.name)],
    ["num listed", el("span", {}, number(c.total)), gauge(c.total / most, "plain")], ["num", number(c.critical)], ["num", number(c.high)], ["num", number(c.medium)],
    ["num", c.total ? c.total / all < .001 ? "<0.1%" : `${decimal(c.total / all * 100)}%` : "0%"], ["num", decimal(c.rate)],
  ])) : el("p", { className: "empty" }, "No country matches."));
  $("countries-note").textContent = `${world.unknown ? `${plural(world.unknown, "listed address", "listed addresses")} couldn't be matched to a country. ` : ""}Places with fewer than ${number(FEW_ADDRESSES)} addresses show no rate, because a single listing would distort it.`;
}
$("countries-form").addEventListener("input", () => { if (world) drawCountries(); });
$("countries-form").addEventListener("submit", (e) => e.preventDefault());

/* Overview */
let period = "90d";
async function loadSummary() {
  $("charts").classList.add("loading");
  try {
    const asked = period, s = await api("summary?period=" + asked);
    if (asked !== period) return;
    $("flaws-now").textContent = `${plural(s.vulns_7d, "flaw")} joined the list in the last 7 days. Ransomware gangs use ${number(s.ransomware_total)} of all ${number(s.vulns_total)}.`;
    $("trend-title").textContent = `Added per ${{ "30d": "day", "90d": "week", "12m": "month" }[asked]} (${number(s.period.vulns)} in total)`;
    trendData = { trend: s.period.trend, period: asked };
    drawTrend();
    bars($("vendors"), s.period.vendors.map((v) => ({ name: v.vendor, count: v.count })), "No vulnerabilities added in this period.");
    for (const b of $("period").children) b.setAttribute("aria-pressed", b.dataset.period === period);
  } finally {
    $("charts").classList.remove("loading");
  }
}
function feedItem(item, action) {
  return el("li", {}, badge(item.severity), el("span", { className: "title" }, shown(item.title)),
    el("span", {}, time(item.ts), action), detail(item.detail));
}
async function loadAlerts() {
  if (!session.admin) return;
  const alerts = await api("alerts");
  $("alerts-card").hidden = !alerts.length;
  $("alerts").replaceChildren(...alerts.map((a) => feedItem(a, el("button", {
    className: "quiet", ariaLabel: `Acknowledge ${a.title}`,
    onclick: act(async () => { await api(`alerts/${encodeURIComponent(a.id)}/ack`, { method: "POST" }); await Promise.all([loadAlerts(), loadSummary()]); }),
  }, "Acknowledge"))));
}
async function loadEvents() {
  const events = await api("events");
  $("events").replaceChildren(...events.map((e) => feedItem(e)));
  if (!events.length) $("events").append(el("p", { className: "empty" }, "Loading threat feeds for the first time."));
}
async function loadFeeds() {
  const feeds = await api("feeds");
  const labels = { ok: "Up to date", error: "Failing", pending: "Waiting" };
  $("feeds").replaceChildren(...feeds.map((f) => el("li", {},
    el("span", {}, f.label), f.needs_key ? badge("pending", "Needs a key") : badge(f.status, labels[f.status]),
    el("span", { className: "detail" }, f.needs_key ? session.admin && !session.static ? "Get a free Auth-Key at auth.abuse.ch, then set XYNEX_ABUSECH_KEY" : "Not turned on yet"
      : f.last_success ? `${number(f.items)} entries, checked ${ago(f.last_success)}` : "No data yet",
      f.error && !f.needs_key ? `. ${f.error}` : ""),
    f.needs_key || !session.admin || session.static ? null : el("button", { className: "quiet", ariaLabel: `Check ${f.label} now`, onclick: act(async (e) => {
      const button = e.target;
      button.disabled = true;
      try { await api(`feeds/${f.name}/refresh`, { method: "POST" }); } finally { button.disabled = false; }
      await loadFeeds();
    }) }, "Check now"))));
}
const loadOverview = () => Promise.all([loadWorld(), loadToday(), loadSummary(), loadAlerts(), loadEvents(), loadFeeds()]);

/* Searchable, paged lists */
function pagedList(name, heads, row, empty) {
  let offset = 0, latest = 0;
  const form = $(name + "-form");
  async function load() {
    const ticket = ++latest;
    const query = new URLSearchParams([...new FormData(form), ["limit", PAGE], ["offset", offset]]);
    const { total, items } = await api(`${name}?${query}`);
    if (ticket !== latest) return; // a newer search has started
    $(name + "-table").replaceChildren(items.length ? table(heads, items.map(row)) : el("p", { className: "empty" }, empty));
    const go = (label, to, enabled) => el("button", { disabled: !enabled, onclick: act(async () => { offset = to; await load(); scrollTo(0, 0); }) }, label);
    $(name + "-pager").replaceChildren(...(total ? [go("Previous", offset - PAGE, offset > 0), go("Next", offset + PAGE, offset + PAGE < total),
      `${number(offset + 1)} to ${number(Math.min(offset + PAGE, total))} of ${number(total)}`] : []));
  }
  let timer;
  form.addEventListener("input", () => { clearTimeout(timer); timer = setTimeout(act(async () => { offset = 0; await load(); }), 200); });
  form.addEventListener("submit", (e) => e.preventDefault());
  load.restart = () => { offset = 0; };
  return load;
}
const loadVulns = pagedList("vulns", ["Vulnerability", "Severity", "Product", "Attack chance", "Added", "Due"], (v) => [
  ["wide", el("a", { href: `https://nvd.nist.gov/vuln/detail/${encodeURIComponent(v.cve)}`, target: "_blank", rel: "noreferrer" }, v.cve),
    el("div", {}, v.name), el("details", {}, el("summary", {}, "Details"), el("p", {}, v.description), el("p", {}, v.action))],
  ["nowrap", badge(v.severity), v.ransomware ? detail("Used by ransomware") : null],
  ["", v.vendor, detail(v.product)], ["num nowrap odds", v.chance == null ? "–" : chance(v.chance), v.chance == null ? null : gauge(v.chance, "heat")],
  ["num nowrap", day(v.date_added)], ["num nowrap", day(v.due_date)],
], "No vulnerabilities match.");
const loadIndicators = pagedList("indicators", ["Indicator", "Country", "Severity", "Score", "Seen in", "First seen here"], (i) => [
  ["wide mono", shown(i.value)], ["", countryName(i.country)], ["nowrap", badge(i.severity)], ["num", String(i.score)],
  ["full", ...i.sources.map((s) => el("div", {}, s.threat, detail(`${s.source}: ${s.detail}`)))],
  ["nowrap", time(i.first_seen)],
], "No indicators match.");

/* Scan */
$("scan-file").addEventListener("change", act(async (e) => {
  const file = e.target.files[0];
  e.target.value = "";
  if (!file) return;
  if (file.size > 5e6) throw new Error("That file is larger than 5 MB. Split it and scan the parts.");
  $("scan-text").value = await file.text();
}));
$("scan-form").addEventListener("submit", act(async (e) => {
  e.preventDefault();
  const button = e.submitter;
  if (button) button.disabled = true;
  try {
    const text = $("scan-text").value;
    if (text.length > 5e6) throw new Error("That text is over the 5 million character limit. Split it and scan the parts.");
    const { checked, hits } = await api("scan", { method: "POST", body: { text } });
    $("scan-result").replaceChildren(
      el("h2", {}, !checked ? "No IPs, URLs, domains or CVEs found in that text"
        : hits.length ? `${plural(hits.length, "match", "matches")} in ${plural(checked, "indicator")} checked`
          : `No matches in ${plural(checked, "indicator")} checked`));
    if (hits.length) {
      $("scan-result").append(el("div", { className: "card scroll rows" }, table(["Found", "Severity", "Why", "Times", "First line"],
        hits.map((h) => [["wide mono", shown(h.value)], ["nowrap", badge(h.severity)], ["wide", h.reason], ["num", number(h.count)], ["num", number(h.line)]]))));
    } else if (checked) {
      $("scan-result").append(el("p", { className: "lede" }, "This means none are in the feeds right now. It doesn't prove they are safe."));
    }
  } finally {
    if (button) button.disabled = false;
  }
}));

/* Made from today's lists, so an example always finds something */
$("scan-examples").addEventListener("click", act(async (e) => {
  const kind = e.target.dataset.example;
  if (!kind) return;
  if (!world) await getWorld();
  const [first, second] = world.worst.map((w) => w.value), flaws = (await api("vulns?q=&limit=2&offset=0")).items;
  $("scan-text").value = kind === "log" ? [
    `08:14:02 ALLOW 10.0.0.12 to 192.0.2.10 port 443`, `08:14:37 DENY ${first} to 10.0.0.12 port 22`,
    `08:14:38 DENY ${first} to 10.0.0.12 port 22`, `08:15:20 ALLOW 10.0.0.31 to 198.51.100.7 port 443`,
    `08:16:05 DENY ${second} to 10.0.0.12 port 3389`].join("\n")
    : `Hi team,\n\nPlease update these today:\n${flaws.map((f) => `- ${fullName(f)} (${f.cve})`).join("\n")}\n\nOur firewall also blocked a visit from ${first}. Is that one known?\n\nThanks`;
  $("scan-form").requestSubmit();
}));

/* Watchlist */
const KINDS = { ip: "IP address", cidr: "Network range", domain: "Domain", url: "URL", cve: "CVE", keyword: "Product keyword" };
async function loadWatchlist() {
  const items = await api("watchlist");
  $("watch-examples").hidden = Boolean(items.length);
  $("watch-table").replaceChildren(items.length ? table(["Watching", "Type", "Note", "Alerts", ""], items.map((w) => [
    ["wide", w.value], ["nowrap", KINDS[w.kind]], w.note, ["num", number(w.alerts)],
    el("button", { className: "quiet", ariaLabel: `Stop watching ${w.value}`, onclick: act(async () => {
      if (w.alerts && !confirm(`Stop watching ${w.value}? Its ${plural(w.alerts, "alert")} will be deleted too.`)) return;
      await api(`watchlist/${w.id}`, { method: "DELETE" });
      $("watch-message").textContent = "";
      await loadWatchlist();
    }) }, "Remove"),
  ])) : el("p", { className: "empty" }, "Nothing on the watchlist yet."));
}
$("watch-form").addEventListener("submit", act(async (e) => {
  e.preventDefault();
  const form = e.target;
  const added = await api("watchlist", { method: "POST", body: Object.fromEntries(new FormData(form)) });
  form.reset();
  $("watch-message").textContent = `Watching ${added.value} (${KINDS[added.kind].toLowerCase()}). ` +
    (added.alerts.length ? `${plural(added.alerts.length, "alert")} raised from current data.` : "Nothing in current data matches it.");
  await loadWatchlist();
}));

$("watch-examples").addEventListener("click", (e) => {
  if (e.target.tagName !== "BUTTON") return;
  $("watch-form").elements.value.value = e.target.textContent;
  $("watch-form").requestSubmit();
});

/* Menu groups: one open at a time */
const groups = [...document.querySelectorAll("nav .group")].map((node) => ({ node, button: node.querySelector("button"), menu: node.querySelector(".menu") }));
function openGroup(group) {
  for (const g of groups) { g.menu.hidden = g !== group; g.button.setAttribute("aria-expanded", g === group); }
}
for (const g of groups) {
  g.button.addEventListener("click", () => openGroup(g.menu.hidden ? g : null));
  g.node.addEventListener("focusout", (e) => { if (e.relatedTarget && !g.node.contains(e.relatedTarget)) openGroup(null); });
  g.node.addEventListener("keydown", (e) => { if (e.key === "Escape" && !g.menu.hidden) { openGroup(null); g.button.focus(); } });
  g.menu.addEventListener("click", (e) => { if (e.target.closest("a")) openGroup(null); });
}
addEventListener("pointerdown", (e) => { if (!e.target.closest("nav .group")) openGroup(null); });

/* Navigation */
const views = { overview: loadOverview, countries: loadCountries, vulns: loadVulns,
  indicators: () => Promise.all([world ? null : getWorld(), loadIndicators()]), scan: async () => {}, watchlist: loadWatchlist,
  report: loadReport, predictions: loadPredictions, time: loadTime, war: loadWar, arcade: loadArcade, login: async () => $("login-form").elements.password.focus() };
function current() {
  const [view] = location.hash.slice(1).split("/");
  const allowed = view === "login" ? session.public && !session.admin : view === "watchlist" ? session.admin : true;
  return Object.hasOwn(views, view) && allowed ? view : "overview";
}
let viewing = null;
const navigate = act(async () => {
  const view = current();
  openGroup(null);
  if (viewing && viewing !== view) scrollTo(0, 0);
  viewing = view;
  leaveExtras(view);
  tip.hidden = true;
  for (const name of Object.keys(views)) $("view-" + name).hidden = name !== view;
  for (const link of document.querySelectorAll("nav a")) {
    if (link.hash === "#" + view) link.setAttribute("aria-current", "page"); else link.removeAttribute("aria-current");
  }
  for (const g of groups) g.button.classList.toggle("here", Boolean(g.menu.querySelector("[aria-current]")));
  await views[view]();
});
addEventListener("hashchange", navigate);
$("period").addEventListener("click", act(async (e) => {
  if (e.target.dataset.period) { period = e.target.dataset.period; await loadSummary(); }
}));
$("ack-all").addEventListener("click", act(async () => { await api("alerts/ack", { method: "POST" }); await Promise.all([loadAlerts(), loadSummary()]); }));
new ResizeObserver(drawTrend).observe($("trend"));

/* Live updates: changes arrive in bursts, so coalesce them into one reload. */
let pending;
const reloadSoon = () => {
  clearTimeout(pending);
  // Spread visitors out so a feed update does not bring every browser back at the same instant.
  pending = setTimeout(() => { if (["overview", "report", "war"].includes(current())) act(views[current()])(); }, session.admin ? 300 : 300 + Math.random() * 4000);
};
const setLive = (state, text) => { $("live").className = "live " + state; $("live").textContent = text; };
let lost = false;
function connect() {
  const stream = new EventSource("/api/stream");
  stream.onopen = () => { setLive("on", "Live"); if (lost) reloadSoon(); lost = false; };
  stream.onerror = () => {
    lost = true;
    setLive("off", "Reconnecting");
    if (stream.readyState === EventSource.CLOSED) setTimeout(connect, 5000);
  };
  for (const kind of ["activity", "alerts", "feed"]) stream.addEventListener(kind, reloadSoon);
}
$("login-form").addEventListener("submit", act(async (e) => {
  e.preventDefault();
  await api("login", { method: "POST", body: { password: e.target.elements.password.value } });
  location.replace("/"); // reload, so the live stream reconnects as admin
}));
$("sign-out").addEventListener("click", act(async () => { await api("logout", { method: "POST" }); location.replace("/"); }));

async function start() {
  session = await api("session");
  for (const node of document.querySelectorAll("[data-admin]")) node.hidden = !session.admin;
  $("sign-in").hidden = !session.public || session.admin;
  $("sign-out").hidden = !session.public || !session.admin;
  $("ephemeral").hidden = !session.ephemeral;
  if (session.static) followSite(); else connect();
  await navigate();
}
/* The static site is republished on a schedule: say how old it is and pick up new versions. */
function followSite() {
  for (const node of document.querySelectorAll("[data-static]")) node.textContent = node.dataset.static;
  $("blocklist").href = "blocklist.txt";
  const label = () => setLive(Date.now() - new Date(staticApi.generated()) < 6 * 3600e3 ? "on" : "off", `Updated ${ago(staticApi.generated())}`);
  label();
  setInterval(label, 60000);
  setInterval(act(async () => { if (!document.hidden && await staticApi.refresh()) { label(); reloadSoon(); } }), 5 * 60000);
}
setInterval(() => { if (current() === "overview" && !document.hidden) act(() => Promise.all([loadEvents(), loadFeeds()]))(); }, 60000);
showFlat(isFlat);
setUpExtras();
act(start)();
