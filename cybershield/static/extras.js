"use strict";
/* Predictions, time machine, war room and arcade. Uses the helpers in app.js, which loads after this
   file and calls these functions only once a page is opened. */
const calm = matchMedia("(prefers-reduced-motion: reduce)");
const nvd = (cve) => el("a", { href: `https://nvd.nist.gov/vuln/detail/${encodeURIComponent(cve)}`, target: "_blank", rel: "noreferrer" }, cve);
const chance = (value) => value >= .995 ? ">99%" : value < .01 ? "<1%" : `${Math.round(value * 100)}%`;

/* "Microsoft Windows", but not "Microsoft Microsoft 365" */
const fullName = ({ vendor, product }) => product.toLowerCase().startsWith(vendor.toLowerCase()) ? product || vendor : `${vendor} ${product}`.trim();

/* Predictions */
async function loadPredictions() {
  const { items, date } = await api("predictions");
  $("predictions-date").textContent = date ? `Forecast from ${day(date)}.` : "";
  $("predictions-list").replaceChildren(...items.map((p) => {
    const fill = el("span", { className: "fill" }), maker = fullName(p);
    fill.style.width = `${p.chance * 100}%`;
    fill.style.backgroundSize = `${100 / Math.max(p.chance, .01)}% 100%`; // the colour shows how far along the whole bar it is
    return el("li", {}, el("span", { className: "chance" }, chance(p.chance)),
      el("div", {}, el("div", { className: "track" }, fill), el("p", { className: "title" }, maker || p.cve),
        p.title ? el("p", { className: "what" }, p.title) : null,
        el("p", { className: "detail" }, nvd(p.cve), p.published ? `, published ${day(p.published)}` : "")));
  }));
  if (!items.length) $("predictions-list").append(el("li", { className: "empty" }, "The forecast hasn't loaded yet. It is checked again with the next update."));
}

/* Daily report */
async function loadReport() {
  const reports = await api("reports"), asked = location.hash.split("/")[1];
  if (current() !== "report") return;
  const at = Math.max(0, reports.findIndex((r) => r.day === asked)), r = reports[at];
  $("report-body").hidden = !r;
  $("report-empty").hidden = Boolean(r);
  if (!r) return;
  const today = new Date().toISOString().slice(0, 10), link = (report) => report ? `#report/${report.day}` : null;
  $("report-day").textContent = day(r.day);
  $("report-headline").textContent = r.headline + ".";
  $("report-note").textContent = r.day === today ? "This report keeps updating until midnight UTC." : "";
  for (const [id, other] of [["report-older", reports[at + 1]], ["report-newer", reports[at - 1]]]) {
    $(id).hidden = !other;
    if (other) $(id).href = link(other);
  }
  $("report-flaws").replaceChildren(...r.flaws.map((f) => el("li", {}, el("p", { className: "title" }, fullName(f)),
    el("p", {}, f.name), el("p", {}, el("strong", {}, "How to stop it: "), f.action),
    el("p", { className: "detail" }, nvd(f.cve), f.ransomware ? ", used by ransomware gangs" : ""))));
  if (!r.flaws.length) $("report-flaws").append(el("li", { className: "empty" }, "No new ones."));
  $("report-jumps").replaceChildren(...r.jumps.map((j) => el("li", {}, el("p", { className: "leap" }, el("span", {}, chance(j.before)), " to ", el("strong", {}, chance(j.chance))),
    el("div", {}, el("p", { className: "title" }, fullName(j) || j.cve), j.title ? el("p", {}, j.title) : null, el("p", { className: "detail" }, nvd(j.cve))))));
  if (!r.jumps.length) $("report-jumps").append(el("li", { className: "empty" }, r.day === today && !r.scored ? "The next forecast isn't out yet." : "No big rises."));
  const moves = (id, list) => $(id).replaceChildren(...list.map((c) => {
    const change = c.total - c.before;
    return el("li", {}, el("span", {}, countryName(c.code)), el("strong", {}, `${change > 0 ? "+" : "−"}${number(Math.abs(change))}`), el("span", { className: "detail" }, `now ${number(c.total)}`));
  }), ...(list.length ? [] : [el("li", { className: "empty" }, r.since ? "None." : "Nothing to compare with yet.")]));
  moves("report-up", r.up);
  moves("report-down", r.down);
  $("report-since").textContent = r.since ? `Compared with ${day(r.since)}. ${plural(r.total, "listed address", "listed addresses")} in all.` : "Changes show up from the second day.";
}

/* The newest report in short, on the overview */
async function loadToday() {
  const [r] = await api("reports");
  $("today").hidden = !r;
  if (!r) return;
  $("today-day").textContent = r.day === new Date().toISOString().slice(0, 10) ? "What changed today" : `What changed on ${day(r.day)}`;
  $("today-headline").textContent = r.headline + ".";
  $("today-movers").replaceChildren(...[...r.up.slice(0, 2), ...r.down.slice(0, 2)].map((c) => {
    const change = c.total - c.before;
    return el("li", {}, el("strong", {}, `${change > 0 ? "+" : "−"}${number(Math.abs(change))}`), el("span", {}, countryName(c.code)));
  }));
}

/* A slider with a play button that walks through steps */
function player(name, { count, speed, show }) {
  const slider = $(name + "-slider"), button = $(name + "-play");
  let timer = 0;
  const stop = () => { clearInterval(timer); timer = 0; button.textContent = "Play"; };
  const go = (to) => { slider.value = to; slider.setAttribute("aria-valuetext", show(Number(slider.value))); };
  slider.max = count - 1;
  slider.disabled = button.disabled = count < 2;
  slider.oninput = () => { stop(); go(slider.value); };
  button.onclick = () => {
    if (timer) return stop();
    if (Number(slider.value) >= count - 1) go(0);
    button.textContent = "Pause";
    timer = setInterval(() => { go(Number(slider.value) + 1); if (Number(slider.value) >= count - 1) stop(); }, speed);
  };
  stop();
  go(count - 1);
  return { stop, play: () => { if (!timer) button.onclick(); } };
}

/* Time machine */
const RACERS = 10;
let race = null, replay = null, replayMap = null;
async function loadTime() {
  const [history, now] = await Promise.all([api("history"), api("world")]);
  if (current() !== "time") return;
  leaveTime();
  showRace(history.flaws);
  await showReplay(history, now);
}
function leaveTime() { race?.stop(); replay?.stop(); }
function showRace(flaws) {
  $("race-box").hidden = !flaws.length;
  if (!flaws.length) return;
  const months = [], totals = new Map(), frames = [];
  const [year, month] = flaws[0][0].split("-").map(Number), end = flaws.at(-1)[0];
  for (let i = 0; months.at(-1) !== end; i++) months.push(new Date(Date.UTC(year, month - 1 + i, 1)).toISOString().slice(0, 7));
  let all = 0, at = 0;
  for (const m of months) {
    let added = 0;
    for (; at < flaws.length && flaws[at][0] === m; at++) {
      totals.set(flaws[at][1], (totals.get(flaws[at][1]) ?? 0) + flaws[at][2]);
      added += flaws[at][2];
    }
    all += added;
    frames.push({ month: m, all, added, top: [...totals].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0])).slice(0, RACERS) });
  }
  const lanes = new Map();
  $("race").replaceChildren();
  const show = (i) => {
    const { month: m, all, added, top } = frames[i], most = top[0][1], title = day(m + "-01", { month: "long", year: "numeric" });
    $("race-date").textContent = title;
    $("race-total").textContent = `${plural(all, "attacked flaw")} so far, ${number(added)} added this month`;
    for (const [vendor, lane] of lanes) if (!top.some(([v]) => v === vendor)) { lane.node.remove(); lanes.delete(vendor); }
    top.forEach(([vendor, count], place) => {
      let lane = lanes.get(vendor);
      if (!lane) {
        const fill = el("span", { className: "fill" }), total = el("span", { className: "count" });
        lane = { fill, total, node: el("li", {}, el("span", { className: "name" }, vendor), el("span", { className: "track" }, fill, total)) };
        lane.node.style.transform = `translateY(${RACERS * 40}px)`;
        $("race").append(lane.node);
        lane.node.getBoundingClientRect(); // settle at the bottom first, so it slides in
        lanes.set(vendor, lane);
      }
      lane.node.style.transform = `translateY(${place * 40}px)`;
      lane.node.classList.toggle("leader", !place);
      lane.fill.style.width = `${count / most * 82}%`;
      lane.total.textContent = number(count);
    });
    return title;
  };
  race = player("race", { count: frames.length, speed: 420, show });
}
async function showReplay({ days, countries }, now) {
  $("replay-box").hidden = !days.length;
  if (!days.length) return;
  replayMap ??= createWorldMap($("replay-map"));
  const names = new Map(now.countries.map((c) => [c.code, c]));
  const show = (i) => {
    const totals = [...names.keys()].map((code) => ({ code, total: countries[code]?.[i] ?? 0 }));
    const all = Object.values(countries).reduce((n, counts) => n + counts[i], 0), title = day(days[i]);
    const before = i ? Object.values(countries).reduce((n, counts) => n + counts[i - 1], 0) : null;
    $("replay-date").textContent = title;
    $("replay-total").textContent = plural(all, "listed address", "listed addresses")
      + (before === null ? "" : all === before ? `, same as on ${day(days[i - 1])}` : `, ${number(Math.abs(all - before))} ${all > before ? "more" : "fewer"} than on ${day(days[i - 1])}`);
    act(() => replayMap.show({ countries: totals, worst: [] }))();
    return title;
  };
  $("replay-note").textContent = days.length < 2
    ? `Recording started on ${day(days[0])}. The lists don't keep their past, so this replay grows by one day every day. Come back tomorrow to press play.`
    : `${number(days.length)} days recorded since ${day(days[0])}. Each light is an address, placed at random inside its country.`;
  replay = player("replay", { count: days.length, speed: 700, show });
}

/* War room */
const STAY = 8000;
let war = null;
async function loadWar() {
  const [now, flaws] = await Promise.all([api("world"), api("vulns?q=&limit=30&offset=0")]);
  if (current() !== "war") return;
  if (war) { war.world = now; war.flaws = flaws.items; await war.map.show(now); return; }
  war = { world: now, flaws: flaws.items, stop: -1, turn: 0, timer: 0, idle: 0, paused: false, sound: null, lock: null };
  loadWar.map ??= createGlobe($("war-globe"), { tour: true, onFail: useFlatWar }) ?? flatWar();
  war.map = loadWar.map;
  document.body.classList.add("war");
  $("war-pause").textContent = "Pause";
  stir();
  await war.map.show(now);
  if (!war) return;
  war.map.pause(false);
  keepAwake();
  nextStop();
}
function flatWar() { // for browsers that can't draw the globe
  $("war-globe").hidden = true;
  $("war-map").hidden = false;
  return createWorldMap($("war-map"), { camera: true });
}
function useFlatWar() { // the graphics card gave up mid-show
  const map = loadWar.map = flatWar();
  if (!war) return;
  war.map = map;
  act(async () => { await map.show(war.world); if (war) nextStop(); })();
}
function leaveWar() {
  if (!war) return;
  clearTimeout(war.timer);
  clearTimeout(war.idle);
  war.sound?.close();
  war.lock?.release().catch(() => {});
  war.map.pause(true);
  war = null;
  $("war-sound").setAttribute("aria-pressed", false);
  document.body.classList.remove("war", "idle");
  if (document.fullscreenElement) document.exitFullscreen().catch(() => {});
}
async function keepAwake() { // a wall screen shouldn't dim; harmless where unsupported
  try { const lock = await navigator.wakeLock.request("screen"); if (war) war.lock = lock; else lock.release(); } catch { /* not available */ }
}
function nextStop() {
  clearTimeout(war.timer);
  const listed = war.world.countries.filter((c) => c.total), tour = listed.slice(0, 15);
  if (++war.stop > tour.length) war.stop = 0;
  const c = war.stop ? tour[war.stop - 1] : null, all = listed.reduce((n, x) => n + x.total, war.world.unknown);
  war.map.select(c?.code ?? null);
  war.map.fly(c?.code ?? null);
  const worst = c ? war.world.worst.find((w) => w.country === c.code) : war.world.worst[0];
  $("war-card").replaceChildren(
    el("p", { className: "rank" }, c ? `Number ${war.stop} in the world` : "The whole world"),
    el("h2", {}, c ? countryName(c.code) : number(all)),
    el("p", { className: "big" }, c ? plural(c.total, "hostile address", "hostile addresses") : `hostile addresses in ${plural(listed.length, "country", "countries")}`),
    el("p", {}, c ? `${number(c.critical)} critical, ${number(c.high)} high` : `${number(war.world.critical)} of them are critical`),
    worst ? el("p", {}, `Most dangerous${c ? " here" : ""}: `, el("span", { className: "mono" }, worst.value)) : null);
  const flaw = war.flaws.length ? war.flaws[war.turn++ % war.flaws.length] : null;
  $("war-flaw").replaceChildren(...(flaw ? [el("strong", {}, flaw.name), `. Used in real attacks, listed ${day(flaw.date_added)}.`] : []));
  blip();
  if (!war.paused) war.timer = setTimeout(nextStop, STAY);
}
function blip() { // a soft sonar ping on arrival
  const audio = war.sound;
  if (!audio) return;
  const at = audio.currentTime + (calm.matches ? .1 : 2.2), tone = audio.createOscillator(), level = audio.createGain();
  tone.frequency.setValueAtTime(war.stop ? 880 : 520, at);
  tone.frequency.exponentialRampToValueAtTime(war.stop ? 620 : 390, at + 1.2);
  level.gain.setValueAtTime(.0001, at);
  level.gain.exponentialRampToValueAtTime(.18, at + .02);
  level.gain.exponentialRampToValueAtTime(.0001, at + 1.4);
  tone.connect(level).connect(audio.destination);
  tone.start(at);
  tone.stop(at + 1.5);
}
function stir() { // hide the controls and pointer when nobody touches anything
  if (!war) return;
  document.body.classList.remove("idle");
  clearTimeout(war.idle);
  war.idle = setTimeout(() => { if (!$("war-controls").contains(document.activeElement) || !document.activeElement.matches(":focus-visible")) document.body.classList.add("idle"); }, 4000);
}
function setUpWar() {
  for (const kind of ["pointermove", "pointerdown", "keydown"]) document.addEventListener(kind, stir);
  document.addEventListener("keydown", (e) => { if (war && e.key === "Escape" && !document.fullscreenElement) location.hash = "overview"; });
  $("war-pause").addEventListener("click", () => {
    war.paused = !war.paused;
    $("war-pause").textContent = war.paused ? "Resume" : "Pause";
    war.map.pause(war.paused);
    if (war.paused) clearTimeout(war.timer); else nextStop();
  });
  $("war-next").addEventListener("click", nextStop);
  $("war-sound").addEventListener("click", (e) => {
    if (war.sound) { war.sound.close(); war.sound = null; } else { war.sound = new AudioContext(); blip(); }
    e.target.setAttribute("aria-pressed", Boolean(war.sound));
  });
  $("war-full").hidden = !document.documentElement.requestFullscreen;
  $("war-full").addEventListener("click", act(async () => {
    if (document.fullscreenElement) await document.exitFullscreen(); else await document.documentElement.requestFullscreen();
  }));
  document.addEventListener("fullscreenchange", () => { $("war-full").textContent = document.fullscreenElement ? "Leave full screen" : "Full screen"; });
  document.addEventListener("visibilitychange", () => { if (war && !document.hidden) keepAwake(); });
}

/* Arcade */
let arcade = null;
async function loadArcade() {
  const { items } = await api("vulns?q=&limit=220&offset=0");
  const card = (flaw) => [el("h2", {}, fullName(flaw)), el("p", {}, flaw.name),
    el("p", {}, el("strong", {}, "How to stop it: "), flaw.action), el("p", { className: "detail" }, nvd(flaw.cve), `, attacked since ${day(flaw.date_added)}`, flaw.ransomware ? ", used by ransomware gangs" : "")];
  arcade ??= createArcade($("arcade-screen"), {
    onHit: (flaw) => $("arcade-flaw").replaceChildren(...card(flaw)),
    onState({ state, score, best, stopped }) {
      $("arcade-cover").hidden = state === "playing";
      $("arcade-title").textContent = { ready: "Stop the flaws", paused: "Paused", over: "They got through" }[state] ?? "";
      $("arcade-text").textContent = state === "over" ? `You scored ${number(score)} and stopped ${plural(stopped.length, "flaw")}.${score && score === best ? " That is your best yet!" : ` Your best is ${number(best)}.`}`
        : state === "ready" ? `Every invader is a real flaw that attackers are using. The pale ones are used by ransomware and take two hits.${best ? ` Your best is ${number(best)}.` : ""}` : "Take a breath.";
      $("arcade-play").textContent = { ready: "Play", paused: "Carry on", over: "Play again" }[state] ?? "Play";
      $("arcade-stopped-box").hidden = state !== "over" || !stopped.length;
      if (state === "over") $("arcade-stopped").replaceChildren(...stopped.slice(0, 12).map((f) => el("li", {}, nvd(f.cve), ` ${fullName(f)}`)));
    },
  });
  arcade.load(items);
}
function setUpExtras() {
  setUpWar();
  $("arcade-play").addEventListener("click", () => arcade?.play());
}
/* Called on every page change, so nothing keeps running out of sight. */
function leaveExtras(view) {
  if (view !== "time") leaveTime();
  if (view !== "war") leaveWar();
  if (view !== "arcade") arcade?.pause();
}
