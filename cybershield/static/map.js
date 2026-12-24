"use strict";
/* The world map: one square per patch of land, lit by how many listed addresses fall on it.
   We only know an address's country, so each one is dropped on a random patch of that country. */
function createWorldMap(canvas, { onHover, onPick }) {
  const HEAT = [[100, "#fff3c4", 2.3], [30, "#ffc46b", 1.8], [10, "#ff8a47", 1.4], [3, "#ec4a33", 1.05], [0, "#b02c45", .9]];
  const PING_EVERY = 900, PING_LIFE = 2600;
  const still = matchMedia("(prefers-reduced-motion: reduce)");
  let map = null, counts = new Map(), worst = [], picture = null, hovered = null, selected = null;
  let paused = false, visible = false, frame = 0, pings = [], nextPing = 0, turn = 0;

  function random(seed) { // mulberry32: the same data always gives the same picture
    return () => {
      seed = (seed + 0x6d2b79f5) | 0;
      let t = Math.imul(seed ^ (seed >>> 15), 1 | seed);
      t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
      return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
    };
  }
  async function load() {
    const response = await fetch("static/world.json");
    if (!response.ok) throw new Error(`Couldn't load the world map (HTTP ${response.status}). Reload to try again.`);
    const { columns, codes, rows } = await response.json();
    const cells = new Map(codes.map((code) => [code, []]));
    rows.forEach((row, y) => {
      for (let i = 0; i < row.length; i += 3) {
        for (let x = row[i]; x < row[i] + row[i + 2]; x++) cells.get(codes[row[i + 1]]).push({ x, y, code: codes[row[i + 1]], n: 0 });
      }
    });
    const at = new Map([...cells.values()].flat().map((c) => [c.y * columns + c.x, c]));
    return { columns, rows: rows.length, cells, at };
  }
  function paint() {
    const width = Math.min(2400, Math.round(canvas.clientWidth * Math.min(devicePixelRatio || 1, 2)));
    if (!map || !width) return;
    const size = width / map.columns;
    canvas.width = width;
    canvas.height = Math.round(size * map.rows);
    picture = document.createElement("canvas");
    picture.width = canvas.width;
    picture.height = canvas.height;
    const g = picture.getContext("2d"), all = [...map.at.values()].sort((a, b) => a.n - b.n);
    const square = (c, scale) => g.fillRect((c.x + .5 - scale / 2) * size, (c.y + .5 - scale / 2) * size, scale * size, scale * size);
    g.fillStyle = "#4b1a2d";
    for (const c of all) if (!c.n) square(c, .72);
    for (const c of all) {
      if (c.n <= 20) continue;
      const x = (c.x + .5) * size, y = (c.y + .5) * size, r = size * (4 + Math.min(14, Math.sqrt(c.n) * .8));
      const glow = g.createRadialGradient(x, y, 0, x, y, r);
      glow.addColorStop(0, "rgba(255,110,50,.5)");
      glow.addColorStop(1, "rgba(255,60,40,0)");
      g.fillStyle = glow;
      g.fillRect(x - r, y - r, 2 * r, 2 * r);
    }
    for (const c of all) {
      if (!c.n) continue;
      const [, colour, scale] = HEAT.find(([over]) => c.n > over);
      g.fillStyle = colour;
      square(c, scale);
    }
    draw(performance.now());
  }
  const middle = (cells) => cells.reduce((sum, c) => ({ x: sum.x + c.x / cells.length, y: sum.y + c.y / cells.length }), { x: 0, y: 0 });
  function draw(now) {
    if (!picture) return;
    const g = canvas.getContext("2d"), size = canvas.width / map.columns;
    g.clearRect(0, 0, canvas.width, canvas.height);
    g.drawImage(picture, 0, 0);
    const ring = (c, radius, alpha, line = 1.6) => {
      g.globalAlpha = alpha;
      g.strokeStyle = "#fff";
      g.lineWidth = Math.max(1.5, size * line / 4);
      g.beginPath();
      g.arc((c.x + .5) * size, (c.y + .5) * size, radius * size, 0, 7);
      g.stroke();
      g.globalAlpha = 1;
    };
    for (const code of new Set([selected, hovered])) {
      const cells = map.cells.get(code);
      if (!cells) continue;
      if (code === hovered) {
        g.fillStyle = "rgba(255,255,255,.22)";
        for (const c of cells) g.fillRect(c.x * size, c.y * size, size, size);
      }
      g.fillStyle = "#fff"; // an outline, drawn along every side that faces another country or the sea
      const line = Math.max(1, size * .3), same = (x, y) => map.at.get(y * map.columns + x)?.code === code;
      for (const { x, y } of cells) {
        if (!same(x, y - 1)) g.fillRect(x * size, y * size, size, line);
        if (!same(x, y + 1)) g.fillRect(x * size, (y + 1) * size - line, size, line);
        if (!same(x - 1, y)) g.fillRect(x * size, y * size, line, size);
        if (!same(x + 1, y)) g.fillRect((x + 1) * size - line, y * size, line, size);
      }
      if (cells.length < 40) ring(middle(cells), 4 + Math.sqrt(cells.length), 1, 2.4);
    }
    for (const p of pings) {
      const age = (now - p.born) / PING_LIFE;
      if (age >= 0 && age < 1) ring(p.cell, 1 + age * 9, (1 - age) * .9);
    }
  }
  /* Rings mark the critical addresses one after another. They are listings, not attacks in progress. */
  function tick(now) {
    frame = 0;
    if (!moving()) { pings = []; draw(now); return; }
    if (now >= nextPing && worst.length) {
      const cells = map.cells.get(worst[turn++ % worst.length].country);
      if (cells?.length) pings.push({ born: now, cell: cells[Math.floor(Math.random() * cells.length)] });
      nextPing = now + PING_EVERY;
    }
    pings = pings.filter((p) => now - p.born < PING_LIFE);
    draw(now);
    frame = requestAnimationFrame(tick);
  }
  const moving = () => map && picture && visible && !paused && !still.matches && !document.hidden;
  const wake = () => { if (!frame) frame = requestAnimationFrame(tick); };

  /* The country under a point. Tiny ones win over a big neighbour, or nobody could ever hit them. */
  function find(event) {
    if (!map) return null;
    const box = canvas.getBoundingClientRect(), size = box.width / map.columns;
    const px = (event.clientX - box.left) / size - .5, py = (event.clientY - box.top) / size - .5;
    const reach = Math.max(2, Math.min(8, (event.pointerType === "touch" ? 16 : 7) / size));
    let best = null, least = Infinity;
    for (let y = Math.ceil(py - reach); y <= py + reach; y++) {
      for (let x = Math.ceil(px - reach); x <= px + reach; x++) {
        const c = map.at.get(y * map.columns + x), far = Math.hypot(x - px, y - py);
        if (!c || x < 0 || x >= map.columns || far > reach) continue;
        const score = far - (map.cells.get(c.code).length < 6 && far < reach * .45 ? reach : 0);
        if (score < least) { least = score; best = c.code; }
      }
    }
    return best;
  }
  canvas.addEventListener("pointermove", (e) => {
    if (e.pointerType === "touch") return;
    const code = find(e);
    canvas.style.cursor = code ? "pointer" : "";
    if (code !== hovered) { hovered = code; wake(); }
    onHover(code, e);
  });
  canvas.addEventListener("pointerleave", (e) => { hovered = null; wake(); onHover(null, e); });
  canvas.addEventListener("click", (e) => { const code = find(e); if (code) onPick(code); });
  still.addEventListener("change", wake);
  document.addEventListener("visibilitychange", wake);
  new IntersectionObserver(([entry]) => { visible = entry.isIntersecting; wake(); }).observe(canvas);
  new ResizeObserver(() => { if (picture?.width !== Math.min(2400, Math.round(canvas.clientWidth * Math.min(devicePixelRatio || 1, 2)))) { paint(); wake(); } }).observe(canvas);

  return {
    async show(world) {
      map ??= await load();
      const before = JSON.stringify([...counts]);
      counts = new Map(world.countries.filter((c) => c.total).map((c) => [c.code, c.total]));
      worst = world.worst;
      if (picture && before === JSON.stringify([...counts])) return;
      for (const [code, cells] of map.cells) {
        for (const c of cells) c.n = 0;
        const next = random(code.charCodeAt(0) * 256 + code.charCodeAt(1));
        for (let i = 0; cells.length && i < (counts.get(code) ?? 0); i++) cells[Math.floor(next() * cells.length)].n++;
      }
      paint();
      wake();
    },
    select(code) { selected = code; wake(); },
    pause(value) { paused = value; wake(); },
  };
}
