"use strict";
function random(seed) { // mulberry32: the same data always gives the same picture
  return () => {
    seed = (seed + 0x6d2b79f5) | 0;
    let t = Math.imul(seed ^ (seed >>> 15), 1 | seed);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}
async function loadGrid() {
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
  return { columns, rows: rows.length, cells, at, ...unproject(columns, rows.length) };
}
/* Undo the Equal Earth projection that tools/build_world.py draws the grid with. */
function unproject(columns, rows) {
  const TOP = 83.7, BOTTOM = -56, CENTRE = 11, [A, B, C, D] = [1.340264, -.081106, .000893, .003796], ROOT = Math.sqrt(3);
  const slant = (degrees) => Math.asin(ROOT / 2 * Math.sin(degrees * Math.PI / 180));
  const height = (t) => D * t ** 9 + C * t ** 7 + B * t ** 3 + A * t, slope = (t) => 9 * D * t ** 8 + 7 * C * t ** 6 + 3 * B * t ** 2 + A;
  const top = height(slant(TOP)), step = (top - height(slant(BOTTOM))) / rows, width = 4 * Math.PI / (ROOT * A);
  return {
    cellSize: step, // on a globe with a radius of 1; every cell covers the same area
    where(x, y) { // the centre of a cell, in radians
      const target = top - (y + .5) * step;
      let t = target / A;
      for (let i = 0; i < 8; i++) t -= (height(t) - target) / slope(t);
      const lon = ((x + .5) / columns - .5) * width * 3 * slope(t) / (2 * ROOT * Math.cos(t));
      return { lon: lon + CENTRE * Math.PI / 180, lat: Math.asin(2 / ROOT * Math.sin(t)) };
    },
  };
}
/* We only know an address's country, so each one is dropped on a random patch of that country. */
function scatter(map, counts) {
  for (const [code, cells] of map.cells) {
    for (const c of cells) c.n = 0;
    const next = random(code.charCodeAt(0) * 256 + code.charCodeAt(1));
    for (let i = 0; cells.length && i < (counts.get(code) ?? 0); i++) cells[Math.floor(next() * cells.length)].n++;
  }
}
/* The world map: one square per patch of land, lit by how many listed addresses fall on it. */
function createWorldMap(canvas, { onHover = () => {}, onPick = () => {}, camera = false } = {}) {
  const HEAT = [[100, "#fff3c4", 2.3], [30, "#ffc46b", 1.8], [10, "#ff8a47", 1.4], [3, "#ec4a33", 1.05], [0, "#b02c45", .9]];
  const PING_EVERY = 900, PING_LIFE = 2600;
  const still = matchMedia("(prefers-reduced-motion: reduce)");
  let map = null, ordered = [], ready = false, counts = new Map(), worst = [], picture = null, hovered = null, selected = null;
  let paused = false, visible = false, frame = 0, pings = [], nextPing = 0, turn = 0;

  /* Canvas pixels per cell when the whole world is in view. */
  const pixels = (css) => Math.min(2400, Math.round(css * Math.min(devicePixelRatio || 1, 2)));
  const wholeWorld = () => camera ? Math.min(canvas.width / map.columns, canvas.height / map.rows) : canvas.width / map.columns;
  const ember = document.createElement("canvas"); // one soft glow, stretched to whatever size is needed
  ember.width = ember.height = 128;
  {
    const g = ember.getContext("2d"), glow = g.createRadialGradient(64, 64, 0, 64, 64, 64);
    glow.addColorStop(0, "rgba(255,110,50,.5)");
    glow.addColorStop(1, "rgba(255,60,40,0)");
    g.fillStyle = glow;
    g.fillRect(0, 0, 128, 128);
  }
  function paintCells(g, size, zoom = 1, seen = () => true) {
    const square = (c, scale) => g.fillRect((c.x + .5 - scale / 2) * size, (c.y + .5 - scale / 2) * size, scale * size, scale * size);
    g.fillStyle = "#4b1a2d";
    for (const c of ordered) if (!c.n && seen(c, 0)) square(c, .72);
    for (const c of ordered) {
      const r = 4 + Math.min(14, Math.sqrt(c.n) * .8);
      if (c.n > 20 && seen(c, r)) g.drawImage(ember, (c.x + .5 - r) * size, (c.y + .5 - r) * size, 2 * r * size, 2 * r * size);
    }
    for (const c of ordered) {
      if (!c.n || !seen(c, 1)) continue;
      const [, colour, scale] = HEAT.find(([over]) => c.n > over);
      g.fillStyle = colour;
      square(c, 1 + (scale - 1) / zoom); // up close, each square keeps to its own place
    }
  }
  function paint() {
    const width = pixels(canvas.clientWidth);
    if (!map || !width) return;
    canvas.width = width;
    canvas.height = camera ? pixels(canvas.clientHeight) : Math.round(width / map.columns * map.rows);
    ordered = [...map.at.values()].sort((a, b) => a.n - b.n);
    if (camera) { ready = true; draw(performance.now()); return; }
    picture = document.createElement("canvas");
    picture.width = canvas.width;
    picture.height = canvas.height;
    paintCells(picture.getContext("2d"), wholeWorld());
    ready = true;
    draw(performance.now());
  }
  const middle = (cells) => cells.reduce((sum, c) => ({ x: sum.x + c.x / cells.length, y: sum.y + c.y / cells.length }), { x: 0, y: 0 });

  /* Camera: where it looks (in cells) and how close, easing from one country to the next. */
  let shot = { x: 0, y: 0, zoom: 1, across: .5, down: .5 }, from = null, to = null, leftAt = 0;
  const FLIGHT = 2600;
  function target(code) {
    const cells = map.cells.get(code);
    const wide = canvas.width > canvas.height; // the caption sits bottom left on wide screens, below on tall ones
    if (!cells?.length) return { x: map.columns / 2, y: map.rows / 2, zoom: 1, across: .5, down: wide ? .46 : .36 };
    // Ignore the outermost tenth, so that far-off islands don't pull the view away.
    const span = (key) => { const v = cells.map((c) => c[key]).sort((a, b) => a - b); return [v[Math.floor(v.length * .1)], v[Math.ceil(v.length * .9) - 1]]; };
    const [x0, x1] = span("x"), [y0, y1] = span("y"), base = wholeWorld();
    return { x: (x0 + x1 + 1) / 2, y: (y0 + y1 + 1) / 2, across: wide ? .67 : .5, down: wide ? .46 : .36,
      zoom: Math.max(1.5, Math.min(5.5, canvas.width * .34 / ((x1 - x0 + 3) * base), canvas.height * .4 / ((y1 - y0 + 3) * base))) };
  }
  function look(now) {
    if (!to) return shot;
    const t = Math.min(1, (now - leftAt) / FLIGHT), ease = t < .5 ? 4 * t ** 3 : 1 - (2 - 2 * t) ** 3 / 2;
    const mix = (key) => from[key] + (to[key] - from[key]) * ease;
    // Pull back in mid-flight, more so for longer trips.
    const lift = 1 - Math.min(.55, Math.hypot(to.x - from.x, to.y - from.y) / map.columns) * Math.sin(Math.PI * ease);
    shot = { x: mix("x"), y: mix("y"), across: mix("across"), down: mix("down"), zoom: Math.max(1, mix("zoom") * lift) };
    if (t === 1) to = null;
    return shot;
  }
  function draw(now) {
    if (!ready || !canvas.width) return;
    const g = canvas.getContext("2d");
    let size = wholeWorld(), closeness = 1;
    g.setTransform(1, 0, 0, 1, 0, 0);
    g.clearRect(0, 0, canvas.width, canvas.height);
    if (camera) {
      const { x, y, zoom, across, down } = look(now);
      closeness = zoom;
      size *= zoom;
      const left = canvas.width * across - x * size, up = canvas.height * down - y * size;
      g.setTransform(1, 0, 0, 1, left, up);
      paintCells(g, size, zoom, (c, r) => (c.x + 1 + r) * size + left > 0 && (c.x - r) * size + left < canvas.width
        && (c.y + 1 + r) * size + up > 0 && (c.y - r) * size + up < canvas.height);
    } else {
      g.drawImage(picture, 0, 0);
    }
    const ring = (c, radius, alpha, line = 1.6) => {
      g.globalAlpha = alpha;
      g.strokeStyle = "#fff";
      g.lineWidth = Math.max(1.5, size / closeness * line / 4);
      g.beginPath();
      g.arc((c.x + .5) * size, (c.y + .5) * size, radius * size / Math.sqrt(closeness), 0, 7);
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
      const line = Math.max(1, size / closeness * .4), same = (x, y) => map.at.get(y * map.columns + x)?.code === code;
      for (const { x, y } of cells) {
        if (!same(x, y - 1)) g.fillRect(x * size, y * size, size, line);
        if (!same(x, y + 1)) g.fillRect(x * size, (y + 1) * size - line, size, line);
        if (!same(x - 1, y)) g.fillRect(x * size, y * size, line, size);
        if (!same(x + 1, y)) g.fillRect((x + 1) * size - line, y * size, line, size);
      }
      if (cells.length < (camera ? 6 : 40)) ring(middle(cells), 4 + Math.sqrt(cells.length), 1, 2.4);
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
  const moving = () => map && ready && visible && !paused && !still.matches && !document.hidden;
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
  if (!camera) canvas.addEventListener("pointermove", (e) => {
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
  new ResizeObserver(() => {
    if (canvas.width !== pixels(canvas.clientWidth) || (camera && canvas.height !== pixels(canvas.clientHeight))) { paint(); wake(); }
  }).observe(canvas);

  return {
    async show(world) {
      map ??= await loadGrid();
      if (camera && !ready) shot = target(null);
      const before = JSON.stringify([...counts]);
      counts = new Map(world.countries.filter((c) => c.total).map((c) => [c.code, c.total]));
      worst = world.worst;
      if (ready && before === JSON.stringify([...counts])) return;
      scatter(map, counts);
      paint();
      wake();
    },
    /* Move the camera to a country, or back out to the whole world. */
    fly(code) {
      if (!map) return;
      from = { ...shot };
      to = target(code);
      leftAt = performance.now();
      if (still.matches || paused) { shot = to; to = null; }
      wake();
    },
    select(code) { selected = code; wake(); },
    pause(value) { paused = value; wake(); },
  };
}
