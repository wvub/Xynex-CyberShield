"use strict";
/* Threat arcade: every invader is a flaw from CISA's list, newest first. */
function createArcade(canvas, { onHit, onState }) {
  const CRAB = ["00100000100", "00010001000", "00111111100", "01101110110", "11111111111", "10111111101", "10100000101", "00011011000"];
  const SQUID = ["00000100000", "00001110000", "00011111000", "00110101100", "00111111100", "00001010000", "00010101000", "00101010100"];
  const ROWS = ["#ff6a3d", "#ffb14f", "#ff8a7a", "#ffc46b", "#ff6a3d"], BOSS = "#fff3c4";
  const STORE = "cybershield-arcade";
  let flaws = [], W = 960, H = 600, columns = 11, state = "ready", frame = 0, last = 0, clock = 0;
  let ship, invaders, shots, bombs, sparks, block, wave, score, lives, cooldown, bombIn, safeUntil, stopped, next;
  const keys = new Set();
  let firing = false;
  const best = () => { try { return Number(localStorage.getItem(STORE)) || 0; } catch { return 0; } };

  function size() {
    const narrow = canvas.clientWidth < 620;
    [W, H, columns] = narrow ? [480, 640, 6] : [960, 600, 11];
    canvas.width = W * 2;
    canvas.height = H * 2;
    canvas.style.aspectRatio = `${W} / ${H}`;
  }
  function deal() {
    invaders = [];
    for (let i = 0; i < columns * 5 && flaws.length; i++) {
      const flaw = flaws[next++ % flaws.length];
      invaders.push({ flaw, column: i % columns, row: Math.floor(i / columns), life: flaw.ransomware ? 2 : 1 });
    }
    block = { x: 0, y: 0, way: 1 };
    shots = []; bombs = [];
    bombIn = 1.5;
  }
  function start() {
    size();
    ship = W / 2; wave = 1; score = 0; lives = 3; cooldown = 0; safeUntil = 0; stopped = []; next = 0; sparks = []; clock = 0;
    deal();
    go("playing");
    canvas.focus({ preventScroll: true });
  }
  function go(to) {
    state = to;
    let record = best();
    if (to === "over" && score > record) {
      record = score;
      try { localStorage.setItem(STORE, score); } catch { /* storage is blocked: play on without a record */ }
    }
    onState({ state, score, best: record, stopped });
    last = performance.now();
    if (!frame) frame = requestAnimationFrame(tick);
  }
  const place = (v) => ({ x: (W - columns * 62) / 2 + v.column * 62 + 9 + block.x, y: 70 + v.row * 50 + block.y });
  function burst(x, y, colour) { for (let i = 0; i < 12; i++) sparks.push({ x, y, angle: i * .5236, born: clock, colour }); }
  function step(dt) {
    clock += dt;
    const move = (keys.has("ArrowRight") || keys.has("d") ? 1 : 0) - (keys.has("ArrowLeft") || keys.has("a") ? 1 : 0);
    ship = Math.max(30, Math.min(W - 30, ship + move * 460 * dt));
    cooldown -= dt;
    if ((firing || keys.has(" ")) && cooldown <= 0) { shots.push({ x: ship, y: H - 62 }); cooldown = .28; }

    const speed = (24 + wave * 8) * (1 + 2.2 * (1 - invaders.length / (columns * 5)));
    block.x += block.way * speed * dt;
    const xs = invaders.map((v) => place(v).x);
    if (Math.max(...xs) > W - 56 && block.way > 0 || Math.min(...xs) < 12 && block.way < 0) { block.way *= -1; block.y += 16; }

    bombIn -= dt;
    if (bombIn <= 0) {
      const near = invaders.filter((v) => Math.abs(place(v).x + 22 - ship) < 60); // half of them take aim
      const from = near.length && Math.random() < .5 ? near : invaders;
      const p = place(from[Math.floor(Math.random() * from.length)]);
      bombs.push({ x: p.x + 22, y: p.y + 30 });
      bombIn = Math.max(.45, 1.5 - wave * .15) * (.6 + Math.random() * .8);
    }
    for (const s of shots) {
      s.y -= 620 * dt;
      const v = invaders.find((v) => { const p = place(v); return s.x > p.x - 3 && s.x < p.x + 47 && s.y > p.y && s.y < p.y + 34; });
      if (!v) continue;
      s.gone = true;
      const p = place(v);
      burst(p.x + 22, p.y + 16, v.flaw.ransomware ? BOSS : ROWS[v.row]);
      if (--v.life) continue;
      invaders.splice(invaders.indexOf(v), 1);
      score += v.flaw.ransomware ? 150 : 50;
      stopped = [v.flaw, ...stopped.filter((f) => f.cve !== v.flaw.cve)];
      onHit(v.flaw);
    }
    shots = shots.filter((s) => !s.gone && s.y > 0);
    for (const b of bombs) {
      b.y += (200 + wave * 20) * dt;
      if (clock < safeUntil || Math.abs(b.x - ship) > 32 || b.y < H - 58 || b.y > H - 26) continue;
      b.gone = true;
      lives--;
      safeUntil = clock + 1.6;
      burst(ship, H - 45, "#ffe9dc");
    }
    bombs = bombs.filter((b) => !b.gone && b.y < H);
    sparks = sparks.filter((s) => clock - s.born < .5);
    if (lives <= 0 || invaders.some((v) => place(v).y > H - 100)) return go("over");
    if (!invaders.length) { wave++; deal(); }
  }
  function render() {
    const g = canvas.getContext("2d");
    g.setTransform(2, 0, 0, 2, 0, 0);
    g.fillStyle = "#0d0207";
    g.fillRect(0, 0, W, H);
    g.fillStyle = "#5c2438";
    for (let i = 0; i < 70; i++) g.fillRect((i * 397) % W, ((i * 211) % H + clock * (1 + i % 3) * 14) % H, 1 + i % 3, 1 + i % 3);
    if (!invaders) return;
    for (const v of invaders) {
      const p = place(v), boss = v.flaw.ransomware, sprite = boss ? SQUID : CRAB, hop = Math.floor(clock * 2 + v.column) % 2 * 4;
      g.fillStyle = boss ? v.life > 1 ? BOSS : "#d8b98a" : ROWS[v.row];
      sprite.forEach((line, y) => { for (let x = 0; x < line.length; x++) if (line[x] === "1") g.fillRect(p.x + x * 4, p.y + y * 4 + hop, 4, 4); });
    }
    g.fillStyle = "#fff";
    for (const s of shots) g.fillRect(s.x - 2, s.y, 4, 16);
    g.fillStyle = "#ff6a3d";
    for (const b of bombs) g.fillRect(b.x - 3, b.y, 6, 14);
    for (const s of sparks) {
      const far = (clock - s.born) * 110;
      g.fillStyle = s.colour;
      g.fillRect(s.x + Math.cos(s.angle) * far - 3, s.y + Math.sin(s.angle) * far - 3, 6, 6);
    }
    if (clock >= safeUntil || Math.floor(clock * 10) % 2) {
      g.fillStyle = "#7fd6a8";
      g.fillRect(ship - 28, H - 42, 56, 14); g.fillRect(ship - 20, H - 50, 40, 10); g.fillRect(ship - 4, H - 62, 8, 14);
    }
    g.fillStyle = "#7d3a4c";
    g.fillRect(0, H - 18, W, 3);
    g.fillStyle = "#ffe9dc";
    g.font = '700 20px "Familjen Grotesk", sans-serif';
    g.textAlign = "left";
    g.fillText(`Score ${score}`, 18, 34);
    g.textAlign = "center";
    g.fillText(`Wave ${wave}`, W / 2, 34);
    g.textAlign = "right";
    g.fillText(`Lives ${Math.max(0, lives)}`, W - 18, 34);
  }
  function tick(now) {
    frame = 0;
    if (state === "playing") {
      const dt = Math.min(.05, (now - last) / 1000);
      last = now;
      step(dt);
    }
    render();
    if (state === "playing" && !frame) frame = requestAnimationFrame(tick);
  }
  const aim = (e) => { const box = canvas.getBoundingClientRect(); ship = Math.max(30, Math.min(W - 30, (e.clientX - box.left) / box.width * W)); };
  canvas.addEventListener("pointermove", (e) => { if (state === "playing") aim(e); });
  canvas.addEventListener("pointerdown", (e) => {
    if (state !== "playing") return;
    canvas.setPointerCapture(e.pointerId);
    aim(e);
    firing = true;
  });
  for (const kind of ["pointerup", "pointercancel"]) canvas.addEventListener(kind, () => { firing = false; });
  const key = (e) => e.key.length === 1 ? e.key.toLowerCase() : e.key;
  canvas.addEventListener("keydown", (e) => {
    if (key(e) === "p" || key(e) === "Escape") { if (state === "playing") go("paused"); return; }
    if (![" ", "ArrowLeft", "ArrowRight", "a", "d"].includes(key(e))) return;
    e.preventDefault();
    keys.add(key(e));
  });
  canvas.addEventListener("keyup", (e) => keys.delete(key(e)));
  function pause() {
    keys.clear();
    firing = false;
    if (state === "playing") go("paused");
  }
  canvas.addEventListener("blur", pause);
  document.addEventListener("visibilitychange", () => { if (document.hidden) pause(); });

  return {
    load(list) {
      flaws = list;
      if (state !== "ready") return;
      size(); ship = W / 2; wave = 1; score = 0; lives = 3; next = 0; shots = []; bombs = []; sparks = []; safeUntil = 0;
      deal();
      go("ready");
    },
    play() { if (state === "paused") { go("playing"); canvas.focus({ preventScroll: true }); } else start(); },
    pause,
  };
}
