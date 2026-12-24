"use strict";
/* The same data as the flat map, wrapped around a globe. Each patch of land is a tile, and each patch
   with listed addresses grows a column: the more addresses, the taller and hotter it is.
   Returns null when the browser can't do WebGL 2, so the page can fall back to the flat map. */
function createGlobe(canvas, { onHover = () => {}, onPick = () => {}, onFail = () => {} } = {}) {
  const gl = canvas.getContext("webgl2", { antialias: true, alpha: false });
  if (!gl) return null;
  const DISTANCE = 3.6, SPIN = .07, REST = 5000, FLIGHT = 1400, NEAREST = 5;
  const PING_EVERY = 900, PING_LIFE = 2600, PINGS = 4;
  const still = matchMedia("(prefers-reduced-motion: reduce)");
  const clamp = (v, low, high) => Math.max(low, Math.min(high, v));

  /* Shaders. Positions are on a unit sphere, turned by "turn" to face the viewer, who looks down the z axis. */
  const COMMON = `#version 300 es
    precision highp float;
    uniform mat3 turn; uniform vec2 lens;
    const float D = ${DISTANCE.toFixed(2)};
    vec4 project(vec3 p) { float w = D - p.z; return vec4(p.xy * lens, (w - D) * w / 2., w); }`;
  const FRAG = "#version 300 es\nprecision highp float;\nout vec4 colour;\n";
  const ball = program(`${COMMON}
    in vec2 corner; out vec2 at;
    void main() { at = corner; gl_Position = vec4(corner, 0., 1.); }`, `${FRAG}
    in vec2 at; uniform vec2 lens;
    const float D = ${DISTANCE.toFixed(2)};
    void main() {
      vec3 ray = normalize(vec3(at / lens, -1.));
      float b = D * ray.z, near = sqrt(max(0., D * D - b * b)); // how close the ray passes to the centre
      vec3 sea = vec3(.129, .027, .067);
      float edge = b * b - D * D + 1.;
      if (edge > 0.) {
        vec3 p = vec3(0., 0., D) + ray * (-b - sqrt(edge));
        float rim = pow(1. - max(0., dot(p, -ray)), 2.6), light = max(0., dot(p, normalize(vec3(-.55, .6, .6))));
        colour = vec4(vec3(.105, .008, .03) + vec3(.17, .012, .035) * light + vec3(1., .13, .09) * rim * .85, 1.);
        float w = D - p.z;
        gl_FragDepth = (w - D) / 2. * .5 + .5 + .002;
      } else {
        float halo = exp(-(near - 1.) * 9.) * .62 + exp(-(near - 1.) * 2.6) * .16;
        colour = vec4(sea + vec3(1., .1, .07) * halo, 1.);
        gl_FragDepth = 1.;
      }
      colour.rgb += (fract(sin(dot(gl_FragCoord.xy, vec2(12.9898, 78.233))) * 43758.5453) - .5) / 160.; // hides banding in the glow
    }`);
  const land = program(`${COMMON}
    in vec3 shape; in vec3 place; in float count; in float country;
    uniform float picked, hovered, size; out vec3 tint;
    void main() {
      float heat = clamp(log(count + 1.) / log(400.), 0., 1.), tall = count > 0. ? .006 + min(.4, .011 * sqrt(count)) : .0;
      vec3 east = normalize(vec3(place.z, 0., -place.x) + vec3(1e-6, 0., 0.)), north = cross(place, east);
      float wide = size * (count > 0. ? .92 : .74);
      vec3 p = (place + (east * shape.x + north * shape.y) * wide) * (1.001 + tall * shape.z);
      vec3 cold = vec3(.46, .07, .12), warm = vec3(1., .10, .08), hot = vec3(1., .80, .70);
      vec3 base = count > 0. ? mix(vec3(.62, .05, .09), warm, min(1., heat * 2.2)) : cold;
      tint = count > 0. ? mix(base * .55, mix(base, hot, smoothstep(.45, 1., heat)), shape.z) : base;
      if (country == picked) tint = mix(tint, vec3(1., .56, .44), count > 0. ? .2 + .5 * shape.z * (.55 + .45 * heat * 1.6) : .45);
      if (country == hovered) tint = mix(tint, vec3(1.), .38);
      vec3 q = turn * p;
      tint *= .6 + .4 * smoothstep(.1, .8, (turn * place).z);
      gl_Position = project(q);
    }`, `${FRAG}in vec3 tint; void main() { colour = vec4(tint, 1.); }`);
  const glow = program(`${COMMON}
    in vec2 corner; in vec4 spot; out vec2 at; out float power;
    void main() {
      at = corner; vec3 q = turn * spot.xyz;
      float r = .05 + min(.2, .008 * sqrt(spot.w));
      power = clamp(sqrt(spot.w) / 22., .16, .75) * smoothstep(-.05, .35, q.z);
      gl_Position = project(q * 1.02 + vec3(corner * r, .06));
    }`, `${FRAG}
    in vec2 at; in float power;
    void main() { float f = max(0., 1. - length(at)); colour = vec4(vec3(1., .16, .09) * f * f * power, 1.); }`);
  const ring = program(`${COMMON}
    in vec2 corner; uniform vec3 place; uniform float radius; out vec2 at;
    void main() {
      at = corner * 1.1;
      vec3 east = normalize(vec3(place.z, 0., -place.x) + vec3(1e-6, 0., 0.)), north = cross(place, east);
      gl_Position = project(turn * (normalize(place + (east * at.x + north * at.y) * radius) * 1.012));
    }`, `${FRAG}
    in vec2 at; uniform float alpha, line;
    void main() {
      float far = abs(length(at) - 1. + line), soft = fwidth(length(at));
      colour = vec4(vec3(1., .9, .86) * alpha * (1. - smoothstep(line - soft, line + soft, far)), 1.);
    }`);

  function program(vertex, fragment) {
    const made = gl.createProgram();
    for (const [kind, source] of [[gl.VERTEX_SHADER, vertex], [gl.FRAGMENT_SHADER, fragment]]) {
      const shader = gl.createShader(kind);
      gl.shaderSource(shader, source);
      gl.compileShader(shader);
      gl.attachShader(made, shader);
    }
    gl.linkProgram(made);
    if (!gl.getProgramParameter(made, gl.LINK_STATUS)) {
      console.warn("Globe unavailable:", [...gl.getAttachedShaders(made)].map((s) => gl.getShaderInfoLog(s)).join(" ") || gl.getProgramInfoLog(made));
      return null;
    }
    const uniforms = {};
    for (let i = 0; i < gl.getProgramParameter(made, gl.ACTIVE_UNIFORMS); i++) {
      const { name } = gl.getActiveUniform(made, i);
      uniforms[name] = gl.getUniformLocation(made, name);
    }
    return { made, uniforms };
  }
  if (![ball, land, glow, ring].every(Boolean)) return null;

  const fill = (data, buffer = gl.createBuffer()) => {
    gl.bindBuffer(gl.ARRAY_BUFFER, buffer);
    gl.bufferData(gl.ARRAY_BUFFER, new Float32Array(data), gl.STATIC_DRAW);
    return buffer;
  };
  const SQUARE = [-1, -1, 1, -1, 1, 1, -1, -1, 1, 1, -1, 1];
  const quad = fill(SQUARE);
  const TOP = []; // a tile, then the four walls that turn it into a column
  for (let i = 0; i < 12; i += 2) TOP.push(SQUARE[i] / 2, SQUARE[i + 1] / 2, 1);
  const WALLS = [];
  for (const [a, b] of [[[-.5, -.5], [.5, -.5]], [[.5, -.5], [.5, .5]], [[.5, .5], [-.5, .5]], [[-.5, .5], [-.5, -.5]]]) {
    WALLS.push(...a, 0, ...b, 0, ...b, 1, ...a, 0, ...b, 1, ...a, 1);
  }
  const box = fill([...TOP, ...WALLS]);
  function layout(entry, fields) { // fields: [name, buffer, size, stride, offset, once per instance]
    const array = gl.createVertexArray();
    gl.bindVertexArray(array);
    for (const [name, buffer, size, stride, offset, each] of fields) {
      const at = gl.getAttribLocation(entry.made, name);
      gl.bindBuffer(gl.ARRAY_BUFFER, buffer);
      gl.enableVertexAttribArray(at);
      gl.vertexAttribPointer(at, size, gl.FLOAT, false, stride * 4, offset * 4);
      if (each) gl.vertexAttribDivisor(at, 1);
    }
    return array;
  }
  const tiles = gl.createBuffer(), columns = gl.createBuffer(), sparks = gl.createBuffer();
  const cellFields = (buffer) => [["shape", box, 3, 3, 0], ["place", buffer, 3, 5, 0, 1], ["count", buffer, 1, 5, 3, 1], ["country", buffer, 1, 5, 4, 1]];
  const shapes = {
    ball: layout(ball, [["corner", quad, 2, 2, 0]]), tiles: layout(land, cellFields(tiles)), columns: layout(land, cellFields(columns)),
    glow: layout(glow, [["corner", quad, 2, 2, 0], ["spot", sparks, 4, 4, 0, 1]]), ring: layout(ring, [["corner", quad, 2, 2, 0]]),
  };

  let map = null, cells = [], amounts = { tiles: 0, columns: 0, sparks: 0 }, codes = [], worst = [], counted = "";
  let view = { lon: .35, lat: .35, zoom: 1 }, flight = null, drift = { lon: 0, lat: 0 }, restUntil = 0;
  let selected = null, hovered = null, paused = false, visible = false, lost = false, frame = 0, last = 0;
  let pings = [], nextPing = 0, turns = 0;

  function place(cell) {
    const { lon, lat } = map.where(cell.x, cell.y);
    return [Math.cos(lat) * Math.sin(lon), Math.sin(lat), Math.cos(lat) * Math.cos(lon)];
  }
  function middle(code) {
    const own = map.cells.get(code);
    if (!own?.length) return null;
    const sum = [0, 1, 2].map((k) => own.reduce((n, c) => n + c.p[k], 0)), size = Math.hypot(...sum) || 1;
    return sum.map((v) => v / size);
  }
  function upload() {
    const pack = (list) => list.flatMap((c) => [...c.p, c.n, codes.indexOf(c.code)]);
    const bare = cells.filter((c) => !c.n), lit = cells.filter((c) => c.n), bright = lit.filter((c) => c.n > 14);
    fill(pack(bare), tiles);
    fill(pack(lit), columns);
    fill(bright.flatMap((c) => [...c.p, c.n]), sparks);
    amounts = { tiles: bare.length, columns: lit.length, sparks: bright.length };
  }

  /* View */
  const reach = () => { // half the canvas in lens units: the globe fills 80% of the shorter side
    const shape = canvas.width / canvas.height, scale = .8 * Math.sqrt(DISTANCE ** 2 - 1) * Math.min(1, shape) * view.zoom;
    return [scale / shape, scale];
  };
  function matrix() { // column by column
    const a = Math.cos(view.lon), b = Math.sin(view.lon), c = Math.cos(view.lat), d = Math.sin(view.lat);
    return [a, -b * d, b * c, 0, c, d, -b, -a * d, a * c];
  }
  const near = (from, to) => from + ((to - from + Math.PI) % (2 * Math.PI) + 2 * Math.PI) % (2 * Math.PI) - Math.PI; // the short way round
  function fly(code, now = false) {
    const p = map && middle(code);
    if (!p) return;
    const to = { lon: near(view.lon, Math.atan2(p[0], p[2])), lat: clamp(Math.asin(p[1]) * .85, -1.2, 1.2), zoom: view.zoom };
    drift = { lon: 0, lat: 0 };
    restUntil = performance.now() + FLIGHT + REST * 2;
    if (now || still.matches) view = to; else flight = { from: { ...view }, to, start: performance.now() };
    wake();
  }
  function zoom(by) {
    view.zoom = clamp(view.zoom * by, 1, NEAREST);
    flight = null;
    restUntil = performance.now() + REST;
    wake();
  }
  function rotate(dx, dy) {
    view.lon -= dx;
    view.lat = clamp(view.lat + dy, -1.45, 1.45);
  }

  function draw(now) {
    if (!map || lost || !canvas.width) return;
    const lens = reach(), turn = matrix();
    const use = (entry, shape) => {
      gl.useProgram(entry.made);
      gl.uniform2fv(entry.uniforms.lens, lens);
      if (entry.uniforms.turn) gl.uniformMatrix3fv(entry.uniforms.turn, false, turn);
      gl.bindVertexArray(shape);
      return entry.uniforms;
    };
    gl.viewport(0, 0, canvas.width, canvas.height);
    gl.disable(gl.BLEND);
    gl.enable(gl.DEPTH_TEST);
    gl.depthFunc(gl.LEQUAL);
    gl.depthMask(true);
    gl.clear(gl.DEPTH_BUFFER_BIT);
    use(ball, shapes.ball);
    gl.drawArrays(gl.TRIANGLES, 0, 6);
    const u = use(land, shapes.tiles);
    gl.uniform1f(u.picked, map.cells.has(selected) ? codes.indexOf(selected) : -2);
    gl.uniform1f(u.hovered, hovered && hovered !== selected ? codes.indexOf(hovered) : -2);
    gl.uniform1f(u.size, map.cellSize);
    gl.drawArraysInstanced(gl.TRIANGLES, 0, 6, amounts.tiles);
    gl.bindVertexArray(shapes.columns);
    gl.drawArraysInstanced(gl.TRIANGLES, 0, 30, amounts.columns);
    gl.enable(gl.BLEND);
    gl.blendFunc(gl.ONE, gl.ONE);
    gl.depthMask(false);
    use(glow, shapes.glow);
    gl.drawArraysInstanced(gl.TRIANGLES, 0, 6, amounts.sparks);
    const r = use(ring, shapes.ring);
    const circle = (p, radius, alpha, line) => {
      gl.uniform3fv(r.place, p);
      gl.uniform1f(r.radius, radius);
      gl.uniform1f(r.alpha, alpha);
      gl.uniform1f(r.line, line);
      gl.drawArrays(gl.TRIANGLES, 0, 6);
    };
    for (const code of new Set([selected, hovered])) { // tiny countries would be easy to miss without a ring
      const own = code && map.cells.get(code);
      if (own?.length && own.length < 40) circle(middle(code), (.035 + Math.sqrt(own.length) * .008) / Math.sqrt(view.zoom), 1, .06);
    }
    for (const p of pings) {
      const age = (now - p.born) / PING_LIFE;
      if (age >= 0 && age < 1) circle(p.p, .01 + age * .11, (1 - age) * .9, .035);
    }
  }
  const moving = () => visible && !paused && !still.matches && !document.hidden;
  function tick(now) {
    frame = 0;
    if (!map || lost || !visible) return;
    const dt = Math.min(.05, (now - last) / 1000);
    last = now;
    if (flight) {
      const t = Math.min(1, (now - flight.start) / FLIGHT), ease = t < .5 ? 4 * t ** 3 : 1 - (2 - 2 * t) ** 3 / 2;
      for (const key of ["lon", "lat"]) view[key] = flight.from[key] + (flight.to[key] - flight.from[key]) * ease;
      if (t === 1) flight = null;
    }
    const coasting = !fingers.size && Math.hypot(drift.lon, drift.lat) > .02;
    if (coasting) {
      rotate(drift.lon * dt, drift.lat * dt);
      for (const key of ["lon", "lat"]) drift[key] *= Math.exp(-3 * dt);
    }
    if (moving()) {
      if (!flight && !fingers.size && !hovered) view.lon -= SPIN * dt * clamp((now - restUntil) / 1500, 0, 1) / view.zoom;
      if (now >= nextPing && worst.length) {
        const own = map.cells.get(worst[turns++ % worst.length].country);
        if (own?.length) pings.push({ born: now, p: own[Math.floor(Math.random() * own.length)].p });
        nextPing = now + PING_EVERY;
      }
      pings = pings.filter((p) => now - p.born < PING_LIFE).slice(-PINGS);
    } else {
      pings = [];
    }
    draw(now);
    if (moving() || flight || coasting) frame = requestAnimationFrame(tick);
  }
  const wake = () => { if (!frame) { last = performance.now(); frame = requestAnimationFrame(tick); } };

  /* The country under a point, or null for the sea and the sky. Tiny ones win over a big neighbour. */
  function find(event) {
    if (!map) return null;
    const bounds = canvas.getBoundingClientRect(), lens = reach();
    const x = ((event.clientX - bounds.left) / bounds.width * 2 - 1) / lens[0], y = (1 - (event.clientY - bounds.top) / bounds.height * 2) / lens[1];
    const size = Math.hypot(x, y, 1), b = -DISTANCE / size, edge = b * b - DISTANCE ** 2 + 1;
    if (edge < 0) return null;
    const far = -b - Math.sqrt(edge), q = [x / size * far, y / size * far, DISTANCE - far / size], m = matrix();
    const p = [0, 1, 2].map((k) => m[k * 3] * q[0] + m[k * 3 + 1] * q[1] + m[k * 3 + 2] * q[2]);
    const pixel = 2 / (bounds.height * lens[1]) * (DISTANCE - 1), limit = Math.max(map.cellSize * 1.2, (event.pointerType === "touch" ? 16 : 7) * pixel);
    let best = null, least = Infinity;
    for (const c of cells) {
      const away = Math.hypot(c.p[0] - p[0], c.p[1] - p[1], c.p[2] - p[2]);
      if (away > limit) continue;
      const score = away - (map.cells.get(c.code).length < 6 && away < limit * .6 ? limit : 0);
      if (score < least) { least = score; best = c.code; }
    }
    return best;
  }

  /* Drag to turn, pinch or use the buttons to zoom. Up and down swipes on a phone still scroll the page. */
  const fingers = new Map();
  let travelled = 0, spread = 0, movedAt = 0;
  const apart = () => { const [a, b] = [...fingers.values()]; return Math.hypot(a.x - b.x, a.y - b.y); };
  const hover = (code, e) => {
    canvas.style.cursor = fingers.size ? "grabbing" : code ? "pointer" : "grab";
    if (code !== hovered) { hovered = code; wake(); }
    onHover(code, e);
  };
  canvas.addEventListener("pointerdown", (e) => {
    if (e.button) return;
    canvas.setPointerCapture(e.pointerId);
    fingers.set(e.pointerId, { x: e.clientX, y: e.clientY });
    if (fingers.size === 1) travelled = 0; else { travelled = Infinity; spread = apart(); }
    drift = { lon: 0, lat: 0 };
    movedAt = e.timeStamp;
  });
  canvas.addEventListener("pointermove", (e) => {
    const finger = fingers.get(e.pointerId);
    if (!finger) { if (e.pointerType !== "touch") hover(find(e), e); return; }
    const dx = e.clientX - finger.x, dy = e.clientY - finger.y;
    finger.x = e.clientX;
    finger.y = e.clientY;
    if (fingers.size > 1) { const now = apart(); zoom(now / (spread || now)); spread = now; return; }
    travelled += Math.hypot(dx, dy);
    if (travelled < 6) return;
    flight = null;
    hover(null, e);
    const pace = 2 / (canvas.clientHeight * reach()[1]) * (DISTANCE - 1), seconds = Math.max(.004, (e.timeStamp - movedAt) / 1000);
    rotate(dx * pace, dy * pace);
    drift = { lon: drift.lon * .6 + dx * pace / seconds * .4, lat: drift.lat * .6 + dy * pace / seconds * .4 };
    movedAt = e.timeStamp;
    restUntil = performance.now() + REST;
    wake();
  });
  const release = (e) => {
    if (!fingers.delete(e.pointerId)) return;
    if (e.timeStamp - movedAt > 80 || still.matches || travelled === Infinity) drift = { lon: 0, lat: 0 };
    drift = { lon: clamp(drift.lon, -4, 4), lat: clamp(drift.lat, -4, 4) };
    if (e.type === "pointerup" && travelled < 6) { const code = find(e); if (code) onPick(code); }
    canvas.style.cursor = "";
    wake();
  };
  canvas.addEventListener("pointerup", release);
  canvas.addEventListener("pointercancel", release);
  canvas.addEventListener("pointerleave", (e) => { if (!fingers.size) hover(null, e); });
  canvas.addEventListener("wheel", (e) => { // a trackpad pinch arrives as Ctrl + wheel; plain scrolling moves the page
    if (!e.ctrlKey) return;
    e.preventDefault();
    zoom(Math.exp(-clamp(e.deltaY, -50, 50) * .01));
  }, { passive: false });
  canvas.addEventListener("keydown", (e) => {
    const step = .15 / view.zoom, [dx, dy] = { ArrowLeft: [step, 0], ArrowRight: [-step, 0], ArrowUp: [0, step], ArrowDown: [0, -step] }[e.key] ?? [0, 0];
    if (e.key === "+" || e.key === "=") zoom(1.3); else if (e.key === "-") zoom(1 / 1.3); else if (!dx && !dy) return;
    e.preventDefault();
    flight = null;
    rotate(dx, dy);
    restUntil = performance.now() + REST;
    wake();
  });
  canvas.addEventListener("webglcontextlost", () => { lost = true; onFail(); });
  still.addEventListener("change", wake);
  document.addEventListener("visibilitychange", wake);
  new IntersectionObserver(([entry]) => { visible = entry.isIntersecting; wake(); }).observe(canvas);
  new ResizeObserver(() => {
    const sharp = Math.min(devicePixelRatio || 1, 2, 2400 / Math.max(1, canvas.clientWidth));
    const width = Math.round(canvas.clientWidth * sharp), height = Math.round(canvas.clientHeight * sharp);
    if (!width || canvas.width === width && canvas.height === height) return;
    canvas.width = width;
    canvas.height = height;
    draw(performance.now());
    wake();
  }).observe(canvas);

  return {
    async show(world) {
      if (!map) {
        map = await loadGrid();
        codes = [...map.cells.keys()];
        cells = [...map.at.values()];
        for (const c of cells) c.p = place(c);
      }
      worst = world.worst;
      const now = JSON.stringify(world.countries.map((c) => [c.code, c.total]));
      if (now !== counted) {
        counted = now;
        scatter(map, new Map(world.countries.map((c) => [c.code, c.total])));
        upload();
      }
      wake();
    },
    fly,
    zoom,
    select(code) { selected = code; wake(); },
    pause(value) { paused = value; wake(); },
  };
}
