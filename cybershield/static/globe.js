"use strict";
/* The same data as the flat map, wrapped around a globe. Each patch of land is a tile, and each patch
   with listed addresses grows a column: the more addresses, the taller and hotter it is.
   Returns null when the browser can't do WebGL 2, so the page can fall back to the flat map. */
function createGlobe(canvas, { onHover = () => {}, onPick = () => {}, onFail = () => {}, tour = false } = {}) {
  const gl = canvas.getContext("webgl2", { antialias: false, alpha: false, powerPreference: "high-performance" });
  if (!gl) return null;
  const DISTANCE = 3.6, SPIN = .07, REST = tour ? 0 : 5000, FLIGHT = tour ? 2600 : 1400, NEAREST = 5;
  const PING_EVERY = 900, PING_LIFE = 2600, PINGS = 4;
  const GROW = 1800, SPARKS = 320, SLOW = 30; // milliseconds, how many, and milliseconds per frame
  const still = matchMedia("(prefers-reduced-motion: reduce)");
  const clamp = (v, low, high) => Math.max(low, Math.min(high, v));

  /* Shaders. Positions are on a unit sphere, turned by "turn" to face the viewer, who looks down the z axis. */
  const COMMON = `#version 300 es
    precision highp float;
    uniform mat3 turn; uniform vec2 lens, shift;
    const float D = ${DISTANCE.toFixed(2)};
    const vec3 SUN = vec3(-.55, .62, .56);
    float height(float count) { return .006 + min(.4, .011 * sqrt(count)); }
    vec4 project(vec3 p) { float w = D - p.z; return vec4(p.xy * lens + shift * w, (w - D) * w / 2., w); }`;
  const FRAG = "#version 300 es\nprecision highp float;\nout vec4 colour;\n";
  const ball = program(`${COMMON}
    in vec2 corner; out vec2 at;
    void main() { at = corner; gl_Position = vec4(corner, 0., 1.); }`, `${FRAG}
    in vec2 at; uniform vec2 lens, shift; uniform mat3 turn;
    const float D = ${DISTANCE.toFixed(2)};
    const vec3 SUN = vec3(-.55, .62, .56);
    float hash(vec3 p) { p = fract(p * .1031); p += dot(p, p.zyx + 31.32); return fract((p.x + p.y) * p.z); }
    vec3 stars(vec3 way, float scale, float rarity) {
      vec3 p = way * scale, cell = floor(p), spot = vec3(hash(cell), hash(cell + 7.), hash(cell + 13.)) * .6 + .2;
      float pick = hash(cell + 29.), size = .05 + .09 * hash(cell + 41.);
      return pick < rarity ? mix(vec3(1., .42, .34), vec3(1., .9, .84), hash(cell + 3.)) * smoothstep(size, 0., length(fract(p) - spot)) : vec3(0.);
    }
    void main() {
      vec3 ray = normalize(vec3((at - shift) / lens, -1.));
      float b = D * ray.z, near = sqrt(max(0., D * D - b * b)); // how close the ray passes to the centre
      float edge = b * b - D * D + 1.;
      vec3 closest = normalize(vec3(0., 0., D) - ray * b);
      float day = .5 + .5 * smoothstep(-.75, .75, dot(closest, SUN));
      if (edge > 0.) {
        vec3 p = vec3(0., 0., D) + ray * (-b - sqrt(edge));
        float facing = max(0., dot(p, -ray)), light = max(0., dot(p, SUN));
        float shine = pow(max(0., dot(reflect(-SUN, p), -ray)), 14.);
        vec3 sea = vec3(.045, .003, .014) + vec3(.17, .010, .030) * light * light + vec3(.42, .05, .05) * shine * .55;
        colour = vec4(sea + (vec3(1., .10, .07) * pow(1. - facing, 3.2) * .95 + vec3(1., .42, .30) * pow(1. - facing, 9.) * .7) * day, 1.);
        float w = D - p.z;
        gl_FragDepth = (w - D) / 2. * .5 + .5 + .002;
      } else {
        vec3 way = ray * turn; // the sky turns with the globe
        float halo = exp(-(near - 1.) * 13.) * .75 + exp(-(near - 1.) * 3.4) * .2;
        vec3 sky = vec3(.0736, .016, .0385) + stars(way, 46., .16) * .55 + stars(way, 95., .10) * .3;
        colour = vec4(sky + (vec3(1., .10, .07) * halo + vec3(1., .5, .36) * exp(-(near - 1.) * 60.) * .35) * day, 1.);
        gl_FragDepth = 1.;
      }
    }`);
  const land = program(`${COMMON}
    in vec3 shape, face; in vec3 place; in float count, country, edge; // edge: 1 on a coast, 2 on a border, else 0
    uniform float picked, hovered, size, grow; out vec3 tint;
    void main() {
      float heat = clamp(log(count + 1.) / log(400.), 0., 1.), tall = count > 0. ? height(count) * grow : 0.;
      vec3 east = normalize(vec3(place.z, 0., -place.x) + vec3(1e-6, 0., 0.)), north = cross(place, east);
      float wide = size * (count > 0. ? .86 : .74);
      vec3 p = (place + (east * shape.x + north * shape.y) * wide) * (1.001 + tall * shape.z);
      vec3 base = count > 0. ? mix(vec3(.60, .04, .07), vec3(1., .10, .07), min(1., heat * 2.4)) : vec3(.30, .03, .065);
      if (count > 0.) base = mix(base * .3, mix(base, vec3(1., .80, .66), smoothstep(.4, .95, heat)), shape.z);
      if (edge == 1. && count == 0.) base = vec3(.74, .10, .12);
      vec3 facing = turn * normalize(east * face.x + north * face.y + place * face.z), up = turn * place;
      tint = base * (.62 + .55 * max(0., dot(facing, SUN)));
      if (country == picked) tint = edge > 0. ? mix(tint, vec3(1., .66, .50), .85) : mix(tint, vec3(1., .20, .13), count > 0. ? .3 : .45);
      if (country == hovered) tint = mix(tint, vec3(1., .86, .8), .4);
      tint *= mix(vec3(.62, .24, .24), vec3(1.), smoothstep(.0, .6, up.z)); // redder towards the edge
      gl_Position = project(turn * p);
    }`, `${FRAG}in vec3 tint; void main() { colour = vec4(tint, 1.); }`);
  const beam = program(`${COMMON}
    in vec2 corner; in vec4 spot; uniform float grow; out vec2 at; out float power;
    void main() {
      float along = corner.y * .5 + .5;
      vec3 q = turn * spot.xyz, up = q * height(spot.w) * 2.1 * grow, side = normalize(cross(up, vec3(0., 0., 1.)) + vec3(1e-6, 0., 0.));
      at = vec2(corner.x, along);
      power = clamp(sqrt(spot.w) / 20., .1, .9) * smoothstep(-.35, .2, q.z);
      gl_Position = project(q + up * along + side * corner.x * (.007 + .012 * along));
    }`, `${FRAG}
    in vec2 at; in float power;
    void main() { colour = vec4(vec3(1., .26, .15) * pow(1. - abs(at.x), 2.) * pow(1. - at.y, 1.6) * power, 1.); }`);
  const glow = program(`${COMMON}
    in vec2 corner; in vec4 spot; uniform float zoom; out vec2 at; out float power;
    void main() {
      at = corner; vec3 q = turn * spot.xyz;
      power = clamp(sqrt(spot.w) / 24., .12, .6) / zoom * smoothstep(-.05, .4, q.z);
      gl_Position = project(q * 1.02 + vec3(corner * (.05 + min(.17, .007 * sqrt(spot.w))) / sqrt(zoom), .06));
    }`, `${FRAG}
    in vec2 at; in float power;
    void main() { float f = max(0., 1. - length(at)); colour = vec4(vec3(1., .15, .08) * f * f * power, 1.); }`);
  const spark = program(`${COMMON}
    in vec2 corner; in vec4 spot; uniform float time; out vec2 at; out float power;
    void main() {
      float age = fract(time * (.10 + .12 * fract(spot.w * 7.)) + spot.w);
      vec3 sway = vec3(sin(spot.w * 90. + time), cos(spot.w * 70. + time * .8), 0.) * .008 * age;
      vec3 q = turn * (spot.xyz * (1.01 + age * .17)) + sway;
      at = corner; power = sin(3.14159 * sqrt(age)) * smoothstep(-.1, .4, q.z);
      gl_Position = project(q + vec3(corner * .0065, 0.));
    }`, `${FRAG}
    in vec2 at; in float power;
    void main() { float f = max(0., 1. - length(at)); colour = vec4(vec3(1., .46, .26) * f * f * power * 1.5, 1.); }`);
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

  /* The glow: keep the bright parts, blur them small, then add them back over the picture. */
  const FLAT = "#version 300 es\nin vec2 corner; out vec2 at; void main() { at = corner * .5 + .5; gl_Position = vec4(corner, 0., 1.); }";
  const bright = program(FLAT, `${FRAG}
    in vec2 at; uniform sampler2D picture;
    void main() { vec3 c = texture(picture, at).rgb; colour = vec4(c * smoothstep(.32, 1., max(c.r, max(c.g, c.b))), 1.); }`);
  const blur = program(FLAT, `${FRAG}
    in vec2 at; uniform sampler2D picture; uniform vec2 stride;
    void main() {
      vec3 c = texture(picture, at).rgb * .227;
      c += (texture(picture, at + stride * 1.385).rgb + texture(picture, at - stride * 1.385).rgb) * .316;
      c += (texture(picture, at + stride * 3.231).rgb + texture(picture, at - stride * 3.231).rgb) * .0703;
      colour = vec4(c, 1.);
    }`);
  const finish = program(FLAT, `${FRAG}
    in vec2 at; uniform sampler2D picture, tight, broad; uniform float strength, frame;
    void main() {
      vec3 c = texture(picture, at).rgb + (texture(tight, at).rgb * .55 + texture(broad, at).rgb * .75) * strength;
      c = mix(c, 1. - exp(-c * 1.5), .45); // soften the very brightest spots
      vec2 side = smoothstep(vec2(0.), vec2(.05, .09), min(at, 1. - at)); // melt into the page at the sides
      c = mix(vec3(.0902, .0196, .0471), c, max(frame, side.x * side.y));
      c += (fract(sin(dot(gl_FragCoord.xy, vec2(12.9898, 78.233))) * 43758.5453) - .5) / 160.; // hides banding
      colour = vec4(c, 1.);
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
  if (![ball, land, beam, glow, spark, ring, bright, blur, finish].every(Boolean)) return null;

  const fill = (data, buffer = gl.createBuffer()) => {
    gl.bindBuffer(gl.ARRAY_BUFFER, buffer);
    gl.bufferData(gl.ARRAY_BUFFER, new Float32Array(data), gl.STATIC_DRAW);
    return buffer;
  };
  const SQUARE = [-1, -1, 1, -1, 1, 1, -1, -1, 1, 1, -1, 1];
  const quad = fill(SQUARE);
  const BOX = []; // corners and the way each face looks: a tile first, then the walls that turn it into a column
  for (let i = 0; i < 12; i += 2) BOX.push(SQUARE[i] / 2, SQUARE[i + 1] / 2, 1, 0, 0, 1);
  for (const [x, y] of [[0, -1], [1, 0], [0, 1], [-1, 0]]) {
    const a = [x / 2 + y / 2, y / 2 - x / 2], b = [x / 2 - y / 2, y / 2 + x / 2];
    for (const [end, z] of [[a, 0], [b, 0], [b, 1], [a, 0], [b, 1], [a, 1]]) BOX.push(...end, z, x, y, 0);
  }
  const box = fill(BOX);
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
  const tiles = gl.createBuffer(), columns = gl.createBuffer(), beams = gl.createBuffer(), sparks = gl.createBuffer();
  const cellFields = (buffer) => [["shape", box, 3, 6, 0], ["face", box, 3, 6, 3], ["place", buffer, 3, 6, 0, 1],
    ["count", buffer, 1, 6, 3, 1], ["country", buffer, 1, 6, 4, 1], ["edge", buffer, 1, 6, 5, 1]];
  const square = ["corner", quad, 2, 2, 0], spots = (buffer) => ["spot", buffer, 4, 4, 0, 1];
  const shapes = {
    ball: layout(ball, [square]), tiles: layout(land, cellFields(tiles)), columns: layout(land, cellFields(columns)), ring: layout(ring, [square]),
    beams: layout(beam, [square, spots(beams)]), glow: layout(glow, [square, spots(beams)]), sparks: layout(spark, [square, spots(sparks)]),
    bright: layout(bright, [square]), blur: layout(blur, [square]), finish: layout(finish, [square]),
  };

  /* Off-screen pictures for the glow, remade whenever the canvas changes size */
  let stage = null;
  function picture(width, height) {
    const texture = gl.createTexture(), frame = gl.createFramebuffer();
    gl.bindTexture(gl.TEXTURE_2D, texture);
    gl.texImage2D(gl.TEXTURE_2D, 0, gl.RGBA8, width, height, 0, gl.RGBA, gl.UNSIGNED_BYTE, null);
    for (const [key, value] of [[gl.TEXTURE_MIN_FILTER, gl.LINEAR], [gl.TEXTURE_MAG_FILTER, gl.LINEAR], [gl.TEXTURE_WRAP_S, gl.CLAMP_TO_EDGE], [gl.TEXTURE_WRAP_T, gl.CLAMP_TO_EDGE]]) gl.texParameteri(gl.TEXTURE_2D, key, value);
    gl.bindFramebuffer(gl.FRAMEBUFFER, frame);
    gl.framebufferTexture2D(gl.FRAMEBUFFER, gl.COLOR_ATTACHMENT0, gl.TEXTURE_2D, texture, 0);
    return { texture, frame, width, height, free() { gl.deleteTexture(texture); gl.deleteFramebuffer(frame); } };
  }
  function setStage() {
    stage?.free();
    const { width, height } = canvas, samples = Math.min(simple ? 0 : 4, gl.getParameter(gl.MAX_SAMPLES));
    const frame = gl.createFramebuffer(), layers = [[gl.COLOR_ATTACHMENT0, gl.RGBA8], [gl.DEPTH_ATTACHMENT, gl.DEPTH_COMPONENT24]].map(([slot, format]) => {
      const layer = gl.createRenderbuffer();
      gl.bindRenderbuffer(gl.RENDERBUFFER, layer);
      gl.renderbufferStorageMultisample(gl.RENDERBUFFER, samples, format, width, height);
      gl.bindFramebuffer(gl.FRAMEBUFFER, frame);
      gl.framebufferRenderbuffer(gl.FRAMEBUFFER, slot, gl.RENDERBUFFER, layer);
      return layer;
    });
    const part = (n) => picture(Math.max(1, Math.round(width / n)), Math.max(1, Math.round(height / n)));
    const whole = picture(width, height), tight = [part(4), part(4)], broad = [part(14), part(14)];
    stage = { frame, whole, tight, broad, free() {
      gl.deleteFramebuffer(frame);
      for (const layer of layers) gl.deleteRenderbuffer(layer);
      for (const p of [whole, ...tight, ...broad]) p.free();
    } };
  }

  let map = null, cells = [], amounts = { tiles: 0, columns: 0, beams: 0, sparks: 0 }, codes = [], worst = [], counted = "";
  let view = { lon: .35, lat: .35, zoom: 1, x: 0, y: 0 }, clock = 0, flight = null, drift = { lon: 0, lat: 0 }, restUntil = 0;
  let selected = null, hovered = null, paused = false, visible = false, lost = false, frame = 0, last = 0;
  let pings = [], nextPing = 0, turns = 0, bornAt = 0, simple = false, pace = 0, frames = 0;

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
    const pack = (list) => list.flatMap((c) => [...c.p, c.n, codes.indexOf(c.code), c.edge]);
    const bare = cells.filter((c) => !c.n), lit = cells.filter((c) => c.n), bright = lit.filter((c) => c.n > 14);
    fill(pack(bare), tiles);
    fill(pack(lit), columns);
    fill(bright.flatMap((c) => [...c.p, c.n]), beams);
    // Sparks rise from listed addresses picked at random, so there are more where more are listed.
    const next = random(7), all = lit.flatMap((c) => Array(Math.ceil(Math.sqrt(c.n))).fill(c));
    const chosen = all.length ? Array.from({ length: SPARKS }, () => all[Math.floor(next() * all.length)]) : [];
    fill(chosen.flatMap((c) => [...c.p, next()]), sparks);
    amounts = { tiles: bare.length, columns: lit.length, beams: bright.length, sparks: chosen.length };
  }

  /* View */
  const reach = () => { // half the canvas in lens units: the globe fills 80% of the shorter side
    const shape = canvas.width / canvas.height, scale = .82 * Math.sqrt(DISTANCE ** 2 - 1) * Math.min(1, shape) * view.zoom;
    return [scale / shape, scale];
  };
  function matrix() { // column by column
    const a = Math.cos(view.lon), b = Math.sin(view.lon), c = Math.cos(view.lat), d = Math.sin(view.lat);
    return [a, -b * d, b * c, 0, c, d, -b, -a * d, a * c];
  }
  const near = (from, to) => from + ((to - from + Math.PI) % (2 * Math.PI) + 2 * Math.PI) % (2 * Math.PI) - Math.PI; // the short way round
  /* On a tour the globe makes room for the caption: bottom left on wide screens, below on tall ones. */
  function framing(code, p) {
    if (!tour) return { zoom: view.zoom, x: 0, y: 0 };
    const wide = canvas.width > canvas.height, y = wide ? .1 : .22;
    if (!code) return { zoom: 1, x: wide ? .22 : 0, y };
    const spread = map.cells.get(code).map((c) => Math.hypot(...c.p.map((v, k) => v - p[k]))).sort((a, b) => a - b);
    return { zoom: clamp(.5 / (spread[Math.floor(spread.length * .9)] + .08), 1.1, 2.6), x: wide ? .3 : 0, y };
  }
  function fly(code, now = false) {
    const p = map && (code ? middle(code) : tour && [Math.sin(view.lon), .3, Math.cos(view.lon)]);
    if (!p) return;
    const to = { lon: near(view.lon, Math.atan2(p[0], p[2])), lat: clamp(Math.asin(p[1]) * (tour ? 1 : .85), -1.2, 1.2), ...framing(code, p) };
    drift = { lon: 0, lat: 0 };
    restUntil = performance.now() + FLIGHT + REST * 2;
    pace = frames = 0;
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
    if (!stage) setStage();
    const lens = reach(), turn = matrix(), age = clamp((now - bornAt) / GROW, 0, 1), grow = still.matches ? 1 : 1 - (1 - age) ** 4;
    const use = (entry, shape) => {
      gl.useProgram(entry.made);
      if (entry.uniforms.lens) gl.uniform2fv(entry.uniforms.lens, lens);
      if (entry.uniforms.shift) gl.uniform2f(entry.uniforms.shift, view.x, view.y);
      if (entry.uniforms.turn) gl.uniformMatrix3fv(entry.uniforms.turn, false, turn);
      gl.bindVertexArray(shape);
      return entry.uniforms;
    };
    gl.bindFramebuffer(gl.FRAMEBUFFER, stage.frame);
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
    gl.uniform1f(u.grow, grow);
    gl.drawArraysInstanced(gl.TRIANGLES, 0, 6, amounts.tiles);
    gl.bindVertexArray(shapes.columns);
    gl.drawArraysInstanced(gl.TRIANGLES, 0, 30, amounts.columns);
    gl.enable(gl.BLEND);
    gl.blendFunc(gl.ONE, gl.ONE);
    gl.depthMask(false);
    gl.uniform1f(use(glow, shapes.glow).zoom, Math.max(1, view.zoom)); // gentler up close, or it would hide the towers
    gl.drawArraysInstanced(gl.TRIANGLES, 0, 6, amounts.beams);
    gl.uniform1f(use(beam, shapes.beams).grow, grow);
    gl.drawArraysInstanced(gl.TRIANGLES, 0, 6, amounts.beams);
    if (!still.matches) {
      gl.uniform1f(use(spark, shapes.sparks).time, clock);
      gl.drawArraysInstanced(gl.TRIANGLES, 0, 6, amounts.sparks);
    }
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

    gl.disable(gl.BLEND);
    gl.disable(gl.DEPTH_TEST);
    gl.bindFramebuffer(gl.READ_FRAMEBUFFER, stage.frame);
    gl.bindFramebuffer(gl.DRAW_FRAMEBUFFER, stage.whole.frame);
    gl.blitFramebuffer(0, 0, canvas.width, canvas.height, 0, 0, canvas.width, canvas.height, gl.COLOR_BUFFER_BIT, gl.NEAREST);
    const pass = (entry, shape, from, to, set = () => {}) => {
      const uniforms = use(entry, shape);
      gl.activeTexture(gl.TEXTURE0);
      gl.bindTexture(gl.TEXTURE_2D, from.texture);
      gl.uniform1i(uniforms.picture, 0);
      gl.bindFramebuffer(gl.FRAMEBUFFER, to?.frame ?? null);
      gl.viewport(0, 0, to?.width ?? canvas.width, to?.height ?? canvas.height);
      set(uniforms);
      gl.drawArrays(gl.TRIANGLES, 0, 6);
    };
    const soften = ([a, b]) => {
      for (let i = 0; i < 2; i++) {
        pass(blur, shapes.blur, a, b, (v) => gl.uniform2f(v.stride, 1 / a.width, 0));
        pass(blur, shapes.blur, b, a, (v) => gl.uniform2f(v.stride, 0, 1 / a.height));
      }
    };
    const { whole, tight, broad } = stage;
    pass(bright, shapes.bright, whole, tight[0]);
    soften(tight);
    pass(blur, shapes.blur, tight[0], broad[0], (v) => gl.uniform2f(v.stride, 1 / tight[0].width, 0));
    soften(broad);
    pass(finish, shapes.finish, whole, null, (v) => {
      gl.activeTexture(gl.TEXTURE1);
      gl.bindTexture(gl.TEXTURE_2D, tight[0].texture);
      gl.uniform1i(v.tight, 1);
      gl.activeTexture(gl.TEXTURE2);
      gl.bindTexture(gl.TEXTURE_2D, broad[0].texture);
      gl.uniform1i(v.broad, 2);
      gl.uniform1f(v.strength, 1 / Math.sqrt(Math.max(1, view.zoom)));
      gl.uniform1f(v.frame, tour ? 1 : 0); // a full screen has no page to melt into
    });
  }
  /* On a device that can't keep up, draw fewer pixels. */
  function keepUp(ms) {
    pace += ms;
    if (++frames < 60) return;
    if (!simple && pace / frames > SLOW) { simple = true; resize(); }
    pace = frames = 0;
  }
  const moving = () => visible && !paused && !still.matches && !document.hidden;
  function tick(now) {
    frame = 0;
    if (!map || lost || !visible) return;
    if (now - last < 250) keepUp(now - last); // longer gaps are a hidden tab, not a slow device
    const dt = Math.min(.05, (now - last) / 1000);
    last = now;
    if (!paused) clock += dt;
    if (flight) {
      const t = Math.min(1, (now - flight.start) / FLIGHT), ease = t < .5 ? 4 * t ** 3 : 1 - (2 - 2 * t) ** 3 / 2;
      for (const key of Object.keys(view)) view[key] = flight.from[key] + (flight.to[key] - flight.from[key]) * ease;
      // On a tour, pull back in mid-flight, more so for longer trips.
      const far = Math.min(1, Math.hypot(flight.to.lon - flight.from.lon, flight.to.lat - flight.from.lat) / 2);
      if (tour) view.zoom = Math.max(.9, view.zoom * (1 - .45 * far * Math.sin(Math.PI * ease)));
      if (t === 1) flight = null;
    }
    const coasting = !fingers.size && Math.hypot(drift.lon, drift.lat) > .02;
    if (coasting) {
      rotate(drift.lon * dt, drift.lat * dt);
      for (const key of ["lon", "lat"]) drift[key] *= Math.exp(-3 * dt);
    }
    if (moving()) {
      if (!flight && !fingers.size && !hovered) view.lon -= (tour && selected ? SPIN / 5 : SPIN) * dt * clamp((now - restUntil) / 1500, 0, 1) / view.zoom;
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
    if (moving() || flight || coasting || (now - bornAt < GROW && !still.matches)) frame = requestAnimationFrame(tick);
  }
  const wake = () => { if (!frame) { last = performance.now(); frame = requestAnimationFrame(tick); } };

  /* The country under a point, or null for the sea and the sky. Tiny ones win over a big neighbour. */
  function find(event) {
    if (!map) return null;
    const bounds = canvas.getBoundingClientRect(), lens = reach();
    const x = ((event.clientX - bounds.left) / bounds.width * 2 - 1 - view.x) / lens[0], y = (1 - (event.clientY - bounds.top) / bounds.height * 2 - view.y) / lens[1];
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
    if (!tour) canvas.style.cursor = fingers.size ? "grabbing" : code ? "pointer" : "grab";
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
    if (!finger) { if (e.pointerType !== "touch" && !tour) hover(find(e), e); return; }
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
  function resize() {
    const sharp = Math.min(devicePixelRatio || 1, simple ? 1 : 2, 2400 / Math.max(1, canvas.clientWidth));
    const width = Math.round(canvas.clientWidth * sharp), height = Math.round(canvas.clientHeight * sharp);
    if (!width || (canvas.width === width && canvas.height === height && stage)) return;
    canvas.width = width;
    canvas.height = height;
    setStage();
    draw(performance.now());
    wake();
  }
  new ResizeObserver(resize).observe(canvas);

  return {
    async show(world) {
      if (!map) {
        map = await loadGrid();
        codes = [...map.cells.keys()];
        cells = [...map.at.values()];
        for (const c of cells) {
          c.p = place(c);
          const around = [[0, 1], [0, -1], [1, 0], [-1, 0]].map(([x, y]) => map.at.get((c.y + y) * map.columns + c.x + x)?.code);
          c.edge = around.includes(undefined) ? 1 : around.some((code) => code !== c.code) ? 2 : 0;
        }
        bornAt = performance.now();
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
