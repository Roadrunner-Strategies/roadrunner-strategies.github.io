(() => {
// Shared by the scenes. build-site.mjs puts this file in front of each one and writes /assets/scenes/<name>.js, which
// site/js.mjs loads as the section comes near. A scene runs only while it is on screen, and hands its memory back when it
// is far away. If it can't run, the section shows its plain version again (the markup scene() in ui.mjs puts there).
const FONT = getComputedStyle(document.body).fontFamily, NIGHT = getComputedStyle(document.documentElement).getPropertyValue("--night").trim();
const clamp = (v, a = 0, b = 1) => Math.max(a, Math.min(b, v)), mix = (a, b, k) => a + (b - a) * k, ease = (k) => k * k * (3 - 2 * k), span = (v, a, b) => clamp((v - a) / (b - a));
const seeded = (s) => () => (s = (s * 16807) % 2147483647) / 2147483647;
// make(canvas, box, set) returns { frame(t, dt, w, h, dpr), size(w, h, dpr) }. set is the section's own data.
function scene(name, make) {
  document.querySelectorAll('.scene.on[data-scene="' + name + '"]').forEach(async (box) => {
    const view = box.querySelector(".scene-view"), canvas = document.createElement("canvas"); canvas.className = "scene-canvas"; canvas.setAttribute("aria-hidden", "true"); view.prepend(canvas);
    let s, raf = 0, last = 0, t = 0, w = 0, h = 0, dpr = 1, seen = false, near = false, slow = 0, frames = 0, sharp = 1, held = false;
    const quit = () => { cancelAnimationFrame(raf); raf = 0; s = null; box.classList.remove("on", "ready"); view.querySelectorAll("canvas").forEach((c) => c.remove()); view.querySelectorAll("[style]").forEach((e) => e.removeAttribute("style")); };
    const fit = () => { w = view.clientWidth; h = view.clientHeight; if (!w || !h) return; dpr = Math.min(devicePixelRatio || 1, w < 700 ? 2 : 1.5) * sharp; canvas.width = Math.round(w * dpr); canvas.height = Math.round(h * dpr); s.size(w, h, dpr); };
    const step = (dt) => { t += dt; s.frame(t, dt, w, h, dpr); };
    const loop = (now) => { raf = requestAnimationFrame(loop); const gap = now - last; last = now; step(Math.min(.05, gap / 1000));
      // can't keep up: fewer pixels first, then the plain version. 30 a second is fine: a phone saving its battery allows no more
      if (++frames > 40 && gap < 300) { slow = gap > (sharp > .6 ? 27 : 50) ? slow + 1 : Math.max(0, slow - .5); if (slow > 50) { slow = frames = 0; if (sharp > .6) { sharp *= .7; fit(); } else quit(); } } };
    const go = () => { const run = s && seen && !document.hidden && !held; if (run && !raf) { last = performance.now(); frames = 0; raf = requestAnimationFrame(loop); } if (!run) { cancelAnimationFrame(raf); raf = 0; } };
    try {
      s = await make(canvas, box, JSON.parse(box.dataset.set || "{}")); if (!s) return quit(); fit(); near = true; step(.001); box.classList.add("ready");
      new ResizeObserver(() => { if (s && near) { fit(); step(0); } }).observe(view);
      new IntersectionObserver((e) => { if (!s) return; const n = e[e.length - 1].isIntersecting; if (n && !near) { near = true; fit(); step(0); } if (!n && near) { near = false; view.querySelectorAll("canvas").forEach((c) => { c.width = c.height = 1; }); } }, { rootMargin: "1100px" }).observe(box);
      new IntersectionObserver((e) => { seen = e[e.length - 1].isIntersecting; go(); }, { rootMargin: "40px" }).observe(box);
      document.addEventListener("visibilitychange", go); canvas.addEventListener("webglcontextlost", quit);
      const calm = matchMedia("(prefers-reduced-motion: reduce)"); calm.addEventListener("change", () => { if (calm.matches) quit(); });
      if (window.onscene) window.onscene(name, { step, box, hold() { held = true; go(); } }); // for the picture checks
    } catch (e) { console.warn("The " + name + " scene can't run here, so its plain version shows.", e); quit(); }
  });
}
// ---- WebGL 2
function gl2(canvas, alpha = false) { const gl = canvas.getContext("webgl2", { alpha, antialias: alpha, premultipliedAlpha: true, powerPreference: "low-power" }); if (!gl) throw new Error("no WebGL 2"); return gl; }
// Built on the side: asking for the result before it is ready would freeze the page.
const program = (gl, vert, frag) => new Promise((done, fail) => {
  const side = gl.getExtension("KHR_parallel_shader_compile"), p = gl.createProgram(), at = {};
  for (const [k, src] of [[gl.VERTEX_SHADER, vert], [gl.FRAGMENT_SHADER, frag]]) { const s = gl.createShader(k); gl.shaderSource(s, "#version 300 es\nprecision highp float;\n" + src); gl.compileShader(s); gl.attachShader(p, s); }
  gl.linkProgram(p);
  const look = () => { if (side && !gl.isContextLost() && !gl.getProgramParameter(p, side.COMPLETION_STATUS_KHR)) return requestAnimationFrame(look);
    if (!gl.getProgramParameter(p, gl.LINK_STATUS)) return fail(new Error(gl.getAttachedShaders(p).map((s) => gl.getShaderInfoLog(s)).join(" ") + gl.getProgramInfoLog(p)));
    done({ p, use: () => gl.useProgram(p), u: (n) => at[n] ?? (at[n] = gl.getUniformLocation(p, n)), a: (n) => gl.getAttribLocation(p, n) }); };
  requestAnimationFrame(look);
});
const QUAD = "in vec2 a; out vec2 v; void main() { v = a * .5 + .5; gl_Position = vec4(a, 0., 1.); }";
function quad(gl, prog) { const vao = gl.createVertexArray(); gl.bindVertexArray(vao); gl.bindBuffer(gl.ARRAY_BUFFER, gl.createBuffer()); gl.bufferData(gl.ARRAY_BUFFER, new Float32Array([-1, -1, 3, -1, -1, 3]), gl.STATIC_DRAW); const a = prog.a("a"); gl.enableVertexAttribArray(a); gl.vertexAttribPointer(a, 2, gl.FLOAT, false, 0, 0); return () => { gl.bindVertexArray(vao); gl.drawArrays(gl.TRIANGLES, 0, 3); }; }
function tex(gl, unit, src, mips) { gl.activeTexture(gl.TEXTURE0 + unit); gl.bindTexture(gl.TEXTURE_2D, gl.createTexture()); gl.texImage2D(gl.TEXTURE_2D, 0, gl.RGBA, gl.RGBA, gl.UNSIGNED_BYTE, src); for (const [k, x] of [[gl.TEXTURE_WRAP_S, gl.CLAMP_TO_EDGE], [gl.TEXTURE_WRAP_T, gl.CLAMP_TO_EDGE], [gl.TEXTURE_MAG_FILTER, gl.LINEAR], [gl.TEXTURE_MIN_FILTER, mips ? gl.LINEAR_MIPMAP_LINEAR : gl.LINEAR]]) gl.texParameteri(gl.TEXTURE_2D, k, x); if (mips) gl.generateMipmap(gl.TEXTURE_2D); }
const picture = (url) => fetch(url).then((r) => { if (!r.ok) throw new Error(url); return r.blob(); }).then((b) => createImageBitmap(b));
// how far a pinned scene has been read, 0 to 1
const read = (box) => { const track = box.querySelector(".scene-track").getBoundingClientRect(), view = box.querySelector(".scene-view"); return clamp((parseFloat(getComputedStyle(view).top) - track.top) / Math.max(1, track.height - view.clientHeight)); };
const NOISE = `
float hash(vec2 p) { p = fract(p * vec2(123.34, 456.21)); p += dot(p, p + 45.32); return fract(p.x * p.y); }
float noise(vec2 p) { vec2 i = floor(p), f = fract(p); f = f * f * (3. - 2. * f); return mix(mix(hash(i), hash(i + vec2(1, 0)), f.x), mix(hash(i + vec2(0, 1)), hash(i + vec2(1, 1)), f.x), f.y); }
float fbm(vec2 p) { float v = 0., a = .5; for (int i = 0; i < 5; i++) { v += a * noise(p); p = p * 2.03 + 17.1; a *= .5; } return v; }
`;

// Secure Score: 172 roadrunner feathers on night sand, one for each thing to fix in the live demo. Red is an attacker or an open
// way in. Three of the feathers have red edges and lie at a small burrow that glows red: the flaws attackers are known to be
// using. A red light comes down the dune and pulls at one of them, then at the next. A gust stands all the feathers up in one
// long row, the most dangerous first, and our teal light goes along it. Your team deals with the three: a stone rolls over the
// burrow, teal shows round its edge, and the wind takes the feather. The attacker is never there while that happens.
// The sand is worked out once, as a map. Every frame lights it, and each light draws its own map of what stands in its way,
// so every feather throws a true shadow from every light, also while it moves.
const TOP = ["Update Cisco AnyConnect", "Install September’s Windows updates", "Update Microsoft 365 Apps", "Shared admin account, no MFA"];
const TIERS = [[7, 1.78, .58], [21, 1.42, .43], [85, 1.10, .315], [59, .84, .27]]; // how many, how tall, how far apart (1 is about 28 cm)
const N = TIERS.reduce((n, [k]) => n + k, 0), TURN = .52, FLAME = .70;
// the lantern, and the row's way over the dune, front to back, on a wide screen and on a phone
const LAMPS = [[2.95, 7.7], [1.74, 7.9]], WAY = [
  [[1.35, 5.35], [.12, 5.72], [-1.12, 6.25], [-2.4, 7.05], [-4.0, 8.7], [-4.9, 11.0], [-3.0, 13.4], [2.0, 14.5], [6.8, 16.2], [8.8, 19.2], [6.2, 22.2], [0, 24.0], [-6.4, 26.2], [-12.8, 28.0]],
  [[.78, 5.15], [.0, 5.45], [-.76, 5.9], [-1.5, 7.2], [-1.5, 9.2], [.2, 10.7], [2.0, 12.0], [2.3, 13.9], [0, 15.2], [-2.7, 16.6], [-3.3, 18.8], [-.8, 20.4], [2.7, 21.6], [4.0, 23.6], [1.2, 25.2], [-3.4, 26.6], [-6.8, 28]]
];
// the three that attackers use: how far apart they stand, and which way each one lies
const APART = [1.26, .80], LIES = [[1.92, -2.25, -1.72], [-2.10, -2.30, -2.45]];
// the attacker's round: where he waits, up on the dune; one visit every LOOP seconds. And where our light reads meanwhile, well away
const LOOP = 6.4, WAITS = [[2.2, 14.6], [1.5, 14.6]], READ = [[[-3.6, 8.2], [-3.1, 10.4], [-5.4, 11.8]], [[-2.5, 11.2], [-2.9, 12.6], [-3.3, 13.8]]], WIND = [.94, -.34];
// the dune: the same sums as in LAND below
const land = (x, z) => { const top = 4.7 + 1.5 * Math.tanh(x / 10), zc = 29 + 2.2 * Math.sin(x * .13 + .4), u = (z - 4.5) / (zc - 4.5), k = ease(clamp((z - 1) / 6)); return top * (u <= 0 ? 0 : u < 1 ? Math.pow(u, 1.22) : Math.max(-.6, 1 - (u - 1) * 2.6)) + k * (.10 * Math.sin(x * .55 + z * .35 + 1) + .07 * Math.sin(z * .9 - x * .4 + 2)); };
const norm = (v) => { const l = Math.hypot(...v) || 1; return v.map((x) => x / l); }, cross = (a, b) => [a[1] * b[2] - a[2] * b[1], a[2] * b[0] - a[0] * b[2], a[0] * b[1] - a[1] * b[0]], blend = (a, b, k) => a.map((x, i) => mix(x, b[i], k)), dot3 = (a, b) => a[0] * b[0] + a[1] * b[1] + a[2] * b[2];
const bell = (v, a, b, f) => Math.min(span(v, a, a + f), 1 - span(v, b - f, b));
// a smooth line through points, measured along its length
const along = (pts) => { const out = []; for (let i = 0; i < pts.length - 1; i++) { const p = [pts[Math.max(0, i - 1)], pts[i], pts[i + 1], pts[Math.min(pts.length - 1, i + 2)]]; for (let j = 0; j < 16; j++) { const t = j / 16, t2 = t * t, t3 = t2 * t; out.push(p[1].map((_, k) => .5 * (2 * p[1][k] + (p[2][k] - p[0][k]) * t + (2 * p[0][k] - 5 * p[1][k] + 4 * p[2][k] - p[3][k]) * t2 + (3 * p[1][k] - p[0][k] - 3 * p[2][k] + p[3][k]) * t3))); } } out.push(pts[pts.length - 1]);
  const len = [0]; for (let i = 1; i < out.length; i++) len.push(len[i - 1] + Math.hypot(...out[i].map((v, k) => v - out[i - 1][k]))); const all = len[len.length - 1];
  return { all, at: (s) => { let i = 1; while (i < len.length - 1 && len[i] < s) i++; const f = (s - len[i - 1]) / (len[i] - len[i - 1] || 1); return blend(out[i - 1], out[i], f); } }; };

// Four real-looking feathers side by side, drawn barb by barb: blue-black, bronze toward the edge, pale at the very rim.
// The second sheet says what each spot is: red the shaft, green which strand, blue how near the rim.
async function featherSheets(H) {
  const W = H / 4, z = H / 1024, sheets = [0, 1].map(() => { const c = document.createElement("canvas"); c.width = W * 4; c.height = H; return c; }), [g, d] = sheets.map((c) => c.getContext("2d")), R = seeded(77);
  const look = [
    { core: "#0e131d", mid: "#222327", bronze: "#96592a", rim: "#f2e2c4", wide: .20, tip: .95 },
    { core: "#1c1613", mid: "#45301f", bronze: "#a86a34", rim: "#f0e0c2", wide: .27, tip: .65 },
    { core: "#0c121c", mid: "#1a222c", bronze: "#ad6026", rim: "#ecd0a4", wide: .15, tip: .50 },
    { core: "#16181d", mid: "#352a24", bronze: "#80522e", rim: "#f6eedd", wide: .33, tip: 1 }];
  const hex = (h) => [1, 3, 5].map((i) => parseInt(h.slice(i, i + 2), 16)), css = (x, a = 1) => `rgba(${x.map((y) => Math.round(clamp(y, 0, 255))).join(",")},${a})`;
  for (const [n, L] of look.entries()) {
    const cx = W * (n + .5), C = { core: hex(L.core), mid: hex(L.mid), bronze: hex(L.bronze), rim: hex(L.rim) }; g.lineCap = d.lineCap = "round";
    const shaft = (s) => cx + (Math.sin(s * 2.2) * 9 - 6) * z, y = (s) => H - 14 * z - s * (H - 128 * z), wide = (s) => 106 * z * mix(.80, 1, ease(span(s, .20, .62))) * mix(.34, 1, Math.pow(span(s, .13, .36), .75)) * (s > .74 ? Math.pow(Math.max(.004, 1 - ((s - .74) / .26) ** 2), .56) : 1);
    // loose down at the root
    for (let i = 0; i < 170; i++) { const s = .07 + R() * .17, k = R() < .5 ? -1 : 1, l = (24 + R() * 46) * z, a = .16 + R() * .22, up = R() * 40 * z; for (const [c, col] of [[g, css(blend(C.bronze, C.rim, .3 + R() * .5), a)], [d, `rgba(0,${Math.round(R() * 255)},120,${a})`]]) { c.strokeStyle = col; c.lineWidth = .9 * z; c.beginPath(); c.moveTo(shaft(s), y(s)); c.bezierCurveTo(shaft(s) + k * l * .4, y(s) - 6 * z, shaft(s) + k * l * .7, y(s) - 14 * z + up * .6, shaft(s) + k * l, y(s) - 20 * z + up); c.stroke(); } }
    for (const side of [-1, 1]) { let part = 0, split = 0; const M = 620; for (let i = 0; i < M; i++) { if (i % 124 === 0) await new Promise(requestAnimationFrame);
      const s = .16 + .84 * i / M; if (split-- < 0 && R() < .013) { split = 26 + R() * 40; part = (R() - .35) * 24; } if (split < 0) part *= .93;
      const w = wide(s) * (side < 0 ? .78 : 1) * (.95 + R() * .06), up = ((34 + 66 * s * s) + part * (1 - s)) * z, x0 = shaft(s), y0 = y(s), x1 = x0 + side * w, y1 = y0 - up, tip = span(s, 1 - .16 * L.tip, 1), strand = R(), dim = .82 + .36 * strand;
      const rim = L.wide * (side < 0 ? 1.35 : .8) * (.8 + .4 * R()), grd = g.createLinearGradient(x0, y0, x1, y1), c0 = blend(C.core, C.mid, R() * .4), c1 = blend(C.mid, C.bronze, .12 + .2 * R()), pale = (c, k) => blend(c, C.rim, k * tip * L.tip).map((v) => v * dim);
      grd.addColorStop(0, css(pale(c0, .7))); grd.addColorStop(clamp(.80 - rim * 1.7, .1, .8), css(pale(c1, .85))); grd.addColorStop(clamp(.93 - rim, .2, .92), css(pale(C.bronze, .95))); grd.addColorStop(clamp(1 - rim * .35, .3, .99), css(pale(blend(C.bronze, C.rim, .85), 1))); grd.addColorStop(1, css(blend(C.bronze, C.rim, .95).map((v) => v * dim), .9));
      const edge = d.createLinearGradient(x0, y0, x1, y1), q = Math.round(strand * 255), hot = Math.round(150 * tip); edge.addColorStop(0, `rgb(0,${q},${hot})`); edge.addColorStop(.55, `rgb(0,${q},${Math.max(hot, 26)})`); edge.addColorStop(1, `rgb(0,${q},255)`);
      for (const [c, col] of [[g, grd], [d, edge]]) { c.strokeStyle = col; c.lineWidth = 2.1 * z; c.beginPath(); c.moveTo(x0, y0); c.quadraticCurveTo(x0 + side * w * .62, y0 - up * .34, x1, y1); c.stroke(); }
      if (i % 3 === 0) { const e = R() * 5 * z, f = R() * 8 * z; for (const [c, col] of [[g, css(blend(C.bronze, C.rim, .8), .38)], [d, "rgba(0,200,255,.38)"]]) { c.strokeStyle = col; c.lineWidth = .7 * z; c.beginPath(); c.moveTo(x0 + side * w * .5, y0 - up * .22); c.quadraticCurveTo(x0 + side * w * .8, y0 - up * .52, x1 + side * e, y1 - f); c.stroke(); } } } }
    for (let i = 0; i < 120; i++) { const q = (R() + R() - 1) * .62, l = (104 + R() * 12) * z * (1 - .30 * Math.abs(q)), x0 = shaft(.985), y0 = y(.985) + 8 * z, x1 = x0 + Math.sin(q) * l, y1 = y0 - Math.cos(q) * l, dim = .82 + .36 * R(), grd = g.createLinearGradient(x0, y0, x1, y1), edge = d.createLinearGradient(x0, y0, x1, y1); grd.addColorStop(0, css(blend(C.mid, C.bronze, .3).map((v) => v * dim), 0)); grd.addColorStop(.35, css(blend(C.bronze, C.rim, .5 * L.tip).map((v) => v * dim), .9)); grd.addColorStop(1, css(blend(C.bronze, C.rim, .95).map((v) => v * dim), .9)); edge.addColorStop(0, "rgba(0,120,90,0)"); edge.addColorStop(.35, "rgba(0,120,150,.9)"); edge.addColorStop(1, "rgb(0,120,255)");
      for (const [c, col] of [[g, grd], [d, edge]]) { c.strokeStyle = col; c.lineWidth = 2 * z; c.beginPath(); c.moveTo(x0, y0); c.quadraticCurveTo(x0 + (x1 - x0) * .35, y0 - l * .55, x1, y1); c.stroke(); } }
    for (const [c, a, b] of [[g, css([226, 208, 182]), css(blend(C.mid, C.bronze, .5))], [d, "rgb(255,128,0)", "rgb(255,128,60)"]]) { c.beginPath(); for (let i = 0; i <= 60; i++) { const s = i / 60; c.lineTo(shaft(s) - (3.4 * (1 - s) + .5) * z, y(s)); } for (let i = 60; i >= 0; i--) { const s = i / 60; c.lineTo(shaft(s) + (3.4 * (1 - s) + .5) * z, y(s)); } const q = c.createLinearGradient(0, H, 0, 0); q.addColorStop(0, a); q.addColorStop(1, b); c.fillStyle = q; c.fill(); }
  }
  return sheets;
}

scene("row", async (canvas, box) => {
  const over = document.createElement("canvas"); canvas.after(over); over.className = "scene-canvas"; over.setAttribute("aria-hidden", "true"); over.style.cssText = "z-index: 4; pointer-events: none"; const g = over.getContext("2d"), gl = gl2(canvas);
  if (!gl.getExtension("EXT_color_buffer_float") && !gl.getExtension("EXT_color_buffer_half_float")) throw new Error("no float targets");
  const small = innerWidth < 700, MAP = small ? 1536 : 2048, AREA = [-16, 0, 32]; // the sand map: where it starts, and how much ground it holds
  const MOON = (() => { const a = -.95, e = .62; return [Math.sin(a) * Math.cos(e), Math.sin(e), -Math.cos(a) * Math.cos(e)]; })();
  const f3 = (v) => `vec3(${v.map((x) => x.toFixed(5)).join(",")})`;
  const LAND = `
float land(vec2 p) { float top = 4.7 + 1.5 * tanh(p.x / 10.), zc = 29. + 2.2 * sin(p.x * .13 + .4), u = (p.y - 4.5) / (zc - 4.5), k = smoothstep(0., 1., (p.y - 1.) / 6.); return top * (u <= 0. ? 0. : u < 1. ? pow(u, 1.22) : max(-.6, 1. - (u - 1.) * 2.6)) + k * (.10 * sin(p.x * .55 + p.y * .35 + 1.) + .07 * sin(p.y * .9 - p.x * .4 + 2.)); }
const vec3 AREA = ${f3(AREA)}; vec2 onmap(vec2 p) { return (p - AREA.xy) / AREA.z; }`;
  // the picture: where the camera is, and how a point lands on the screen
  const VIEW = `uniform vec4 eye, lens; uniform vec2 yaw; // eye: place and shape of the picture. lens: focal length, horizon, sharp distance, how soft the rest is
vec4 place(vec3 p) { vec3 q = p - eye.xyz; vec2 r = vec2(q.x * yaw.y - q.z * yaw.x, q.x * yaw.x + q.z * yaw.y); return vec4(2. * lens.x * r.x / eye.w, 2. * lens.x * q.y + (2. * lens.y - 1.) * r.y, r.y * 1.0012 - .2, r.y); }
vec3 ray(vec2 v) { vec2 r = vec2((v.x - .5) * eye.w, lens.x); return normalize(vec3(r.x * yaw.y + r.y * yaw.x, v.y - lens.y, r.y * yaw.y - r.x * yaw.x)); }`;
  // the lights: 0 the lantern, 1 the attacker, 2 us. Each has a map of what stands around it: how far away, all the way round
  const LIGHT = `uniform vec4 L[3]; uniform vec3 C[3]; uniform sampler2D S0, S1, S2, SM; uniform float night; const vec3 MOON = ${f3(MOON)}; const vec4 PLOT = vec4(-15., 0., 30., 34.);
float turn; void spin() { turn = fract(52.9829189 * fract(dot(gl_FragCoord.xy, vec2(.06711056, .00583715)))) * 6.2832; }
vec2 disk(int i, float n) { float a = float(i) * 2.39996 + turn; return sqrt((float(i) + .5) / n) * vec2(cos(a), sin(a)); }
float reach(sampler2D S, vec3 d, float wide, float bias) { float r = length(d.xz) + 1e-4, s = d.y / r, k = .8 + abs(s); vec2 u = vec2(atan(d.x, d.z) * .1591549 + .5, .5 + .5 * s / k), w = vec2(.1591549, .4 / (k * k)); float near = 0., n = 0.;
  for (int i = 0; i < 4; i++) { float z = texture(S, u + disk(i, 4.) * w * wide).r; if (z < r - bias) { near += z; n++; } } if (n < .5) return 1.;
  near /= n; float soft = clamp(wide * 1.5 * (r - near) / near, .0016, wide), lit = 0.; for (int i = 0; i < 7; i++) lit += step(r - bias, texture(S, u + disk(i, 7.) * w * soft).r); return lit / 7.; }
// the lantern's own frame and roof stand in its light too
float frame(vec3 d) { float r = length(d.xz) + 1e-4, s = d.y / r, a = atan(d.x, d.z) - ${TURN.toFixed(3)}; a = abs(fract(a / 1.5707963) - .5) * 1.5707963; return smoothstep(.070, .115, a) * smoothstep(-1.75, -1.35, s) * smoothstep(1.15, .8, s); }
// light number i at p: its color and strength, and the way to it
vec3 lamp(int i, vec3 p, float bias, out vec3 l) { l = L[i].xyz - p; if (L[i].w <= 0.) return vec3(0.); float r2 = dot(l, l); vec3 d = -l; l /= sqrt(r2); float fall = i == 0 ? 1. / (.30 + r2 * .30) : 1. / (.55 + r2 * .62); if (fall * L[i].w < .0015) return vec3(0.);
  float s = i == 0 ? reach(S0, d, .020, bias) * frame(d) : i == 1 ? reach(S1, d, .016, bias) : reach(S2, d, .016, bias); return C[i] * fall * s; }
float moonlit(vec3 p, float soft, float bias) { vec2 u = (p.xz - MOON.xz * p.y / MOON.y - PLOT.xy) / PLOT.zw; if (abs(u.x - .5) > .5 || abs(u.y - .5) > .5) return 1.; float s = 0.; for (int i = 0; i < 6; i++) s += step(texture(SM, u + disk(i, 6.) * soft / PLOT.zw).r, p.y + bias); return s / 6.; }
// a lamp in dusty air: how much of its light the air between us and p sends our way
vec3 air(vec3 rd, float far_) { vec3 c = vec3(0.); for (int i = 0; i < 3; i++) { if (L[i].w <= 0.) continue; vec3 q = L[i].xyz - eye.xyz; float b = dot(q, rd), h = sqrt(max(dot(q, q) - b * b, .0006)), a = (atan((far_ - b) / h) + atan(b / h)) / h; c += C[i] * (a * (i == 0 ? .0022 : .0034)); } return c; }`;
  // a burrow shines on what is near it: red while it is open, teal once it is shut
  const GLOW = `uniform vec3 H[3]; uniform vec2 HC[3]; vec3 hue(vec2 c) { return vec3(1.55, .080, .052) * c.x + vec3(.04, .92, 1.0) * c.y; }`;
  // a stone: a rough ball, a little flat, that can roll
  const ROCK = `layout(location = 0) in vec3 a; layout(location = 1) in vec3 b; layout(location = 2) in vec4 i0; layout(location = 3) in vec4 i1; // i0 middle and size, i1 which way it rolls, how far, its turn, its color
void rock(out vec3 p, out vec3 n) { float c = cos(i1.z), s = sin(i1.z); mat3 t = mat3(c, 0., -s, 0., 1., 0., s, 0., c); vec3 q = t * a, m = t * b, k = vec3(cos(i1.x), 0., -sin(i1.x)); c = cos(i1.y); s = sin(i1.y); q = q * c + cross(k, q) * s + k * dot(k, q) * (1. - c); m = m * c + cross(k, m) * s + k * dot(k, m) * (1. - c); p = i0.xyz + q * i0.w; n = m; }`;
  const SKY = `vec3 sky(vec3 rd) { float h = max(rd.y, 0.); return mix(vec3(.022, .019, .018), vec3(.0055, .0055, .007), smoothstep(0., .34, h)) + vec3(.060, .025, .012) * exp(-h * 12.) * smoothstep(-.6, .6, rd.x); }`;
  // a feather: a strip bent along its length, with two vanes that slope away from the shaft
  const BEND = `layout(location = 0) in vec2 a; layout(location = 1) in vec4 i0; layout(location = 2) in vec4 i1; layout(location = 3) in vec4 i2; layout(location = 4) in vec4 i3; layout(location = 5) in vec4 i4;
// i0 root and length, i1 the way it points and its bend, i2 the way it faces and its twist, i3 kind, tip lift, red, teal, i4 width, seed, light, stands
void bend(out vec3 p, out vec3 T, out vec3 S, out vec3 F) { float s = a.y, k = i1.w, q = k * s; vec3 D = i1.xyz, B = i2.xyz; float x = abs(k) < .002 ? s : sin(q) / k, y = abs(k) < .002 ? 0. : (1. - cos(q)) / k; T = D * cos(q) + B * sin(q); F = B * cos(q) - D * sin(q); S = cross(D, B);
  float w = i2.w * s, c = cos(w), e = sin(w); vec3 S0 = S; S = S0 * c + F * e; F = F * c - S0 * e; p = i0.xyz + i0.w * (D * x + B * (y + i3.y * s * s * s)); T = normalize(T + B * 3. * i3.y * s * s); float hw = i0.w * .125 * i4.x; p += S * a.x * hw - F * (.34 * a.x * a.x + .10 * abs(a.x)) * hw; }`;
  const [pMap, pGrain, pHills, pAround, pMoon, pAround2, pMoon2, pSand, pStone, pBox, pSky, pFeather, pSpark, pHalf, pLens, pFill, pSoft, pFilm] = await Promise.all([
  // ---- once: the sand's fine shape (height, slope, tone), its grain, and the far mountains
  program(gl, QUAD, `${NOISE}${LAND} in vec2 v; out vec4 o; uniform vec3 step_[30]; uniform vec2 burrow[3];
float ripple(vec2 p) { vec2 w = p + .95 * vec2(noise(p * .55 + 4.), noise(p * .55 + 17.)) + .16 * noise(p * 1.9); float s = fract((dot(w, vec2(7.4, 11.8)) + 6.4 * noise(p * vec2(.62, .9)) + 2.2 * noise(p * vec2(1.7, 1.2) + 9.)) / 6.2832); s = s < .62 ? s / .62 : (1. - s) / .38; s = s * s * (3. - 2. * s); return s * (.30 + 1.0 * smoothstep(.15, .8, noise(p * vec2(.9, 1.6) + 30.))); }
// a roadrunner's track: two toes forward, two back
float seg(vec2 p, vec2 a, vec2 b) { vec2 q = p - a, d = b - a; return length(q - d * clamp(dot(q, d) / dot(d, d), 0., 1.)); }
float tracks(vec2 p) { float h = 0.; for (int i = 0; i < 30; i++) { vec2 q = p - step_[i].xy; if (dot(q, q) > .09) continue; float c = cos(step_[i].z), s = sin(step_[i].z); q = vec2(q.x * c - q.y * s, q.x * s + q.y * c); float d = min(min(seg(q, vec2(0.), vec2(.045, .155)), seg(q, vec2(0.), vec2(-.055, .140))), min(seg(q, vec2(0.), vec2(.075, -.110)), seg(q, vec2(0.), vec2(-.035, -.125)))); h += -.032 * smoothstep(.034, .006, d) + .012 * exp(-pow((d - .050) / .018, 2.)); } return h; }
// a burrow: a pit, a rim that is high at the back and open toward us, and the sand thrown out in front
float pits(vec2 p) { float h = 0.; for (int i = 0; i < 3; i++) { vec2 q = p - burrow[i]; float r = length(q); if (r > 1.) continue; float a = atan(q.x, q.y), w = r * (1. + .16 * (noise(vec2(a * 1.6 + 7., float(i) * 5.)) - .5)), back = .5 + .5 * cos(a); h += mix(.035, .150, back * back) * exp(-pow((w - .30) / .085, 2.)) - .30 * smoothstep(.255, .10, w) + .030 * exp(-dot(q - vec2(.02, -.52), q - vec2(.02, -.52)) * 9.); } return h; }
float still(vec2 p) { float s = 1.; for (int i = 0; i < 3; i++) s *= smoothstep(.16, .46, length(p - burrow[i])); return s; }
float fine(vec2 p) { return pits(p) + still(p) * .052 * ripple(p) * (1. - .45 * smoothstep(.62, .8, noise(p * .22 + 8.))) + .085 * (noise(p * .9) - .5) + .018 * (noise(p * 3.7) - .5) + tracks(p); }
void main() { vec2 p = AREA.xy + v * AREA.z, e = vec2(.012, 0.); float h = fine(p); o = vec4(h, (fine(p + e) - fine(p - e)) / (2. * e.x), (fine(p + e.yx) - fine(p - e.yx)) / (2. * e.x), noise(p * .35) * .6 + noise(p * 1.9) * .4); }`),
  program(gl, QUAD, `in vec2 v; out vec4 o; float hash(vec2 p, float n) { p = mod(p, n); p = fract(p * vec2(123.34, 456.21) / 37.); p += dot(p, p + 45.32); return fract(p.x * p.y * 97.); }
float noise(vec2 p, float n) { p *= n; vec2 i = floor(p), f = fract(p); f = f * f * (3. - 2. * f); return mix(mix(hash(i, n), hash(i + vec2(1, 0), n), f.x), mix(hash(i + vec2(0, 1), n), hash(i + vec2(1, 1), n), f.x), f.y); }
float h(vec2 p) { return noise(p, 90.) * .5 + noise(p, 210.) * .34 + noise(p, 31.) * .5; }
void main() { vec2 e = vec2(1. / 1024., 0.); o = vec4(vec2(h(v + e) - h(v - e), h(v + e.yx) - h(v - e.yx)) * 1.6 + .5, noise(v, 256.) * .6 + noise(v, 120.) * .4, noise(v + .37, 330.)); }`),
  program(gl, QUAD, `${NOISE}${SKY} in vec2 v; out vec4 o; const vec3 MOON = ${f3(MOON)};
const vec4 HILL[6] = vec4[6](vec4(-150., 290., 60., 47.), vec4(-58., 440., 34., 44.), vec4(176., 300., 60., 58.), vec4(52., 430., 14., 52.), vec4(-262., 330., 60., 66.), vec4(98., 440., 34., 38.));
float rock(vec2 p) { float h = 0.; for (int i = 0; i < 6; i++) { vec4 m = HILL[i]; vec2 q = p - m.xy; float d = length(q * vec2(1., 1.25)) / m.z; if (d > 1.7) continue; float a = atan(q.y, q.x); d += (noise(vec2(a * 2.6 + float(i) * 9., 1.)) - .5) * .42 + (noise(vec2(a * 9., 4.)) - .5) * .07 + (noise(p * .06) - .5) * .05; h = max(h, m.w * (.26 * smoothstep(1.42, .98, d) + .50 * smoothstep(1., .965, d) + .24 * smoothstep(.80, .765, d))); } return h; }
void main() { float a = (v.x - .5) * 2., e = v.y * .24 - .01; vec3 rd = vec3(sin(a) * cos(e), sin(e), cos(a) * cos(e)), ro = vec3(0., 1.5, 0.); float t = 170., k = t; bool hit = false;
  for (int i = 0; i < 230; i++) { vec3 p = ro + rd * t; float d = p.y - rock(p.xz); if (d < 0.) { hit = true; break; } k = t; t += max(d * .24, .35); if (t > 620.) break; } if (!hit) { o = vec4(0.); return; }
  for (int i = 0; i < 8; i++) { float m = (k + t) * .5; vec3 p = ro + rd * m; if (p.y < rock(p.xz)) t = m; else k = m; } vec3 p = ro + rd * t; vec2 c = vec2(3.2, 0.); vec3 n = normalize(vec3(rock(p.xz - c) - rock(p.xz + c), 2. * c.x, rock(p.xz - c.yx) - rock(p.xz + c.yx)));
  float st = p.y * .42 + noise(p.xz * .05) * 1.2; vec3 alb = mix(vec3(.44, .21, .125), vec3(.56, .30, .185), smoothstep(.2, .8, noise(vec2(st * .8, 3. + p.x * .01)))) * (.86 + .2 * noise(vec2(st * 3.1, p.x * .05)) + .10 * noise(p.xz * .3)) * (.72 + .5 * smoothstep(.25, .75, noise(vec2(st * 1.7, 9.))));
  vec3 q = alb * (vec3(.27, .26, .28) * pow(.5 + .5 * dot(n, normalize(vec3(-.75, .42, -.5))), 2.2) + vec3(.022, .019, .019)); q = mix(q, sky(normalize(vec3(rd.x, .02, rd.z))), .42 * (1. - exp(-t * .003))); o = vec4(q * 3., 1.); }`),
  // ---- every frame: what stands around each light, and what stands in the moonlight
  program(gl, `${BEND} uniform vec3 from; uniform float side; out vec2 uv; out float r; void main() { vec3 p, T, S, F; bend(p, T, S, F); vec3 m = i0.xyz + i1.xyz * i0.w * .5 - from, d = p - from; r = length(d.xz) + 1e-4; float a0 = atan(m.x, m.z), w = atan(d.x, d.z) - a0; w -= 6.2831853 * floor(w / 6.2831853 + .5); float s = d.y / r; uv = vec2((i3.x + .5 + a.x * .5) / 4., 1. - a.y); gl_Position = vec4((a0 + w) / 3.14159265 - side * sign(a0) * 2., s / (.8 + abs(s)), r / 40. - 1., 1.); }`,
    `uniform sampler2D A0; in vec2 uv; in float r; out vec4 o; void main() { if (texture(A0, uv).a < .5) discard; o = vec4(r); }`),
  program(gl, `${BEND} out vec2 uv; out float y; const vec3 MOON = ${f3(MOON)}; const vec4 PLOT = vec4(-15., 0., 30., 34.); void main() { vec3 p, T, S, F; bend(p, T, S, F); y = p.y; uv = vec2((i3.x + .5 + a.x * .5) / 4., 1. - a.y); gl_Position = vec4((p.xz - MOON.xz * p.y / MOON.y - PLOT.xy) / PLOT.zw * 2. - 1., -p.y / 20., 1.); }`,
    `uniform sampler2D A0; in vec2 uv; in float y; out vec4 o; void main() { if (texture(A0, uv).a < .5) discard; o = vec4(y); }`),
  program(gl, `${ROCK} uniform vec3 from; uniform float side; out float r; void main() { vec3 p, n; rock(p, n); vec3 m = i0.xyz - from, d = p - from; r = length(d.xz) + 1e-4; float a0 = atan(m.x, m.z), w = atan(d.x, d.z) - a0; w -= 6.2831853 * floor(w / 6.2831853 + .5); float s = d.y / r; gl_Position = vec4((a0 + w) / 3.14159265 - side * sign(a0) * 2., s / (.8 + abs(s)), r / 40. - 1., 1.); }`, `in float r; out vec4 o; void main() { o = vec4(r); }`),
  program(gl, `${ROCK} out float y; const vec3 MOON = ${f3(MOON)}; const vec4 PLOT = vec4(-15., 0., 30., 34.); void main() { vec3 p, n; rock(p, n); y = p.y; gl_Position = vec4((p.xz - MOON.xz * p.y / MOON.y - PLOT.xy) / PLOT.zw * 2. - 1., -p.y / 20., 1.); }`, `in float y; out vec4 o; void main() { o = vec4(y); }`),
  // ---- the sand
  program(gl, `${LAND}${VIEW} layout(location = 0) in vec2 a; uniform sampler2D M; uniform float fov; out vec3 at; void main() { float r = .55 * exp(a.y * 4.55), b = (a.x - .5) * fov; vec2 p = vec2(sin(b), cos(b)) * r + vec2(0., -1.6); at = vec3(p.x, land(p) + textureLod(M, onmap(p), log2(max(1., r * .35))).r, p.y); gl_Position = place(at); }`,
    `${LAND}${VIEW}${LIGHT}${GLOW}${SKY} in vec3 at; out vec4 o; uniform sampler2D M, K; uniform float t, w_, gust;
void main() { spin(); vec3 p = at, v = p - eye.xyz; float far_ = length(v); v /= far_; vec4 m = texture(M, onmap(p.xz)), k = texture(K, p.xz * .42), k2 = texture(K, p.xz * .113 + .3); float e = .05, near = exp(-far_ * .085);
  vec2 slope = vec2(land(p.xz + vec2(e, 0.)) - land(p.xz - vec2(e, 0.)), land(p.xz + vec2(0., e)) - land(p.xz - vec2(0., e))) / (2. * e) + m.yz + (k.xy - .5) * 1.0 * near + (k2.xy - .5) * .22; vec3 n = normalize(vec3(-slope.x, 1., -slope.y));
  vec3 alb = mix(vec3(.61, .38, .22), vec3(.72, .48, .30), m.a) * (.80 + .26 * k.z + .14 * (k2.z - .5)); float low = clamp(.42 + m.r * 9., 0., 1.); alb *= mix(.82, 1.06, low); { vec4 g = texture(K, p.xz * 1.35 + .17); alb *= 1. + ((g.w - .5) * .75 + (g.z - .5) * .45) * exp(-far_ * .16); }
  // the moon, the sky, and a dark touch where a feather lies close
  float close = moonlit(p, .20, .015); vec3 c = alb * night * (vec3(.40, .41, .46) * .62 * max(dot(n, MOON), 0.) * moonlit(p, .025, .02) + vec3(.022, .021, .025) * mix(.35, 1., close) * mix(.6, 1., low));
  // sand on the wind: thin streaks that run close to the ground and catch the light
  vec2 w = vec2(dot(p.xz, vec2(.94, -.34)), dot(p.xz, vec2(.34, .94))); float blow = texture(K, vec2(w.x * .020 - w_ * .055, w.y * .11 + .02 * sin(w.x * .7 + w_ * .3))).z * texture(K, vec2(w.x * .045 - w_ * .13, w.y * .19)).z; blow = smoothstep(.27 - .07 * gust, .55 - .12 * gust, blow) * (1. + 4.5 * gust);
  for (int i = 0; i < 3; i++) { vec3 l, q = lamp(i, p + vec3(0., .012, 0.), .035, l); if (q == vec3(0.)) continue; float f = max(dot(n, l), 0.); f = mix(f, max(l.y * .5 + .1, 0.), .16) * mix(.62, 1., low); vec3 h = normalize(l - v); float glint = pow(max(k.w - .60, 0.) * 2.5, 6.) * pow(max(dot(n, h), 0.), 12.) * near * 5.; c += alb * q * f + q * glint * .22 + q * blow * .026; }
  for (int i = 0; i < 3; i++) { vec3 d = vec3(H[i].x, H[i].z + .03, H[i].y) - p; float r = length(d.xz); if (r > 2.6) continue; float r2 = dot(d, d); vec3 h = hue(HC[i]); c += alb * h * (.16 + .84 * max(dot(n, d / sqrt(r2)), 0.)) * .20 / (.075 + r2) * smoothstep(.20, .36, r + .3 * step(HC[i].x, .01)) ; vec3 e2 = d - vec3(0., .20, 0.); float q2 = dot(e2, e2); c += vec3(1.5, .075, .048) * HC[i].x * alb * (.05 + max(dot(n, e2 / sqrt(q2)), 0.)) * .062 / (.012 + q2) * smoothstep(.36, .22, r) * mix(.03, 1., pow(smoothstep(.115, -.10, m.r), 1.7)); c += + vec3(.04, .92, 1.0) * HC[i].y * alb * (.45 + .9 * k.z) * (1.15 * exp(-pow((r - .325 - .028 * sin(atan(d.x, d.z) * 4. + float(i) * 2.) - .05 * (k2.z - .5)) / .050, 2.)) + .55 * exp(-pow((r - .34) / .20, 2.))); }
  c += night * vec3(.40, .37, .36) * blow * gust * .012;
  c += air(v, far_); float fog = 1. - exp(-pow(far_ * .012, 2.)); c = mix(c, sky(normalize(vec3(v.x, .02, v.z))), fog * .5); o = vec4(c, 1.); }`),
  // ---- the stones: three that wait beside the burrows, and some that just lie about
  program(gl, `${ROCK}${VIEW} out vec3 at, nn, b_; out float tone; void main() { vec3 p, n; rock(p, n); at = p; nn = n; b_ = a; tone = i1.w; gl_Position = place(p); }`,
    `${NOISE}${VIEW}${LIGHT}${GLOW} in vec3 at, nn, b_; in float tone; out vec4 o; void main() { spin(); vec3 v = at - eye.xyz; float far_ = length(v); v /= far_; vec3 q = b_ * 9.; float g = noise(q.xy + q.z * 1.3) * .34 + noise(q.yz * 1.2 - q.x * 1.6 + 7.) * .33 + noise(q.zx * 2.6 + q.y * .9 + 3.) * .33, e = .12; vec3 n = normalize(nn - .55 * vec3(noise(q.xy + vec2(e, 0.) + q.z * 1.3) - noise(q.xy - vec2(e, 0.) + q.z * 1.3), noise(q.xy + vec2(0., e) + q.z * 1.3) - noise(q.xy - vec2(0., e) + q.z * 1.3), noise(q.zy * 2.7 + q.x + vec2(e, 0.)) - noise(q.zy * 2.7 + q.x - vec2(e, 0.))));
  vec3 alb = mix(vec3(.46, .31, .21), vec3(.62, .49, .37), tone) * (.62 + .62 * g), c = alb * night * (vec3(.40, .41, .46) * .9 * max(dot(n, MOON), 0.) * moonlit(at, .03, .06) + vec3(.030, .028, .032) * (.6 + .4 * n.y));
  for (int i = 0; i < 3; i++) { vec3 l, k = lamp(i, at + n * .02, .09, l); c += alb * k * max(dot(n, l), 0.); }
  for (int i = 0; i < 3; i++) { vec3 d = vec3(H[i].x, H[i].z - .04, H[i].y) - at; float r2 = dot(d, d); if (r2 > 3.) continue; c += alb * hue(HC[i] * vec2(.45, 1.7)) * (.06 + max(dot(n, d / sqrt(r2)), 0.)) * .20 / (.05 + r2); }
  o = vec4(c + air(v, far_), 1.); }`),
  // ---- the lantern: four brass posts, glass, a candle and a small roof
  program(gl, `${LAND}${VIEW} layout(location = 0) in vec3 a; uniform vec3 base; out vec3 at; void main() { at = base + a * vec3(.42, 1.48, .42); gl_Position = place(at); }`,
    `${VIEW}${LIGHT} in vec3 at; out vec4 o; uniform vec3 base; uniform float t, burn, solid, gust; const vec2 CS = vec2(${Math.cos(TURN).toFixed(5)}, ${Math.sin(TURN).toFixed(5)});
vec3 inn(vec3 p) { return vec3(p.x * CS.x - p.z * CS.y, p.y, p.x * CS.y + p.z * CS.x); } vec3 outw(vec3 p) { return vec3(p.x * CS.x + p.z * CS.y, p.y, -p.x * CS.y + p.z * CS.x); }
float bx(vec3 p, vec3 b, float r) { vec3 q = abs(p) - b + r; return length(max(q, 0.)) + min(max(q.x, max(q.y, q.z)), 0.) - r; }
vec2 pick(vec2 a, vec2 b) { return a.x < b.x ? a : b; }
vec2 map(vec3 p) { vec3 q = vec3(abs(p.x), p.y, abs(p.z)); float d = bx(p - vec3(0., .055, 0.), vec3(.285, .030, .285), .012); d = min(d, bx(p - vec3(0., .105, 0.), vec3(.250, .026, .250), .010)); d = min(d, bx(q - vec3(.235, .016, .235), vec3(.036, .020, .036), .010));
  d = min(d, bx(q - vec3(.222, .52, .222), vec3(.019, .42, .019), .007)); d = min(d, bx(p - vec3(0., .935, 0.), vec3(.272, .022, .272), .010)); { vec3 s = q; if (s.z > s.x) s = s.zyx; d = min(d, bx(s - vec3(.222, .165, 0.), vec3(.013, .016, .222), .005)); d = min(d, bx(s - vec3(.222, .885, 0.), vec3(.013, .016, .222), .005)); }
  float roof = max(q.x, q.z) * .72 + (p.y - .955) * .694 - .205; roof = max(roof, .955 - p.y); roof = max(roof, p.y - 1.155); d = min(d, roof * .95); d = min(d, bx(p - vec3(0., 1.185, 0.), vec3(.072, .042, .072), .010)); d = min(d, bx(p - vec3(0., 1.236, 0.), vec3(.098, .010, .098), .006)); vec3 r = p - vec3(0., 1.345, 0.); d = min(d, length(vec2(length(r.xy) - .098, r.z)) - .0105);
  vec2 res = vec2(d, 1.); float wax = max(length(p.xz) - .088 + .006 * sin(p.y * 9. + p.x * 40.), abs(p.y - .29) - .165); wax = min(wax, length(vec3(p.x - .080, p.y - .33, p.z + .03)) - .019); res = pick(res, vec2(wax, 2.)); return pick(res, vec2(max(length(p.xz) - .006, abs(p.y - .48) - .035), 3.)); }
void main() { spin(); vec3 rd = normalize(at - eye.xyz), ro = inn(eye.xyz - base), d = inn(rd); vec3 iv = 1. / d, lo = (vec3(-.32, 0., -.32) - ro) * iv, hi = (vec3(.32, 1.47, .32) - ro) * iv, a = min(lo, hi), b = max(lo, hi); float s = max(max(a.x, a.y), max(a.z, .1)), e = min(b.x, min(b.y, b.z)); if (s > e) discard; vec2 h = vec2(0.); bool hit = false; float q = s; for (int i = 0; i < 70; i++) { h = map(ro + d * q); if (h.x < .0010) { hit = true; break; } q += h.x; if (q > e) break; }
  vec3 fl = vec3(0., ${FLAME.toFixed(2)} - .10, 0.), col = vec3(0.); float al = 0.;
  if (hit) { vec3 p = ro + d * q; vec2 c = vec2(.0012, 0.); vec3 n = normalize(vec3(map(p + c.xyy).x - map(p - c.xyy).x, map(p + c.yxy).x - map(p - c.yxy).x, map(p + c.yyx).x - map(p - c.yyx).x)), l = fl - p; float r2 = dot(l, l); l /= sqrt(r2); vec3 w = outw(p) + base, wn = outw(n), rf = reflect(d, n);
    if (h.y < 1.5) { float worn = .88 + .12 * sin(p.x * 31. + sin(p.y * 23.) * 3. + p.z * 17.); vec3 brass = vec3(.62, .39, .17) * worn; float inside = step(max(abs(p.x), abs(p.z)), .30) * step(.09, p.y) * step(p.y, .95); col = brass * C[0] * burn * (max(dot(n, l), 0.) * .16 / (.03 + r2) * inside + .5 * pow(max(dot(rf, l), 0.), 18.) * inside + .012 * smoothstep(.2, -.8, n.y)); col += brass * (vec3(.40, .41, .46) * (max(dot(wn, MOON), 0.) * .55 + 1.2 * pow(max(dot(reflect(rd, wn), MOON), 0.), 24.)) + .02 + .05 * smoothstep(-.2, .6, rf.y)) * night;
      for (int i = 1; i < 3; i++) { vec3 z, k = lamp(i, w + wn * .03, .05, z); col += brass * k * (max(dot(wn, z), 0.) + 1.6 * pow(max(dot(reflect(rd, wn), z), 0.), 22.)); } }
    else if (h.y < 2.5) { float up = smoothstep(.10, .46, p.y); col = C[0] * burn * vec3(1., .80, .52) * (.10 + 1.0 * up * up * up); } else col = vec3(.02); al = 1.; }
  else q = 90.;
  // the flame: a bright drop on the wick
  { vec3 o_ = ro - vec3(0., .575 + .012 * sin(t * 7.3), 0.); o_.x += .010 * sin(t * 5.1) - gust * (.020 + .008 * sin(t * 17.)) * smoothstep(-.10, .16, o_.y + dot(normalize(d.xz), -o_.xz) * d.y / length(d.xz)); vec3 m = vec3(1., .40, 1.); vec3 oo = o_ * m, dd = d * m; float k = -dot(oo, dd) / dot(dd, dd); vec3 c = oo + dd * k; float y = c.y / .40, w = .030 * (1. - .75 * smoothstep(-.02, .10, y)), f = length(c.xz) , body = smoothstep(w * 1.25, w * .35, length(vec2(f, max(abs(y) - .055, 0.) * .5))); if (k < q) { col = mix(col, vec3(0.), body * .6) + vec3(6.5, 3.6, 1.25) * body * burn; al = max(al, body); } float halo = exp(-dot(c, c) * 90.); col += vec3(1.5, .62, .17) * halo * .28 * burn; al = max(al, .0); }
  // glass: a thin warm film, a bright line of the night sky
  { vec2 g = (vec2(.222) - ro.xz * sign(ro.xz)) ; vec3 gl0 = (vec3(sign(ro.x) * .222, 0., sign(ro.z) * .222) - ro) * iv; for (int i = 0; i < 2; i++) { float k = i == 0 ? gl0.x : gl0.z; if (k < s || k > q) continue; vec3 p = ro + d * k; float x = i == 0 ? p.z : p.x; if (abs(x) > .21 || p.y < .17 || p.y > .88) continue; float streak = smoothstep(.03, .0, abs(x + p.y * .35 - .16)) * .5 + smoothstep(.012, .0, abs(x + p.y * .35 - .24)) * .4; col += (vec3(.05, .052, .06) * streak + vec3(.022, .012, .005) * burn) * 1.1; } }
  if (hit != solid > .5) discard; o = vec4(col + (hit ? air(rd, q) : vec3(0.)), al);
  vec3 w = eye.xyz + rd * min(q, e); vec4 c4 = place(w); gl_FragDepth = clamp(c4.z / c4.w * .5 + .5, 0., 1.); }`),
  // ---- the sky, with the mountains in it
  program(gl, `in vec2 a; out vec2 v; void main() { v = a * .5 + .5; gl_Position = vec4(a, .99999, 1.); }`, `${NOISE}${SKY}${VIEW}${LIGHT} in vec2 v; out vec4 o; uniform sampler2D B; uniform float t, wheel;
void main() { vec3 rd = ray(v), col = sky(rd); vec2 s = rd.xy / rd.z; vec2 q = rd.xz / (rd.y + .16); float cl = fbm(q * vec2(.55, 1.25) + vec2(t * .008, 1.5)); cl = smoothstep(.52, .88, cl) * smoothstep(.0, .12, rd.y); col = mix(col, vec3(.022, .021, .021), cl * .55);
  float an = .75 + t * .0022 + wheel; vec2 c0 = s - vec2(.30, .42), w = mat2(cos(an), -sin(an), sin(an), cos(an)) * c0 * 1.5; float band = exp(-pow((w.x * .8 + w.y * .5) * 3.6, 2.)), dust = fbm(w * 5. + 3.), vis = smoothstep(.0, .07, rd.y) * (1. - cl * .8);
  col += (vec3(.30, .28, .29) * smoothstep(.32, .85, dust) + vec3(.34, .22, .15) * smoothstep(.55, .9, dust) * .6) * band * .30 * vis;
  for (int k = 0; k < 3; k++) { float sc = 42. + 40. * float(k); vec2 c = floor(w * sc), f = fract(w * sc) - .5; float r = hash(c + float(k) * 31.), big = pow(hash(c + 7.), 16.); vec2 of = (vec2(hash(c + 1.), hash(c + 2.)) - .5) * .7; float d = length(f - of), tw = .72 + .28 * sin(t * (1.5 + r * 4.) + r * 40.); col += mix(vec3(.92, .95, 1.), vec3(1., .82, .62), hash(c + 5.)) * step(mix(.935, .80, band), r) * tw * (smoothstep(.15, .02, d) * (.20 + .5 * hash(c + 11.) + 1.6 * big) + exp(-d * 9.) * big * .5) * vis; }
  vec4 h = textureLod(B, vec2(atan(rd.x, rd.z) * .5 + .5, (asin(rd.y) + .01) / .24), 0.); col = mix(col, h.rgb / max(h.a, .01) / 3. * (.5 + .5 * night), h.a); col += air(rd, 60.); o = vec4(col, h.a); }`),
  // ---- the feathers
  program(gl, `${BEND}${VIEW} out vec2 uv, x; out vec3 at, tn, sn, fn; out vec4 glow; void main() { vec3 p; bend(p, tn, sn, fn); at = p; x = a; uv = vec2((i3.x + .5 + a.x * .5) / 4., 1. - a.y); glow = vec4(i3.zw, i4.yz); gl_Position = place(p); }`,
    `${VIEW}${LIGHT}${GLOW} in vec2 uv, x; in vec3 at, tn, sn, fn; in vec4 glow; out vec4 o; uniform sampler2D A0, A1; uniform float t;
void main() { vec4 c = texture(A0, uv, -.5); if (c.a < .02) discard; vec4 d = texture(A1, uv, -.5); c.rgb /= c.a; d.rgb /= max(d.a, .01); spin(); vec3 v = normalize(at - eye.xyz), T = normalize(tn), S = normalize(sn), F = normalize(fn); float sg = sign(x.x), sh = d.r;
  // the vane slopes away from the shaft, and its barbs run out and up
  float dr = .10 + .68 * abs(x.x); vec3 n = normalize(F + S * sg * dr * (1. - sh)), B = normalize(S * sg - F * dr * sg * sg + T * (.35 + .65 * abs(x.x))); float back = dot(n, v) > 0. ? -1. : 1.; n *= back; n = normalize(n + (d.g - .5) * .35 * T);
  vec3 alb = pow(c.rgb, vec3(1.9)) * (.92 + .16 * glow.z) * 1.15, col = vec3(0.); float thin = mix(.10, .55, d.b) * (1. - sh), bv = dot(B, v), sv = sqrt(max(0., 1. - bv * bv)), face = abs(dot(n, v)); vec3 sheen = mix(vec3(.62, .44, .30), vec3(.15, .22, .38), smoothstep(.25, .95, face)) * mix(1., .35, d.b);
  float ml = max(dot(n, MOON), 0.), ms = moonlit(at, .03, .05), bm = dot(B, MOON); col += night * (vec3(.40, .41, .46) * 1.15 * ms * (alb * ml + sheen * .55 * pow(max(0., sqrt(1. - bm * bm) * sv + bm * bv), 26.) * (.4 + d.g)) + alb * vec3(.075, .070, .078) * (.6 + .4 * n.y));
  for (int i = 0; i < 3; i++) { vec3 l, q = lamp(i, at, .07, l); if (q == vec3(0.)) continue; float f = dot(n, l), bl = dot(B, l), sp = pow(max(0., sqrt(max(0., 1. - bl * bl)) * sv + bl * bv), 34.) * (.25 + 1.1 * d.g) * smoothstep(-.25, .2, f); vec3 through = mix(alb, sqrt(alb) * vec3(1., .72, .45), .5) * thin; col += q * (alb * max(f, 0.) * 1.1 + through * max(-f, 0.) * .85 + sheen * sp * .30 + vec3(.9, .8, .7) * sh * .08); }
  for (int i = 0; i < 3; i++) { vec3 d = vec3(H[i].x, H[i].z + .02, H[i].y) - at; float r2 = dot(d, d); if (r2 > 4.) continue; col += hue(HC[i] * vec2(1., smoothstep(1.3, .3, r2))) * (alb * .7 + sqrt(alb) * thin * .35) * (.35 + .65 * abs(dot(n, d / sqrt(r2)))) * .16 / (.05 + r2); }
  // red: one that attackers use. teal: your team dealt with it
  float edge = smoothstep(.42, 1., d.b) + sh * .45, beat = .86 + .14 * sin(t * 3. + glow.z * 9.), done = glow.y <= 0. ? 0. : smoothstep(-.10, .10, glow.y * 1.2 - .1 - x.y), hot = glow.x * (1. - done); float line = glow.y <= 0. ? 0. : exp(-pow((glow.y * 1.2 - .1 - x.y) * 14., 2.)); col = mix(col, col * vec3(1., .26, .20), min(hot, 1.) * .9) + vec3(1.5, .080, .052) * hot * beat * (edge * edge * .62 + .012); col = mix(col, col * vec3(.30, 1., .88), done * .8) + vec3(.045, 1.0, .82) * (done * (edge * .62 + .05) + line * .30);
  float far_ = length(at - eye.xyz); col += air(v, far_); o = vec4(col * glow.w, 1.) * c.a; }`),
  // ---- the moving lights themselves, and dust in the air
  program(gl, `${VIEW} layout(location = 0) in vec2 a; layout(location = 1) in vec4 i0; layout(location = 2) in vec4 i1; out vec2 x; out vec3 c; void main() { x = a; c = i1.rgb; vec4 p = place(i0.xyz); p.xy += a * i0.w * 2. * lens.x * vec2(1. / eye.w, 1.); p.z -= i1.a * p.w; gl_Position = p; }`, `in vec2 x; in vec3 c; out vec4 o; void main() { float d = length(x); if (d > 1.) discard; o = vec4(c * (exp(-d * d * 60.) + .045 * pow(1. - d, 3.)), 0.); }`),
  // ---- the lens: half the size, then a soft disk whose size depends on how far each point is from the sharp distance
  program(gl, QUAD, `in vec2 v; out vec4 o; uniform sampler2D I, Z; uniform vec4 lens; uniform vec2 px; void main() { vec3 c = vec3(0.); float z = texture(Z, v).r * 2. - 1.; vec3 most = vec3(texture(I, v).a < .5 ? .035 : 12.); for (int i = 0; i < 4; i++) c += min(texture(I, v + (vec2(i & 1, i >> 1) - .5) * px).rgb, most); z = min(.2 / (1.0012 - z), 60.); float k = lens.w * (z - lens.z) / z; o = vec4(c * .25, clamp(k, -1., 1.)); }`),
  program(gl, QUAD, `in vec2 v; out vec4 o; uniform sampler2D I; uniform vec2 px; uniform float wide; void main() { vec4 m = texture(I, v); vec3 c = m.rgb; float n = 1., front = max(-m.a, 0.), own = abs(m.a); for (int i = 1; i < 44; i++) { float a = float(i) * 2.39996, r = sqrt(float(i) / 43.); vec4 s = texture(I, v + vec2(cos(a), sin(a)) * r * wide * px); float k = abs(s.a); if (s.a > m.a) k = min(k, own * 1.6); float w = smoothstep(r - .10, r + .06, k); c += s.rgb * w; n += w; front = max(front, max(-s.a, 0.) * w); } o = vec4(c / n, max(own, front * .9)); }`),
  program(gl, QUAD, `in vec2 v; out vec4 o; uniform sampler2D I; uniform vec2 px; uniform float wide; void main() { vec4 m = texture(I, v), c = m; float n = 1.; for (int i = 0; i < 12; i++) { float a = float(i) * 2.39996 + .7, r = sqrt((float(i) + .5) / 12.); vec4 s = texture(I, v + vec2(cos(a), sin(a)) * r * wide * .30 * min(m.a, 1.) * px); float w = 1. - smoothstep(.15, .5, abs(s.a - m.a)); c += s * w; n += w; } o = c / n; }`),
  program(gl, QUAD, `in vec2 v; out vec4 o; uniform sampler2D I; uniform vec2 d; uniform float cut_; void main() { if (cut_ > 0.) { vec3 c = vec3(0.); for (int y = -1; y <= 1; y++) for (int x = -1; x <= 1; x++) c += min(texture(I, v + vec2(x, y) * d).rgb, vec3(6.)); c /= 9.; float l = max(c.r, max(c.g, c.b)); o = vec4(c * smoothstep(.22, 1., l), 1.); return; } vec3 c = texture(I, v).rgb * .2; for (int i = 1; i < 6; i++) { float w = .2 * exp(-float(i * i) * .11); c += (texture(I, v + d * (float(i) * 1.5 - .5)).rgb + texture(I, v - d * (float(i) * 1.5 - .5)).rgb) * w; } o = vec4(c * .62, 1.); }`),
  // film: smooth edges, the lens, the glow, tone and grain
  program(gl, QUAD, `${NOISE} in vec2 v; out vec4 o; uniform sampler2D I, D, N1, N2; uniform vec2 px; uniform float t; vec3 film(vec3 c) { return c * (2.51 * c + .03) / (c * (2.43 * c + .59) + .14); } vec3 at(vec2 u) { return film(texture(I, u).rgb); } float lum(vec3 c) { return sqrt(dot(c, vec3(.35, .5, .15))); }
void main() { vec3 m = at(v); float a = lum(at(v + vec2(-1., -1.) * px)), b = lum(at(v + vec2(1., -1.) * px)), c = lum(at(v + vec2(-1., 1.) * px)), d = lum(at(v + px)), e = lum(m), lo = min(e, min(min(a, b), min(c, d))), hi = max(e, max(max(a, b), max(c, d))); vec3 col = m;
  vec4 raw = texture(I, v); if (raw.a > .5 && hi - lo > max(.03, hi * .10)) { vec2 q = vec2(-((c + d) - (a + b)), (a + c) - (b + d)); q = clamp(q / (min(abs(q.x), abs(q.y)) + max((a + b + c + d) * .03, .008)), -7., 7.) * px; vec3 x = .5 * (at(v + q * -.1667) + at(v + q * .1667)), y = x * .5 + .25 * (at(v - q * .5) + at(v + q * .5)); float l = lum(y); col = l < lo || l > hi ? x : y; }
  vec4 s = texture(D, v) * .4; for (int i = 0; i < 4; i++) s += texture(D, v + (vec2(i & 1, i >> 1) - .5) * 5. * px) * .15; s.rgb += max(raw.rgb - .035, 0.) * (1. - min(raw.a, 1.)); col = mix(col, film(s.rgb), smoothstep(.10, .30, s.a)); vec3 g = texture(N1, v).rgb * .16 + texture(N2, v).rgb * .20; col = 1. - (1. - col) * (1. - film(g) * .85);
  col *= 1. - .42 * smoothstep(.5, 1.12, length((v - vec2(.5, .52)) * vec2(1.02, 1.22))); col = mix(vec3(.0275, .0275, .0314), col, smoothstep(0., .10, v.y)); col += (hash(gl_FragCoord.xy + t) - .5) * .014; o = vec4(pow(max(col, 0.), vec3(.4545 * 1.72)), 1.); }`)]);
  // asked for now, before anything is drawn: later the answer would have to wait for the graphics card, and freeze Safari
  const SEE = "eye lens yaw ", LIT = "L C S0 S1 S2 SM night "; [[pMap, "step_ burrow"], [pGrain, ""], [pHills, ""], [pAround, "from side A0"], [pMoon, "A0"], [pAround2, "from side"], [pMoon2, ""], [pSand, SEE + LIT + "M K fov t w_ gust H HC"], [pStone, SEE + LIT + "H HC"], [pBox, SEE + LIT + "base t burn solid gust"], [pSky, SEE + LIT + "B t wheel"], [pFeather, SEE + LIT + "A0 A1 t H HC"], [pSpark, SEE], [pHalf, "I Z lens px"], [pLens, "I px wide"], [pFill, "I px wide"], [pSoft, "I d cut_"], [pFilm, "I D N1 N2 px t"]].forEach(([p, names]) => names.split(" ").filter(Boolean).forEach((n) => p.u(n)));
  const screen = Object.fromEntries([["map", pMap], ["grain", pGrain], ["hills", pHills], ["sky", pSky], ["half", pHalf], ["lens", pLens], ["fill", pFill], ["soft", pSoft], ["film", pFilm]].map(([k, p]) => [k, quad(gl, p)]));

  // ---- shapes: a strip for a feather, a fan of ground, a box, a square
  const mesh = (loc, size, data, index) => { const vao = gl.createVertexArray(); gl.bindVertexArray(vao); gl.bindBuffer(gl.ARRAY_BUFFER, gl.createBuffer()); gl.bufferData(gl.ARRAY_BUFFER, data, gl.STATIC_DRAW); gl.enableVertexAttribArray(loc); gl.vertexAttribPointer(loc, size, gl.FLOAT, false, 0, 0); if (index) { gl.bindBuffer(gl.ELEMENT_ARRAY_BUFFER, gl.createBuffer()); gl.bufferData(gl.ELEMENT_ARRAY_BUFFER, index, gl.STATIC_DRAW); } return vao; };
  const net = (nx, ny, fx) => { const v = [], q = []; for (let y = 0; y <= ny; y++) for (let x = 0; x <= nx; x++) v.push(fx(x / nx), y / ny); for (let y = 0; y < ny; y++) for (let x = 0; x < nx; x++) { const i = y * (nx + 1) + x; q.push(i, i + 1, i + nx + 1, i + 1, i + nx + 2, i + nx + 1); } return [new Float32Array(v), new Uint32Array(q)]; };
  const rows = (vao, floats, list, size) => { gl.bindVertexArray(vao); const b = gl.createBuffer(); gl.bindBuffer(gl.ARRAY_BUFFER, b); gl.bufferData(gl.ARRAY_BUFFER, size, gl.DYNAMIC_DRAW); list.forEach((l, i) => { gl.enableVertexAttribArray(l); gl.vertexAttribPointer(l, 4, gl.FLOAT, false, floats * 4, i * 16); gl.vertexAttribDivisor(l, 1); }); return b; };
  const strip = net(4, small ? 16 : 22, (x) => x * 2 - 1), vFeather = mesh(0, 2, ...strip), data = new Float32Array(N * 20), bFeather = rows(vFeather, 20, [1, 2, 3, 4, 5], data.byteLength);
  const DUST = small ? 40 : 90, vSpark = mesh(0, 2, new Float32Array([-1, -1, 1, -1, 1, 1, -1, -1, 1, 1, -1, 1])), TRAIL = 14, dots = new Float32Array((DUST + TRAIL + 4) * 8), bSpark = rows(vSpark, 8, [1, 2], dots.byteLength);
  // a stone is a ball pushed in and out by three waves of noise, with the slopes worked out from its neighbors
  const pebble = (() => { const nx = 26, ny = 16, at = (u, v) => { const a = u * 6.28318, b = v * Math.PI, q = [Math.sin(b) * Math.cos(a), Math.cos(b), Math.sin(b) * Math.sin(a)], w = 1 + .13 * Math.sin(q[0] * 2.3 + q[1] * 1.7 + 1) + .09 * Math.sin(q[2] * 3.9 - q[1] * 2.8 + 2) + .045 * Math.sin(q[0] * 7.1 + q[2] * 6.3) * Math.cos(q[1] * 5.9); return [q[0] * w, q[1] * w * .74, q[2] * w * .93]; }, v = [], q = [];
    for (let y = 0; y <= ny; y++) for (let x = 0; x <= nx; x++) { const u = x / nx, w = clamp(y / ny, .004, .996), e = .006, p = at(u, w), a = at(u + e, w).map((k, i) => k - at(u - e, w)[i]), b = at(u, Math.min(1, w + e)).map((k, i) => k - at(u, Math.max(0, w - e))[i]); let n = norm(cross(a, b)); if (dot3(n, p) < 0) n = n.map((k) => -k); v.push(...p, ...n); }
    for (let y = 0; y < ny; y++) for (let x = 0; x < nx; x++) { const i = y * (nx + 1) + x; q.push(i, i + 1, i + nx + 1, i + 1, i + nx + 2, i + nx + 1); } return [new Float32Array(v), new Uint32Array(q)]; })();
  const STONES = 16, vStone = mesh(0, 3, ...pebble); gl.vertexAttribPointer(0, 3, gl.FLOAT, false, 24, 0); gl.enableVertexAttribArray(1); gl.vertexAttribPointer(1, 3, gl.FLOAT, false, 24, 12); const stones = new Float32Array(STONES * 8), bStone = rows(vStone, 8, [2, 3], stones.byteLength);
  const cube = []; for (const [u, v, w, s] of [[0, 1, 2, -1], [0, 1, 2, 1], [1, 2, 0, -1], [1, 2, 0, 1], [2, 0, 1, -1], [2, 0, 1, 1]]) for (const [p, q] of s > 0 ? [[-1, -1], [1, -1], [1, 1], [-1, -1], [1, 1], [-1, 1]] : [[-1, -1], [1, 1], [1, -1], [-1, -1], [-1, 1], [1, 1]]) { const a = [0, 0, 0]; a[u] = p; a[v] = q; a[w] = s; cube.push(a[0], a[1] * .5 + .5, a[2]); } const vBox = mesh(0, 3, new Float32Array(cube));
  const ground = net(small ? 190 : 380, small ? 330 : 430, (x) => x), vGround = mesh(0, 2, ...ground);

  // ---- pictures to draw into
  const target = (w, h, inner, kind, soft, wrap = gl.CLAMP_TO_EDGE, fmt = gl.RGBA) => { const x = gl.createTexture(); gl.activeTexture(gl.TEXTURE0); gl.bindTexture(gl.TEXTURE_2D, x); gl.texImage2D(gl.TEXTURE_2D, 0, inner, w, h, 0, fmt, kind, null); const f = soft ? gl.LINEAR : gl.NEAREST; for (const [k, q] of [[gl.TEXTURE_WRAP_S, wrap], [gl.TEXTURE_WRAP_T, wrap === gl.REPEAT && !soft ? gl.CLAMP_TO_EDGE : wrap], [gl.TEXTURE_MAG_FILTER, f], [gl.TEXTURE_MIN_FILTER, f]]) gl.texParameteri(gl.TEXTURE_2D, k, q); return x; };
  const HALF = gl.HALF_FLOAT, BYTE = gl.UNSIGNED_BYTE;
  const sheet = (w, h, x, depth) => { const f = gl.createFramebuffer(); gl.bindFramebuffer(gl.FRAMEBUFFER, f); gl.framebufferTexture2D(gl.FRAMEBUFFER, gl.COLOR_ATTACHMENT0, gl.TEXTURE_2D, x, 0); let z = null; if (depth === 1) { z = gl.createRenderbuffer(); gl.bindRenderbuffer(gl.RENDERBUFFER, z); gl.renderbufferStorage(gl.RENDERBUFFER, gl.DEPTH_COMPONENT16, w, h); gl.framebufferRenderbuffer(gl.FRAMEBUFFER, gl.DEPTH_ATTACHMENT, gl.RENDERBUFFER, z); } if (depth === 2) { z = target(w, h, gl.DEPTH_COMPONENT24, gl.UNSIGNED_INT, false, gl.CLAMP_TO_EDGE, gl.DEPTH_COMPONENT); gl.framebufferTexture2D(gl.FRAMEBUFFER, gl.DEPTH_ATTACHMENT, gl.TEXTURE_2D, z, 0); }
    if (gl.checkFramebufferStatus(gl.FRAMEBUFFER) !== gl.FRAMEBUFFER_COMPLETE) throw new Error("no float targets"); gl.bindFramebuffer(gl.FRAMEBUFFER, null); return { f, x, w, h, z, texZ: depth === 2 }; };
  const drop = (s) => { gl.deleteTexture(s.x); gl.deleteFramebuffer(s.f); if (s.z) s.texZ ? gl.deleteTexture(s.z) : gl.deleteRenderbuffer(s.z); };
  const sand = sheet(MAP, MAP, target(MAP, MAP, gl.RGBA16F, HALF, true, gl.MIRRORED_REPEAT)), grain = sheet(1024, 1024, target(1024, 1024, gl.RGBA8, BYTE, true, gl.REPEAT)), hills = sheet(1600, 384, target(1600, 384, gl.RGBA8, BYTE, true));
  const PW = small ? 1024 : 1536, around = [0, 1, 2].map(() => sheet(PW, PW / 4, target(PW, PW / 4, gl.R16F, HALF, false, gl.REPEAT, gl.RED), 1)), MW = small ? 1024 : 1792, moonmap = sheet(MW, MW, target(MW, MW, gl.R16F, HALF, false, gl.CLAMP_TO_EDGE, gl.RED), 1);
  const aniso = gl.getExtension("EXT_texture_filter_anisotropic"), mips = (x, n = 8) => { gl.activeTexture(gl.TEXTURE0); gl.bindTexture(gl.TEXTURE_2D, x); gl.generateMipmap(gl.TEXTURE_2D); gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MIN_FILTER, gl.LINEAR_MIPMAP_LINEAR); if (aniso) gl.texParameterf(gl.TEXTURE_2D, aniso.TEXTURE_MAX_ANISOTROPY_EXT, n); };
  const atlas = (await featherSheets(small ? 1024 : 1536)).map((c) => { const x = gl.createTexture(); gl.activeTexture(gl.TEXTURE0); gl.bindTexture(gl.TEXTURE_2D, x); gl.pixelStorei(gl.UNPACK_PREMULTIPLY_ALPHA_WEBGL, true); gl.texImage2D(gl.TEXTURE_2D, 0, gl.RGBA, gl.RGBA, BYTE, c); gl.pixelStorei(gl.UNPACK_PREMULTIPLY_ALPHA_WEBGL, false); for (const k of [gl.TEXTURE_WRAP_S, gl.TEXTURE_WRAP_T]) gl.texParameteri(gl.TEXTURE_2D, k, gl.CLAMP_TO_EDGE); mips(x); c.width = c.height = 1; return x; });

  // ---- the feathers: where each one lies, and where it stands
  const beats = [...box.querySelectorAll(".d-beat")], marks = [...box.querySelectorAll(".w-list li")], marksN = marks.map((m) => m.querySelector("b")), figure = box.querySelector(".w-count b");
  let W, H, D, LAMP = LAMPS[0], T = 0, made = "", tiles = 0, G = null, tall = -1, way, slot = [], F = [], shown = -9, told = "", as = 1, pace = 1, warm = 0, HOLE = [], ready = [], tierAt = [], rocks = [];
  let born = -1, here = 1, fear = 0, gap = 9, cap = .74, gust = 0, gusty = 0, me = null, mine = 0, him = null, trail = [];
  const steps = (() => { const p = along([[-3.6, 2.6], [-1.4, 3.5], [1.0, 3.9], [3.2, 4.9], [4.6, 7.4], [4.4, 11], [6, 14]]), out = []; for (let i = 0; i < 30; i++) { const s = i * .47 + .1, [x, z] = p.at(s), [x2, z2] = p.at(s + .1), a = Math.atan2(x2 - x, z2 - z), o = i % 2 ? .085 : -.085; out.push(x + Math.cos(a) * o, z - Math.sin(a) * o, a); } return new Float32Array(out); })();
  const plan = () => { LAMP = LAMPS[tall]; way = along(WAY[tall]); const R = seeded(411); let s = 0; slot = []; const lens = []; TIERS.forEach(([n, len, apart], k) => { for (let i = 0; i < n; i++) { slot.push(s); lens.push(len * (.97 + .06 * R()) * (1 - .06 * i / n)); s += !k && i < 3 ? APART[tall] : apart * (i === n - 1 ? 1.9 : 1); } }); const fit = (way.all - slot[3]) / (s - slot[3]); slot = slot.map((x, i) => (i < 4 ? x : slot[3] + (x - slot[3]) * fit));
    const goal = slot.map((q) => way.at(q)); HOLE = goal.slice(0, 3); const lie = (x, z) => ({ x, z, a: 1.45 + (R() < .5 ? 0 : 3.14) + (R() - .5) * 1.5 }), hot = HOLE.map(([x, z], i) => { const a = LIES[tall][i]; return { x: x + Math.sin(a) * .16, z: z + Math.cos(a) * .16, a }; });
    // lying about: more of them near us, none on the lantern, none on top of each other, and room around the three
    const spots = [], reachX = tall ? .30 : .66, along3 = (q) => [0, .65, 1.3].map((d) => [q.x + Math.sin(q.a) * d, q.z + Math.cos(q.a) * d]), clear = [...hot.flatMap(along3), ...HOLE]; let guard = 0;
    while (spots.length < N - 3) { const z = 3.0 * Math.pow(26.5 / 3.0, Math.pow(R(), .92)), x = (R() * 2 - 1) * (z * reachX + .9) + (tall ? 0 : .6), apart = .34 + z * .035 - guard++ * 4e-6, q = lie(x, z); if (Math.hypot(x - LAMP[0], z - LAMP[1]) < .8 || !tall && z < 4.6 && x < -1.15 - (z - 3) * .5 || along3(q).some((a) => clear.some((b) => Math.hypot(a[0] - b[0], a[1] - b[1]) < .52)) || spots.some((o) => Math.hypot(o.x - x, o.z - z) < apart)) continue; spots.push(q); }
    // each one goes to a place a little down the wind from where it lay
    const pick = spots.map((_, i) => i), far = (i, j) => (spots[j].x + WIND[0] - goal[i + 3][0]) ** 2 + (spots[j].z + WIND[1] - goal[i + 3][1]) ** 2, M = N - 3; for (let i = 0; i < 90000; i++) { const a = Math.floor(R() * M), b = Math.floor(R() * M); if (far(a, pick[b]) + far(b, pick[a]) < far(a, pick[a]) + far(b, pick[b])) [pick[a], pick[b]] = [pick[b], pick[a]]; }
    F = lens.map((len, i) => { const red = i < 3, { x, z, a } = red ? hot[i] : spots[pick[i - 3]], face = red || R() < .56 ? 1 : -1, b = red ? .16 : (.06 + R() * .34) * face; return { x, z, a, face, b, roll: red ? .12 : (R() - .5) * .5, lie: 1.26 + R() * .22, len, kind: red ? [0, 2, 0][i] : Math.floor(R() * 4), ph: R() * 6.28, seed: R(), yaw: (R() - .5) * (red ? .5 : 1), lean: red ? 0 : (R() - .5) * (i < 7 ? .10 : .22), tilt: (R() - .5) * .16, wide: .92 + R() * .16, k: 0, since: 9, tug: 0, pull: 0 }; });
    // the gust goes up the dune, so the ones near us lift first
    const [a, b] = RISE; F.map((f, i) => [f.z + f.x * .2, i]).sort((p, q) => p[0] - q[0]).forEach(([, i], n) => { F[i].from = mix(a, b - .055, i < 3 ? .10 + .03 * i : Math.pow(n / N, .85)); }); ready = []; F.reduce((m, f) => { ready.push(m = Math.max(m, f.from + .055)); return m; }, 0); let n0 = 0; tierAt = TIERS.map(([n]) => { const q = F.slice(n0, n0 += n).map((f) => f.from + .055).sort((x, y) => x - y); return q[Math.floor(n * .8)]; });
    rocks = []; while (rocks.length < STONES - 3) { const z = 3.4 + 11 * R(), x = (R() * 2 - 1) * (z * reachX + .5) + (tall ? 0 : .5), size = .05 + .15 * Math.pow(R(), 2.2); if (Math.hypot(x - LAMP[0], z - LAMP[1]) < .9 || clear.some((q) => Math.hypot(q[0] - x, q[1] - z) < .5 + size) || goal.some((q) => Math.hypot(q[0] - x, q[1] - z) < .3 + size)) continue; rocks.push([x, z, size, R() * 6.28, R() * 6.28, R()]); } if (tiles) tiles = 0; };
  const slope = (x, z) => norm([-(land(x + .1, z) - land(x - .1, z)) / .2, 1, -(land(x, z + .1) - land(x, z - .1)) / .2]);

  const build = () => { const key = [canvas.width, canvas.height].join(); if (key === made) return; made = key; if (G) Object.values(G).forEach(drop); const s = Math.min(1.2, 1840 / canvas.width, 1100 / canvas.height), w = Math.round(canvas.width * s), h = Math.round(canvas.height * s), q = (a, b, deep) => { a = Math.max(2, Math.round(a)); b = Math.max(2, Math.round(b)); return sheet(a, b, target(a, b, gl.RGBA16F, HALF, true), deep); }; G = { film: q(w, h, 2), half: q(w / 2, h / 2), disk: q(w / 2, h / 2), lens: q(w / 2, h / 2), n1: q(w / 3, h / 3), n2: q(w / 3, h / 3), n3: q(w / 12, h / 12), n4: q(w / 12, h / 12) }; };
  const feed = (p, list) => Object.entries(list).forEach(([n, x], i) => { gl.activeTexture(gl.TEXTURE0 + i); gl.bindTexture(gl.TEXTURE_2D, x); gl.uniform1i(p.u(n), i); });
  const onto = (s) => { gl.bindFramebuffer(gl.FRAMEBUFFER, s ? s.f : null); gl.viewport(0, 0, s ? s.w : canvas.width, s ? s.h : canvas.height); };
  // the maps, a strip at a time, so the page never waits
  const TILES = 28, shape = (n) => { gl.disable(gl.BLEND); gl.disable(gl.DEPTH_TEST); while (n-- && tiles < TILES) { gl.enable(gl.SCISSOR_TEST); const job = tiles < 20 ? [sand, pMap, "map", tiles / 20, 1 / 20] : tiles < 21 ? [grain, pGrain, "grain", 0, 1] : [hills, pHills, "hills", (tiles - 21) / 7, 1 / 7], [s, p, d, from, part] = job; onto(s); const y0 = Math.floor(s.h * from); gl.scissor(0, y0, s.w, Math.ceil(s.h * (from + part)) - y0); p.use(); if (p === pMap) { gl.uniform3fv(p.u("step_"), steps); gl.uniform2fv(p.u("burrow"), HOLE.flat()); } screen[d](); gl.disable(gl.SCISSOR_TEST); tiles++; if (tiles === 20) mips(sand.x); if (tiles === 21) mips(grain.x); } onto(null); };

  // ---- the story, along the scroll
  const RISE = [.200, .475], FIX = [.758, .816, .868], cam = { x: 0, y: 1, z: 0, yaw: 0, hor: .5, foc: 1.4, sharp: 5, soft: .5 };
  const TAKES = [ // when, place, turn, horizon, lens, sharp at, how soft the rest is
    [[0, .12, 1.34, -.35, 0, .525, 1.42, 5.7, .34], [.16, .12, 1.38, -.3, 0, .525, 1.42, 5.7, .32], [.30, 0, 1.55, -1.1, 0, .45, 1.34, 7.5, .28], [.485, 0, 1.70, -1.5, 0, .44, 1.34, 9.5, .16], [.60, .45, 1.24, .15, 0, .44, 1.40, 5.3, .30], [.70, .45, 1.24, .15, 0, .44, 1.40, 5.3, .30], [.80, .2, 1.36, -.15, 0, .445, 1.38, 5.8, .30], [1, -.15, 1.50, -.45, 0, .47, 1.36, 6.4, .24]],
    [[0, .05, 1.62, -.9, 0, .53, 1.02, 6.1, .34], [.16, .05, 1.66, -.85, 0, .53, 1.02, 6.1, .32], [.30, 0, 1.85, -1.3, 0, .48, 1.02, 8, .28], [.485, 0, 1.95, -1.4, 0, .48, 1.02, 10, .16], [.60, .05, 1.50, -.6, 0, .49, 1.02, 5.7, .30], [.70, .05, 1.50, -.6, 0, .49, 1.02, 5.7, .30], [.80, 0, 1.6, -.8, 0, .515, 1.02, 6.2, .30], [1, -.05, 1.72, -1.0, 0, .525, 1.02, 6.8, .24]]];
  const see = (p) => { const x = p[0] - cam.x, y = p[1] - cam.y, z = p[2] - cam.z, c = Math.cos(cam.yaw), s = Math.sin(cam.yaw), rx = x * c - z * s, rz = x * s + z * c; return [(.5 + cam.foc * rx / rz / as) * W, H * (1 - cam.hor - cam.foc * y / rz), rz]; };
  const above = (x, z, h) => [x, land(x, z) + h, z];
  const say = (text, x, y, v) => { if (v <= 0) return; g.font = `600 ${W < 700 ? 14 : 17}px ${FONT}`; const w = g.measureText(text).width / 2 + 12; g.textAlign = "center"; g.fillStyle = `rgba(255,255,255,${v})`; g.shadowColor = "#000"; g.shadowBlur = 14; x = clamp(x, w, W - w); for (let k = 0; k < 3; k++) g.fillText(text, x, y); g.shadowBlur = 0; };
  const thread = (x, y0, y1, v) => { g.fillStyle = `rgba(0,0,0,${.45 * v})`; g.fillRect(x - 1.6, y0, 3.2, y1 - y0); g.fillStyle = `rgba(255,255,255,${.72 * v})`; g.fillRect(x - .6, y0, 1.2, y1 - y0); };
  const frame = (t, dt) => {
    if (tiles < TILES) { shape(pace = dt > .028 ? 1 : Math.min(3, pace + 1)); if (tiles < TILES) return; }
    T += (read(box) - T) * (1 - Math.exp(-dt * 6)); const phone = W < 700; if (born < 0) born = t;
    { const S = TAKES[tall]; let i = 0; while (i < S.length - 2 && T > S[i + 1][0]) i++; const k = ease(span(T, S[i][0], S[i + 1][0])), v = S[i].map((x, j) => mix(x, S[i + 1][j], k)); cam.x = v[1] + .035 * Math.sin(t * .31) + .012 * Math.sin(t * .83); cam.y = v[2] + .020 * Math.sin(t * .43 + 1); cam.z = v[3] + .05 * Math.sin(t * .17); cam.yaw = v[4] + .004 * Math.sin(t * .37); cam.hor = v[5]; cam.foc = v[6]; cam.sharp = v[7]; cam.soft = v[8]; }
    // the wind: a breeze, and one long gust that stands the feathers up
    gusty += ((T > RISE[0] - .015 && T < RISE[1] - .02 ? 1 : 0) - gusty) * (1 - Math.exp(-dt * (T < .3 ? 5 : 1.6))); gust += dt * (1 + 1.6 * gusty);
    const wind = (x, z) => { const u = x * .34 - z * .12 - gust * .95, a = Math.sin(u) * .5 + .5, b = Math.sin(u * .43 + z * .3 + 1.7) * .5 + .5; return Math.min(1.5, a * a * b * (.8 + .5 * gusty) + .45 * gusty); };

    // ---- the attacker. Before anyone scrolls he comes down the dune every few seconds, pulls at one of the three, and goes back up.
    // Later he comes once, from the dark on the right, for the first in the row. He always leaves by himself, before anything is closed
    const loop = (t - born) / LOOP, round = Math.floor(loop), u = (loop - round) * LOOP, who = (tall ? [1, 0, 1] : [1, 0, 2])[round % 3], open = T < .135, raid = T > .525 && T < .712, jerk = (v, every) => { const q = (v / every) % 1; return q < .30 ? ease(q / .30) : 1 - .55 * ease((q - .30) / .70); };
    here += ((open ? 1 : 0) - here) * (1 - Math.exp(-dt * (open ? 2.5 : 4))); fear += ((open || raid ? 1 : 0) - fear) * (1 - Math.exp(-dt * (raid || open ? 5 : 4))); gap = fear > .05 && (T < .75) ? 0 : gap + dt;
    const pull = [0, 0, 0]; let close = 0, threat = 0;
    if (T < .4) { const came = ease(span(u, 0, .95)) * (1 - ease(span(u, 2.55, 3.75))) * here, grab = span(u, .85, 1.0) * (1 - span(u, 2.42, 2.55)) * here, f = F[who], tip = 1.05 * f.tug, reach = f.lie * .92; if (grab > 0) pull[who] = grab * jerk(u - .85, .78);
      const wait = [WAITS[tall][0] + .5 * Math.sin(t * .7), WAITS[tall][1] + .4 * Math.sin(t * .53)], end = [f.x + Math.sin(f.a) * reach * Math.cos(tip), f.z + Math.cos(f.a) * reach * Math.cos(tip) - .06], mid = [mix(wait[0], end[0], .62), mix(wait[1], end[1], .58)], c = came, q = [0, 1].map((k) => (1 - c) * (1 - c) * wait[k] + 2 * c * (1 - c) * mid[k] + c * c * end[k]);
      him = above(q[0], q[1], mix(.75, .16 + reach * Math.sin(tip), c * c) + .05 * Math.sin(t * 2.7) * (1 - grab)); close = c; }
    else if (T > .5) { const [hx, hz] = HOLE[0], go = ease(span(T, .530, .592)) * (1 - ease(span(T, .674, .706))), end = [hx + .36, hz - .40], from = tall ? [2.5, 8.6] : [6.6, 9.4], mid = tall ? [1.9, 4.2] : [4.6, 4.2], q = [0, 1].map((k) => (1 - go) * (1 - go) * from[k] + 2 * go * (1 - go) * mid[k] + go * go * end[k]), grab = span(go, .97, 1), j = grab * jerk(t, 1.15); if (raid) pull[0] = j;
      him = above(q[0] - .17 * j, q[1] + .14 * j, mix(.8, .52, go) - .20 * j + .04 * Math.sin(t * 2.7)); close = go; threat = raid ? go : 0; }
    F.slice(0, 3).forEach((f, i) => { f.pull += ((pull[i] * (T < .4 ? 1 : .42) - f.tug) * 95 - f.pull * 8.5) * dt; f.tug += f.pull * dt; });

    // ---- your team: what is closed, along the scroll, but never while he is about: then it waits, and catches up after
    const safe = ease(span(gap, .55, 1.0)); if (T < .70) cap = .74; else if (gap > .55) { const j = FIX.findIndex((a) => cap < a), there = j < 0 || me && mine > .15 && Math.hypot(me[0] - HOLE[j][0], me[2] - HOLE[j][1]) < .85; cap = Math.min(there ? 1 : FIX[j] - .001, cap + dt * .21); } const U = Math.min(T, cap);
    const roll = FIX.map((a) => ease(span(U, a, a + .018))), shut = FIX.map((a) => span(U, a + .015, a + .026)), done = FIX.map((a) => span(U, a + .018, a + .036)), left = FIX.map((a) => span(U, a + .038, a + .080));
    const L = new Float32Array(12), C = new Float32Array(9), low = 1 - .45 * threat * fear * (1 + .12 * Math.sin(t * 11) * Math.sin(t * 6.1)) - .12 * gusty * (.6 + .4 * Math.sin(t * 15) * Math.sin(t * 8.3)), flick = 1 + .045 * Math.sin(t * 9.1) * Math.sin(t * 5.3) + .03 * Math.sin(t * 13.7), base = [LAMP[0], land(...LAMP) + .005, LAMP[1]];
    const light = (i, p, c, k) => { if (k <= .003) return; L.set([...p, k], i * 4); C.set(c.map((x) => x * k), i * 3); };
    light(0, [base[0] + .010 * Math.sin(t * 5.1) + .02 * gusty, base[1] + FLAME - .10, base[2]], [1.52, .83, .36], 2.9 * flick * low); if (him && dt > 0) { trail.unshift(him); trail.length = Math.min(trail.length, TRAIL * 2 + 1); } if (him) light(1, him, [1.6, .085, .055], (T < .4 ? mix(1.0, 1.7, close) : 1.25) * fear * (.93 + .07 * Math.sin(t * 7) * Math.sin(t * 4.1)));

    // ---- our light. It reads from place to place, well away from him, and moves only when he has been gone a while. After the gust it
    // goes along the row, past the three, so that they stay red. It stands by while each burrow is closed, and it ends, small, at the
    // foot of the next one, which is still open and must not look teal
    { let to, want, rate = 4; if (T < RISE[0] + .06) { const P = READ[tall], k = ease(span(u, 4.45, 6.0)); to = blend(P[round % 3], P[(round + 1) % 3], k); to = above(to[0], to[1], .60 + .05 * Math.sin(t * 1.7)); want = mix(.75, 1.25, Math.sin(k * Math.PI)); }
      else if (T < .505) { let i = 6; while (i < N - 1 && ready[i + 1] < T - .012) i++; const q = way.at(slot[i]); to = above(q[0] + .25, q[1] - .55, .95); want = 1.2; rate = 2.6; }
      else if (T < .715) { to = me || [0, 0, 0]; want = 0; if (mine < .03) to = me = above(tall ? -.5 : -.6, 3.3, .6); }
      else { const j = FIX.reduce((n, a) => n + (U > a + .040 ? 1 : 0), 0), q = j < 3 ? HOLE[j] : way.at(slot[3]); to = j < 3 ? above(q[0] + (tall ? .30 : .42), q[1] - .44, .40 + .04 * Math.sin(t * 1.9)) : above(q[0] + (tall ? .24 : .40) + .05 * Math.sin(t * .9), q[1] - .40, .20 + .03 * Math.sin(t * 1.9)); want = j < 3 ? .5 : .055; rate = j < 3 ? 4.5 : 2.5; }
      if (T > .15 && safe < 1 && me) { to = me; if (T > .5) want = 0; } me = me ? blend(me, to, 1 - Math.exp(-dt * rate)) : to; mine += (want - mine) * (1 - Math.exp(-dt * 3)); light(2, me, [.04, .86, 1.02], mine * (.95 + .05 * Math.sin(t * 5))); }

    // ---- the burrows and the stones
    const hole = new Float32Array(9), glow = new Float32Array(6); HOLE.forEach(([x, z], i) => { hole.set([x, z, land(x, z)], i * 3); glow.set([(1 - span(roll[i], .55, .95)) * (.80 + .9 * Math.min(1, Math.abs(F[i].tug) * (T < .4 ? 1.1 : 2.4)) + .06 * Math.sin(t * 2.3 + i * 2)), shut[i] * (.95 + .6 * bell(U, FIX[i] + .015, FIX[i] + .050, .012) + .05 * Math.sin(t * 1.3 + i))], i * 2);
      const k = 1 - roll[i], up = [x + .20 * k + .02, z + .74 * k - .035]; stones.set([up[0], land(...up) + mix(.095, .175, k) + .10 * Math.sin(Math.PI * Math.min(1, roll[i] * 1.0)) * .6, up[1], .300 - .012 * i, Math.PI + .27, -.9 * k * 2.6, i * 2.1 + .4, .35 + .25 * i], i * 8); });
    rocks.forEach(([x, z, size, a, b, tone], i) => stones.set([x, land(x, z) + size * .28, z, size, a, b, a * 1.7, tone], (i + 3) * 8)); gl.bindBuffer(gl.ARRAY_BUFFER, bStone); gl.bufferSubData(gl.ARRAY_BUFFER, 0, stones);

    // ---- the feathers
    const list = F.map((f, i) => {
      const red = i < 3, to = span(T, f.from, f.from + .05), was = f.k; f.k += (to - f.k) * (1 - Math.exp(-dt * 11)); const k = clamp(f.k); if (k < .97 && to > 0) f.since = 0; else f.since += dt;
      const blow = wind(f.x, f.z), k1 = ease(k), a1 = ease(span(k, 0, .36)), a2 = ease(span(k, .52, .94));
      // lying: it rests on the slope, and the wind gets under its tip. One of the three can be pulled at
      const jig = Math.sin(t * 7.3 + f.ph) * .5 + Math.sin(t * 11.9 + f.ph * 2) * .3, a = f.a + blow * .10 * Math.sin(f.ph * 3) * (red ? .3 : 1) + blow * .02 * jig, n0 = slope(f.x, f.z), tug = red ? f.tug : 0; let d0 = [Math.sin(a), 0, Math.cos(a)]; d0 = norm(d0.map((v, j) => v - n0[j] * dot3(d0, n0))); let f0_ = norm(n0.map((v, j) => v + cross(n0, d0)[j] * (f.roll + blow * .16 * (f.roll > 0 ? 1 : -1)) + (j === 2 ? -.34 - .5 * Math.max(0, tug) : 0))); const b0 = f.b + (f.face > 0 ? blow * (.42 + .13 * jig) * (red ? .5 : f.z < 4.6 ? .4 : 1) : -blow * .15) - .35 * tug * (1 - k), arch = (f.face > 0 ? 0 : -f.b * .5) + 1.05 * tug; d0 = norm(d0.map((v, j) => v * Math.cos(arch) + n0[j] * Math.sin(arch))); f0_ = norm(f0_.map((v, j) => v - d0[j] * dot3(f0_, d0)));
      const p0 = [f.x + blow * .05 * Math.cos(f.ph), 0, f.z]; p0[1] = land(p0[0], p0[2]) + .035 + .05 * Math.max(0, tug);
      // standing: its place in the row. It lands leaning with the wind, swings, and settles
      const [sx, sz] = way.at(slot[i]), eyeward = Math.atan2(cam.x - sx, cam.z - sz), sway = wind(sx, sz), swing = f.since < 5 ? Math.exp(-f.since * 1.9) * Math.cos(f.since * 8.5) * .40 : 0, lean = .075 * sway * (1 + 1.3 * gusty) + swing + (red ? .55 * tug : 0);
      const yw = eyeward + f.yaw * .55, d1 = norm([f.lean + lean * WIND[0] + .012 * Math.sin(t * 1.3 + f.ph), 1, f.tilt * .6 + lean * WIND[1] - (red ? .35 * tug : 0)]), f1a = [Math.sin(yw), 0, Math.cos(yw)], f1 = norm(f1a.map((v, j) => v - d1[j] * dot3(f1a, d1))), p1 = [sx, land(sx, sz) - .10, sz + (red ? .10 : 0)], b1 = .10 + .26 * f.seed + sway * .20 + swing * .5 + .02 * Math.sin(t * 2.3 + f.ph);
      // between the two the gust carries it, quill first, tip streaming down the wind
      const gone = red ? left[i] : 0, dist = Math.hypot(p1[0] - p0[0], p1[2] - p0[2]), p = blend(p0, p1, k1), da = norm([WIND[0] * .9 + .28 * Math.sin(f.ph + k * 8), .46 + .34 * Math.sin(f.ph * 2 + k * 10), WIND[1] * .9 + .28 * Math.cos(f.ph + k * 7)]), fa = norm([.35 * Math.sin(f.ph + k * 9), .55, -.8]); p[1] = Math.max(p[1], land(p[0], p[2]) + .02 - .12 * span(k, .8, 1)) + Math.sin(Math.PI * Math.pow(k, .85)) * (red ? .12 : .34 + .10 * Math.min(dist, 3) + .34 * f.seed);
      let d = norm(blend(blend(d0, da, a1), d1, a2)), fc = norm(blend(blend(f0_, fa, a1), f1, a2)), bd = mix(b0, b1, k1) + .25 * Math.sin(Math.PI * k), tw = mix(.12 * jig * blow, .10 * (f.seed - .5) + .06 * sway, k1) + .5 * Math.sin(Math.PI * k) * Math.sin(f.ph + k * 6), size = mix(f.lie, f.len, k1);
      if (gone > 0) { const q = gone, fly = ease(span(q, .06, 1)), sp = q * 5.2; p[1] += .45 * ease(span(q, 0, .22)) + fly * (phone ? 2.3 : 1.7); p[0] += fly * (phone ? 1.5 : 4.4); p[2] -= fly * 1.3; d = norm([d[0] + (.7 + Math.sin(sp) * .8) * fly, d[1] - fly * .8, d[2] + Math.cos(sp * .8) * .6 * fly]); fc = norm([fc[0] + Math.cos(sp) * fly, fc[1] + fly * .5, fc[2]]); bd += fly * .5; }
      const dd = dot3(fc, d); fc = norm(fc.map((v, j) => v - d[j] * dd));
      const hot = red ? .82 + .95 * clamp(Math.abs(tug) * (T < .4 ? 1.1 : 2.4)) : 0, m = [p[0] + d[0] * size * .5, p[1] + d[1] * size * .5, p[2] + d[2] * size * .5]; f.p = p; f.d = d; f.size = size;
      return { far: see(m)[2], v: [...p, gone >= 1 ? 0 : size, ...d, bd, ...fc, tw, f.kind, blow * (1 - k) * .05 * (f.face > 0 ? 1 : 0), hot, red ? done[i] : 0, f.wide, f.seed, 1, k] }; });
    list.sort((a, b) => b.far - a.far).forEach((q, i) => data.set(q.v, i * 20)); gl.bindBuffer(gl.ARRAY_BUFFER, bFeather); gl.bufferSubData(gl.ARRAY_BUFFER, 0, data);

    // ---- what stands in each light's way. The first few pictures stop early, so that no frame has to start every program
    if (warm < 9) { warm++; g.setTransform(D, 0, 0, D, 0, 0); say(TOP[warm % 4], W / 2, H / 2, .01); thread(W / 2, H / 2, H / 2 + 60, .01); } const enough = (n) => warm < n;
    gl.disable(gl.BLEND); gl.enable(gl.DEPTH_TEST); gl.depthMask(true); gl.depthFunc(gl.LEQUAL); gl.bindVertexArray(vFeather); const count = strip[1].length, draw = () => gl.drawElementsInstanced(gl.TRIANGLES, count, gl.UNSIGNED_INT, 0, N);
    pAround.use(); feed(pAround, { A0: atlas[0] }); around.forEach((s, i) => { if (L[i * 4 + 3] <= 0) return; onto(s); gl.clearColor(300, 0, 0, 0); gl.clear(gl.COLOR_BUFFER_BIT | gl.DEPTH_BUFFER_BIT); gl.uniform3f(pAround.u("from"), L[i * 4], L[i * 4 + 1], L[i * 4 + 2]); for (const k of [0, 1]) { gl.uniform1f(pAround.u("side"), k); draw(); } });
    const strew = () => gl.drawElementsInstanced(gl.TRIANGLES, pebble[1].length, gl.UNSIGNED_INT, 0, STONES); pAround2.use(); gl.bindVertexArray(vStone); around.forEach((s, i) => { if (L[i * 4 + 3] <= 0) return; onto(s); gl.uniform3f(pAround2.u("from"), L[i * 4], L[i * 4 + 1], L[i * 4 + 2]); for (const k of [0, 1]) { gl.uniform1f(pAround2.u("side"), k); strew(); } }); gl.bindVertexArray(vFeather);
    pMoon.use(); feed(pMoon, { A0: atlas[0] }); onto(moonmap); gl.clearColor(-9, 0, 0, 0); gl.clear(gl.COLOR_BUFFER_BIT | gl.DEPTH_BUFFER_BIT); draw(); pMoon2.use(); gl.bindVertexArray(vStone); strew(); if (enough(2)) return;

    // ---- the picture
    const film = G.film; onto(film); gl.clearColor(0, 0, 0, 0); gl.clear(gl.COLOR_BUFFER_BIT | gl.DEPTH_BUFFER_BIT); const night = 1.0;
    const set = (p, more) => { p.use(); gl.uniform4f(p.u("eye"), cam.x, cam.y, cam.z, as); gl.uniform4f(p.u("lens"), cam.foc, cam.hor, cam.sharp, cam.soft); gl.uniform2f(p.u("yaw"), Math.sin(cam.yaw), Math.cos(cam.yaw)); gl.uniform4fv(p.u("L"), L); gl.uniform3fv(p.u("C"), C); gl.uniform1f(p.u("night"), night); gl.uniform1f(p.u("t"), t % 900); if (p === pSand || p === pStone || p === pFeather) { gl.uniform3fv(p.u("H"), hole); gl.uniform2fv(p.u("HC"), glow); } feed(p, { S0: around[0].x, S1: around[1].x, S2: around[2].x, SM: moonmap.x, ...more }); };
    set(pSand, { M: sand.x, K: grain.x }); gl.uniform1f(pSand.u("fov"), Math.min(2.4, 2 * Math.atan(as * .5 / cam.foc) + .5)); gl.bindVertexArray(vGround); gl.uniform1f(pSand.u("w_"), gust % 900); gl.uniform1f(pSand.u("gust"), gusty); gl.drawElements(gl.TRIANGLES, ground[1].length, gl.UNSIGNED_INT, 0); if (enough(3)) return; set(pStone, {}); gl.bindVertexArray(vStone); strew();
    set(pSky, { B: hills.x }); gl.uniform1f(pSky.u("wheel"), 0); gl.depthMask(false); screen.sky(); gl.depthMask(true); if (enough(4)) return;
    gl.enable(gl.BLEND); gl.blendFunc(gl.ONE, gl.ONE_MINUS_SRC_ALPHA); gl.enable(gl.CULL_FACE); gl.cullFace(gl.FRONT); set(pBox, {}); gl.uniform3f(pBox.u("base"), ...base); gl.uniform1f(pBox.u("burn"), 1); gl.uniform1f(pBox.u("gust"), gusty); gl.bindVertexArray(vBox); for (const k of [1, 0]) { gl.uniform1f(pBox.u("solid"), k); gl.depthMask(!!k); gl.drawArrays(gl.TRIANGLES, 0, 36); } gl.depthMask(true); gl.disable(gl.CULL_FACE); if (enough(5)) return;
    set(pFeather, { A0: atlas[0], A1: atlas[1] }); gl.bindVertexArray(vFeather); draw(); if (enough(6)) return;
    // the two lights that move, and dust that drifts through all three
    { let n = 0; const dotAt = (p, r, c, bias) => { dots.set([...p, r, ...c, bias], n++ * 8); }; if (him && fear > .01) dotAt(him, .17, [17 * fear, 1.9 * fear, 1.1 * fear], .002); if (him && fear > .01) for (let i = 2; i < trail.length; i += 2) { const k = fear * Math.pow(1 - i / (TRAIL * 2 + 2), 1.6) * Math.min(1, 6 * Math.hypot(...trail[i].map((v, j) => v - him[j]))); if (k > .01) dotAt(trail[i], .085 * (1 - .5 * i / (TRAIL * 2)), [5.0 * k, .42 * k, .26 * k], .002); } if (mine > .01) { const k = Math.min(1, mine * mix(1.4, 14, span(U, .90, .95))); dotAt(me, .14, [3.4 * k, 13 * k, 11 * k], .002); }
      for (let i = 0; i < DUST; i++) { const r = (k) => { const v = Math.sin(i * 127.1 + k * 311.7) * 43758.5453; return v - Math.floor(v); }, z = 1.4 + 8.5 * r(1), x = ((r(2) * 9 + gust * (.22 + .3 * r(3)) * 1.4) % 9 - 4.5) * (.35 + z * .11) + .4, y = land(x, z) + .08 + 1.5 * r(4) * r(5) + .12 * Math.sin(t * (.5 + r(6)) + i), c = [0, 0, 0]; for (let j = 0; j < 3; j++) { if (L[j * 4 + 3] <= 0) continue; const q = (L[j * 4] - x) ** 2 + (L[j * 4 + 1] - y) ** 2 + (L[j * 4 + 2] - z) ** 2, k = .30 / (.25 + q); for (let m = 0; m < 3; m++) c[m] += C[j * 3 + m] * k; } dotAt([x, y, z], .016 + .012 * r(7), c.map((v) => v * (1.6 + 2 * gusty)), 0); }
      gl.bindBuffer(gl.ARRAY_BUFFER, bSpark); gl.bufferSubData(gl.ARRAY_BUFFER, 0, dots); set(pSpark, {}); gl.blendFunc(gl.ONE, gl.ONE); gl.depthMask(false); gl.bindVertexArray(vSpark); gl.drawArraysInstanced(gl.TRIANGLES, 0, 6, n); gl.depthMask(true); }
    gl.disable(gl.BLEND); gl.disable(gl.DEPTH_TEST); if (enough(7)) return;
    // the lens, the glow and the film
    pHalf.use(); onto(G.half); feed(pHalf, { I: film.x, Z: film.z }); gl.uniform4f(pHalf.u("lens"), cam.foc, cam.hor, cam.sharp, cam.soft); gl.uniform2f(pHalf.u("px"), 1 / film.w, 1 / film.h); screen.half();
    for (const [p, from, to, draw_] of [[pLens, G.half, G.disk, "lens"], [pFill, G.disk, G.lens, "fill"]]) { p.use(); onto(to); feed(p, { I: from.x }); gl.uniform2f(p.u("px"), 1 / from.w, 1 / from.h); gl.uniform1f(p.u("wide"), from.h * .030); screen[draw_](); }
    if (enough(8)) return; pSoft.use(); const soften = (from, to, dx, dy, cut) => { onto(to); feed(pSoft, { I: from.x }); gl.uniform2f(pSoft.u("d"), dx, dy); gl.uniform1f(pSoft.u("cut_"), cut); screen.soft(); };
    soften(G.lens, G.n2, 1 / G.half.w, 1 / G.half.h, 1); soften(G.n2, G.n1, 1 / G.n1.w, 0, 0); soften(G.n1, G.n2, 0, 1 / G.n1.h, 0); soften(G.n2, G.n3, 1 / G.n3.w, 0, 0); soften(G.n3, G.n4, 0, 1 / G.n3.h, 0);
    pFilm.use(); onto(null); feed(pFilm, { I: film.x, D: G.lens.x, N1: G.n2.x, N2: G.n4.x }); gl.uniform2f(pFilm.u("px"), 1 / film.w, 1 / film.h); gl.uniform1f(pFilm.u("t"), t % 900); screen.film(); canvas.style.visibility = "";

    // ---- names
    g.setTransform(D, 0, 0, D, 0, 0); g.clearRect(0, 0, W, H);
    // a name stands in the dark sky above the dune, with a thin line down to its feather; Closed stands on the sand in front of its stone
    const crown = (f) => see([f.p[0] + f.d[0] * f.size, f.p[1] + f.d[1] * f.size * .95, f.p[2] + f.d[2] * f.size]), crest = (sx) => Math.min(...[22, 24, 26, 27, 28, 29, 30, 31].map((z) => { const q = z - cam.z, x = cam.x + (sx / W - .5) * as * q / cam.foc; return see([x, land(x, z) + .95, z])[1]; }));
    const call = (text, f, v) => { if (v <= 0) return; const [x, y] = crown(f), top = Math.min(crest(x), y - 26) - (phone ? 10 : 14); say(text, x, top, v); thread(x, top + 8, y - 7, v); };
    F.slice(0, 4).forEach((f, i) => { const from = i ? FIX[i - 1] + .046 : .508; call(TOP[i], f, i > 2 ? span(U, .934, .950) : Math.min(span(i ? U : T, from, from + .012), 1 - span(U, FIX[i] + .010, FIX[i] + .020))); });
    HOLE.forEach(([x, z], i) => { const [sx, sy] = see([x, land(x, z - .42), z - .42]); say("Closed", sx, sy + (phone ? 17 : 24), shut[i]); });
    const n = left.reduce((k, x) => k - (x > .3 ? 1 : 0), N), key = `${n}|${T > .09}|${T > .24}`; if (key !== told) { told = key; figure.textContent = n; marksN[0].textContent = n - (N - TIERS[0][0]); box.classList.toggle("counting", T > .09); box.classList.toggle("ranked", T > .24); }
    const tier = T > .5 && T < .76 ? -2 : T > .5 ? 0 : tierAt.findIndex((a) => T < a + .01); marks.forEach((m, k) => { m.classList.toggle("on", k === (tier === -1 ? 3 : tier) && T > RISE[0] + .03); m.classList.toggle("done", T > tierAt[k] + .01); });
    const now = T < .045 ? 0 : T < .195 ? 1 : T < .505 ? 2 : T < .712 ? 3 : 4; if (now !== shown) { shown = now; beats.forEach((b, i) => b.classList.toggle("on", i === now)); }
  };
  canvas.style.visibility = "hidden";
  return { size(w, h, dpr) { W = w; H = h; D = dpr; as = w / h; over.width = canvas.width; over.height = canvas.height; const now = as < 1.1 ? 1 : 0; if (now !== tall) { tall = now; plan(); } build(); }, frame };
});

})();
