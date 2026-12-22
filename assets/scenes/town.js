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

// What it checks: a small town at night, which is the customer's company. Every door and window is one of the 38 places it
// checks. Teal is our light going through the streets, warm is a place that was checked and is shut, red is one left open,
// or the attacker. Like How it works, the shape of the town is worked out once, in tiles, and every frame only lights it.
// Each point also remembers the four windows that light it most (their shadows are already in that), so 38 windows cost
// four lookups. The two lanterns that move get true shadows from the houses, which are plain boxes to them.

// houses: middle x and z, turn, half width, half depth, height, kind (0 wall, 1 house, 2 house with roof beams, 3 tower, 4 upper floor)
const HOUSES = [
  [24.6, 46.9, -.24, 4.2, 3.2, 3.7, 2], [14.6, 46.1, -.05, 4.4, 3.0, 3.5, 2], [4.5, 46.5, .09, 4.4, 3.2, 3.6, 1],
  [-10.8, 46.1, -.10, 4.0, 2.9, 3.3, 2], [-21.0, 46.7, .20, 4.4, 3.2, 3.7, 1],
  [-22.6, 58.0, .24, 4.2, 3.0, 3.6, 2], [-12.6, 57.4, .05, 4.0, 3.0, 3.4, 1], [2.6, 57.9, -.12, 4.4, 3.0, 3.7, 2], [13.0, 57.5, .12, 4.1, 2.9, 3.3, 1],
  [23.6, 69.4, -.24, 4.2, 3.0, 3.6, 2], [12.4, 69.0, .08, 4.4, 3.1, 3.7, 1], [-.6, 69.4, -.12, 4.2, 3.0, 3.4, 2], [-13.4, 69.6, .17, 4.5, 3.1, 3.7, 1],
  [-17.0, 80.8, .18, 4.4, 3.1, 3.6, 2], [-5.0, 80.6, -.10, 4.2, 3.1, 3.4, 1], [14.6, 80.0, .0, 2.0, 2.0, 11.6, 3],
  // upper floors
  [25.7, 47.6, -.24, 2.6, 2.1, 6.4, 4], [3.0, 47.2, .09, 2.6, 2.1, 6.3, 4], [13.6, 69.9, .08, 2.7, 2.1, 6.4, 4],
  // no way in: stores, a barn and the hall beside the tower
  [24.2, 58.4, -.2, 3.4, 2.6, 2.8, 1], [8.0, 82.4, .0, 4.8, 3.2, 5.4, 2], [-26.0, 70.0, .2, 3.0, 2.6, 2.6, 1], [-16.0, 48.0, .05, 1.6, 2.0, 2.2, 1], [19.6, 47.6, -.1, 1.2, 2.0, 2.3, 1], [-17.6, 58.6, .05, 1.6, 2.0, 2.3, 1], [27.6, 80.6, -.2, 3.6, 2.8, 3.2, 1],
  // the town wall and its gate
  [-19.7, 34.4, .012, 13.0, .40, 1.35, 0], [16.6, 34.4, -.008, 16.0, .40, 1.35, 0], [-6.2, 34.4, 0, .62, .62, 2.7, 0], [.2, 34.4, 0, .62, .62, 2.7, 0]
];
// things that stand about: x, z, turn, half width, half depth, height, kind (7 oven, 8 jars, 9 ladder, 10 well, 11 tree, 12 chimney)
const THINGS = [
  [-5.3, 45.4, 0, .85, .85, 1.35, 7], [20.4, 53.8, 0, .8, .8, 1.25, 7], [-7.4, 66.0, 0, .85, .85, 1.3, 7],
  [9.3, 43.0, .4, .5, .4, .7, 8], [-14.6, 43.1, 1.1, .5, .4, .65, 8], [-8.2, 54.4, .2, .5, .4, .7, 8], [28.0, 43.4, 2., .5, .4, .7, 8],
  [-7.6, 43.0, -.05, .30, .75, 3.9, 9], [16.0, 54.4, .06, .30, .7, 3.7, 9],
  [-3.6, 52.2, 0, .95, .95, 2.3, 10], [-8.6, 74.4, 0, 1.9, 1.9, 5.0, 11], [30.4, 50.6, 0, 1.8, 1.8, 4.8, 11], [-29.4, 63.6, 0, 1.9, 1.9, 5.0, 11],
  [-22.8, 47.6, .20, .32, .32, 4.7, 12], [11.6, 58.4, .12, .30, .30, 4.3, 12], [-15.0, 81.8, .18, .32, .32, 4.6, 12]
];
const SMOKE = [13, 14, 15];
// the 38: house, side (0 front, 1 left, 2 right), along the wall, height of the middle, half width, half height, kind (0 window, 1 door, 2 arch), area
// areas are the demo's Coverage page, grouped as on the home page; Secure Score's two sit with accounts, Purview with email and files
const OPEN = [
  [0, 0, -2.7, 1.65, .48, .60, 0, 0], [0, 0, -.2, 1.12, .60, 1.12, 1, 0], [0, 0, 2.4, 1.65, .48, .60, 0, 0], [16, 0, -.2, 5.05, .52, .60, 0, 0],
  [1, 0, 2.7, 1.62, .48, .60, 0, 0], [1, 0, .2, 1.20, .72, 1.20, 1, 0], [1, 0, -2.7, 1.62, .48, .60, 0, 0],
  [2, 0, 2.9, 1.62, .48, .60, 0, 0], [2, 0, .7, 1.12, .60, 1.12, 1, 0], [2, 0, -2.5, 1.62, .62, .56, 0, 0], [17, 0, .1, 5.00, .52, .60, 0, 0],
  [3, 0, 1.6, 1.12, .60, 1.12, 1, 1], [3, 0, -1.7, 1.55, .62, .56, 0, 1], [4, 0, 2.0, 1.65, .55, .62, 0, 1], [4, 0, -1.4, 1.12, .60, 1.12, 1, 1],
  [5, 0, -1.9, 1.12, .60, 1.12, 1, 2], [5, 0, 1.6, 1.62, .50, .60, 0, 2], [6, 0, -1.7, 1.58, .62, .56, 0, 2], [6, 0, 1.4, 1.12, .60, 1.12, 1, 2],
  [7, 0, -2.4, 1.65, .50, .60, 0, 2], [7, 0, 1.8, 1.12, .60, 1.12, 1, 2], [8, 0, -1.7, 1.55, .50, .60, 0, 2], [8, 0, 1.8, 1.55, .55, .62, 0, 2],
  [9, 0, 1.6, 1.12, .60, 1.12, 1, 3], [9, 0, -1.8, 1.62, .55, .60, 0, 3], [10, 0, 2.7, 1.12, .60, 1.12, 1, 3], [18, 0, .1, 5.05, .55, .60, 0, 3], [10, 0, -1.8, 1.66, .62, .58, 0, 3],
  [11, 0, 1.8, 1.55, .55, .60, 0, 3], [11, 0, -1.5, 1.12, .64, 1.12, 1, 3], [12, 0, 2.0, 1.66, .55, .60, 0, 3], [12, 0, -1.8, 1.66, .62, .58, 0, 3],
  [13, 0, -2.8, 1.60, .50, .60, 0, 4], [13, 0, -.2, 1.12, .60, 1.12, 1, 4], [13, 0, 2.6, 1.60, .55, .60, 0, 4], [14, 0, -1.8, 1.55, .55, .60, 0, 4], [14, 0, 1.8, 1.55, .55, .60, 0, 4],
  [15, 0, 0, 9.3, .82, 1.20, 2, 5]
].sort((a, b) => a[0] - b[0]);
const N = OPEN.length, is = (h, x) => OPEN.findIndex((o) => o[0] === h && Math.abs(o[2] - x) < .05);
const TARGET = is(1, .2);
// left open, with what it is; the first one is the door the attacker finds
const LEFT = [[TARGET, "Admin without MFA"], [is(4, 2), "Old VPN software"], [is(8, 1.8), "Mail sent outside"], [is(11, -1.5), "Public storage"]];
const CACTI = [[-15.6, 27.6, 4.4, 1], [18.8, 28.6, 3.4, -1], [-37.5, 52, 4.2, 1], [35.5, 71, 3.6, -1]];
// our way through the streets, and the attacker's
const ROUND = [[30, 42], [22, 40.8], [12, 40.4], [2, 40.6], [-9, 40.5], [-20, 40.9], [-27.6, 43], [-28.6, 48.5], [-25, 52.4], [-14, 52.4], [-2, 52.6], [9, 52.4], [19, 52.6], [28.4, 53.6], [29.4, 60], [25, 64.4], [14, 64.2], [2, 64.3], [-11, 64.4], [-19.5, 66], [-20.6, 73], [-15, 76], [-3, 75.8], [8, 75.2], [14.6, 75.4]];
const slope = (x, k) => .5 * (x + Math.sqrt(x * x + k)), ramp = (x, z) => (.205 * (slope(z - 42, 40) - slope(z - 92, 40)) - .11 * (slope(z - 112, 200) - slope(z - 190, 200))) * Math.exp(-(x * x) / 9000);
const swell = (x, z) => { const a = Math.hypot(Math.max(0, Math.abs(x) - 30), Math.max(0, Math.abs(z - 62) - 23)), k = ease(clamp(a / 14)); return k * (.34 * Math.sin(x * .17 + z * .10 + .6) + .24 * Math.sin(z * .36 - x * .09 + 2.)); }, ground = (x, z) => ramp(x, z) + swell(x, z);
// a smooth line through points
const along = (pts) => { const out = []; for (let i = 0; i < pts.length - 1; i++) { const p = [pts[Math.max(0, i - 1)], pts[i], pts[i + 1], pts[Math.min(pts.length - 1, i + 2)]]; for (let j = 0; j < 12; j++) { const t = j / 12, t2 = t * t, t3 = t2 * t; out.push([0, 1].map((k) => .5 * (2 * p[1][k] + (p[2][k] - p[0][k]) * t + (2 * p[0][k] - 5 * p[1][k] + 4 * p[2][k] - p[3][k]) * t2 + (3 * p[1][k] - p[0][k] - 3 * p[2][k] + p[3][k]) * t3))); } } out.push(pts[pts.length - 1]);
  const len = [0]; for (let i = 1; i < out.length; i++) len.push(len[i - 1] + Math.hypot(out[i][0] - out[i - 1][0], out[i][1] - out[i - 1][1])); const all = len[len.length - 1];
  return { all, pts: out, at: (k) => { const s = clamp(k) * all; let i = 1; while (i < len.length - 1 && len[i] < s) i++; const f = (s - len[i - 1]) / (len[i] - len[i - 1] || 1); return [mix(out[i - 1][0], out[i][0], f), mix(out[i - 1][1], out[i][1], f)]; }, near: (x, z) => { let b = 0, d = 1e9; out.forEach((q, i) => { const e = Math.hypot(q[0] - x, q[1] - z); if (e < d) { d = e; b = i; } }); return len[b] / all; } }; };

scene("town", async (canvas, box) => {
  const over = document.createElement("canvas"); canvas.after(over); over.className = "scene-canvas"; over.setAttribute("aria-hidden", "true"); const g = over.getContext("2d"), gl = gl2(canvas);
  if (!gl.getExtension("EXT_color_buffer_float") && !gl.getExtension("EXT_color_buffer_half_float")) throw new Error("no float targets");
  const cacti = CACTI.map(([x, z, h, f]) => [x, z, 0, .3 * h / 4, .3 * h / 4, h, 6]), ALL = [...HOUSES, ...cacti, ...THINGS], NB = ALL.length, NS = HOUSES.length + cacti.length;
  const BA = new Float32Array(NB * 4), BB = new Float32Array(NB * 4), BC = new Float32Array(NB * 4), OA = new Float32Array(N * 4), OB = new Float32Array(N * 4), OP = new Float32Array(N * 4), ON = new Float32Array(N * 4);
  ALL.forEach(([x, z, a, hx, hz, h, kind], i) => { const first = OPEN.findIndex((o) => o[0] === i), n = OPEN.filter((o) => o[0] === i).length, base = kind > 5 ? ramp(x, z) - .04 : ramp(x, z - (hz > 3.5 ? 4 : hz)); BA.set([x, z, Math.cos(a), Math.sin(a)], i * 4); BB.set([hx, hz, base, h], i * 4); BC.set([kind, Math.max(0, first), n, (i * .618) % 1], i * 4); });
  // upper floors stand on the ground of the house below them
  const at0 = NS; [[16, 0], [17, 2], [18, 10], [at0 + 13, 4], [at0 + 14, 8], [at0 + 15, 13]].forEach(([u, h]) => { BB[u * 4 + 2] = BB[h * 4 + 2]; }); const smoke = SMOKE.map((i) => { const j = (at0 + i) * 4; return [BA[j], BB[j + 2] + BB[j + 3], BA[j + 1]]; });
  const SPOT = OPEN.map(([h, side, u, y, w, hh, kind], i) => { const [x, z, c, s] = BA.slice(h * 4, h * 4 + 4), [hx, hz, base] = BB.slice(h * 4, h * 4 + 3), lean = .03 * y, l = side === 0 ? [u, -hz + lean] : side === 1 ? [-hx + lean, u] : [hx - lean, u], o = side === 0 ? [0, -1] : side === 1 ? [-1, 0] : [1, 0]; const px = x + l[0] * c - l[1] * s, pz = z + l[0] * s + l[1] * c, nx = o[0] * c - o[1] * s, nz = o[0] * s + o[1] * c; OA.set([side, u, y, kind], i * 4); OB.set([w, hh, 0, 0], i * 4); OP.set([px, base + y, pz, kind], i * 4); ON.set([nx, nz, w, hh], i * 4); return { x: px, y: base + y, z: pz, nx, nz, w, h: hh, kind, area: OPEN[i][7] }; });
  const LAND = `${NOISE}
const int NB = ${NB}, NS = ${NS}, NO = ${N}, TARGET = ${TARGET}; in vec2 v; uniform vec2 res; uniform float hor, foc; uniform vec3 cam; uniform vec4 BA[NB], BB[NB];
vec3 ray(vec2 v) { return normalize(vec3((v.x - .5) * res.x / res.y, v.y - hor, foc)); }
vec2 turn(vec2 o, vec2 cs) { return vec2(dot(o, cs), dot(o, vec2(-cs.y, cs.x))); }
// how much of a small round light at l reaches p past the houses: a soft edge that widens away from the corner
float reach(vec3 p, vec3 l, float R) { vec2 d = l.xz - p.xz; float D = length(d) + .001, s = 1.; d /= D;
  for (int i = 0; i < NS; i++) { vec2 o = p.xz - BA[i].xy; vec4 b = BB[i]; float m = dot(o, d), far_ = b.x + b.y; if (m > far_ || -m - far_ > D || abs(o.x * d.y - o.y * d.x) > far_ + 1.) continue;
    vec2 q = turn(o, BA[i].zw), r = turn(d, BA[i].zw); r = mix(vec2(-1.), vec2(1.), step(0., r)) * max(abs(r), 1e-4); vec2 n = q / r, k = b.xy / abs(r); float a = max(-n.x - k.x, -n.y - k.y), z = min(-n.x + k.x, -n.y + k.y);
    if (z < .02 || a > D || (a < 0. && min(b.x - abs(q.x), b.y - abs(q.y)) < .42 && z > a)) continue; float t = clamp(a, 0., D), w = .02 + R * t / D, lit = smoothstep(-w, w, (a - z) * abs(r.x * r.y)); lit = max(lit, smoothstep(-.05, .3, mix(p.y, l.y, t / D) - b.z - b.w)); s = min(s, lit); if (s < .01) return 0.; }
  return s; }`;
  const SHAPE = `${LAND}
uniform vec4 BC[NB], OA[NO], OB[NO];
float soft(float x, float k) { return .5 * (x + sqrt(x * x + k)); }
float ramp(vec2 p) { return (.205 * (soft(p.y - 42., 40.) - soft(p.y - 92., 40.)) - .11 * (soft(p.y - 112., 200.) - soft(p.y - 190., 200.))) * exp(-p.x * p.x / 9000.); }
float crest(float n) { n = n * 2. - 1.; return max(1. - sqrt(n * n + .012), 0.); }
float dunes(vec2 p) { vec2 q = p * vec2(.050, .082); q += .55 * vec2(noise(q * 1.4 + 3.), noise(q * 1.4 + 21.)); float r = crest(noise(q + 31.9)); float h = pow(r, 1.55) * 2.6; q = p * vec2(.13, .21) + 40.; q += .4 * noise(q); return h + pow(crest(noise(q)), 1.8) * .55; }
// table mountains: where, how wide, how high; the tower stands against open sky between them
const vec4 HILL[5] = vec4[5](vec4(128., 285., 46., 45.), vec4(-6., 400., 62., 33.), vec4(-168., 310., 66., 34.), vec4(62., 390., 11., 45.), vec4(-92., 420., 20., 40.));
float rock(vec2 p) { if (p.y < 170.) return 0.; float h = 0.; for (int i = 0; i < 5; i++) { vec4 m = HILL[i]; vec2 q = p - m.xy; float d = length(q * vec2(1., 1.25)) / m.z; if (d > 1.7) continue; float a = atan(q.y, q.x); d += (noise(vec2(a * 2.6 + float(i) * 9., 1.)) - .5) * .42 + (noise(vec2(a * 9., 4.)) - .5) * .11 + (noise(p * .06) - .5) * .05; h = max(h, m.w * (.26 * smoothstep(1.42, .98, d) + .50 * smoothstep(1., .965, d) + .24 * smoothstep(.80, .765, d))); } return h; }
// the trail that comes to the gate
float trail(float z) { float k = max(34.4 - z, 0.) / 14.; return -3. + 8.5 * k * k; }
float inside(vec2 p) { vec2 q = abs(p - vec2(0., 62.)) - vec2(30., 23.); return 1. - smoothstep(0., 14., length(max(q, 0.))); }
float land(vec2 p) { float in_ = inside(p), front = smoothstep(17., 22., p.y) * smoothstep(50., 40., p.y) * smoothstep(44., 32., abs(p.x)); return ramp(p) + (1. - in_) * (.34 * sin(p.x * .17 + p.y * .10 + .6) + .24 * sin(p.y * .36 - p.x * .09 + 2.)) + (dunes(p) - .9) * mix(.62, .0, max(in_, front)) * mix(1., .5, smoothstep(90., 200., p.y)) + (noise(p * .55) - .5) * .16 * in_ + rock(p); }
float ripple(vec2 p) { float w = noise(p * .55) * 2.4 + noise(p * 1.7) * .8; return (sin(p.y * 9.5 + p.x * 6.5 + w * 3.1) * .5 + .5) * smoothstep(.2, .65, noise(p * .16 + 9.)); }
float cut(float a, float b, float k) { float h = clamp(.5 - .5 * (a + b) / k, 0., 1.); return mix(a, -b, h) + k * h * (1. - h); }
float join(float a, float b, float k) { return -cut(-a, b, k); }
float brick(vec3 p, vec3 b, float r) { vec3 q = abs(p) - b + r; return length(max(q, 0.)) + min(max(q.x, max(q.y, q.z)), 0.) - r; }
// a point as a door or window sees it: along the wall, up, and out from the wall
vec3 facing(vec3 q, vec2 b, vec4 o) { return o.x < .5 ? vec3(q.x - o.y, q.y - o.z, -q.z - b.y) : vec3(q.z - o.y, q.y - o.z, (o.x < 1.5 ? -q.x : q.x) - b.x); }
float hole(vec3 f, vec4 s, float kind) { if (kind > 1.5) { float r = s.x, y = f.y - s.y + r; return y > 0. ? length(vec2(f.x, y)) - r : max(abs(f.x) - r, -f.y - s.y); } return max(abs(f.x) - s.x, abs(f.y) - s.y); }
// what: 2 adobe, 3 wood, 5 stone, 10 and up a door or window
float ball(vec3 p, vec3 r) { float k = length(p / r); return k * (k - 1.) / length(p / (r * r)); }
float stick(vec3 p, vec3 a, vec3 b, float r) { vec3 pa = p - a, ba = b - a; return length(pa - ba * clamp(dot(pa, ba) / dot(ba, ba), 0., 1.)) - r; }
float thing(vec3 q, float h, vec2 b, float kind, float seed, out float what) { what = 2.;
  if (kind < 7.5) { float d = ball(q - vec3(0., .12, 0.), vec3(b.x, h - .12, b.y)); d = max(d, -max(length(vec2(q.x, max(q.y - .32, 0.))) - .27, abs(q.z + b.y * .8) - .5)); return min(d, brick(q - vec3(0., .02, 0.), vec3(b.x + .1, .14, b.y + .1), .05)); }
  if (kind < 8.5) { what = 6.; float d = ball(q - vec3(0., .34, 0.), vec3(.27, .34, .27)); d = min(d, max(length(q.xz) - .13, abs(q.y - .66) - .07)); d = min(d, ball(q - vec3(.52, .22, .1), vec3(.20, .23, .20))); return min(d, ball(q - vec3(-.42, .16, -.16), vec3(.16, .17, .16))); }
  if (kind < 9.5) { what = 3.; float lean = -b.y + 2. * b.y * q.y / h; vec3 p = vec3(q.x, q.y, q.z - lean + b.y * .2); float d = length(vec2(abs(p.x) - b.x, p.z)) - .045; d = max(d, q.y - h); vec3 c = p; c.y -= clamp(floor(c.y / .42 + .5), 1., floor(h / .42)) * .42; return min(d, max(length(c.yz) - .035, abs(c.x) - b.x)) * .9; }
  if (kind < 10.5) { float d = max(abs(length(q.xz) - b.x + .14) - .15, q.y - .82), w = min(length(vec2(abs(q.x) - b.x + .1, q.z)) - .06, 9.); w = max(w, q.y - h); w = min(w, stick(q, vec3(-b.x, h - .1, 0.), vec3(b.x, h - .1, 0.), .07)); w = min(w, stick(q, vec3(-b.x + .2, h - .55, 0.), vec3(b.x - .2, h - .55, 0.), .10)); if (w < d) { d = w; what = 3.; } return d; }
  if (kind < 11.5) { float t = stick(q, vec3(0.), vec3(.15, h * .5, .1), .13); t = min(t, stick(q, vec3(.15, h * .42, .1), vec3(-.7, h * .72, .1), .07)); t = min(t, stick(q, vec3(.12, h * .38, .1), vec3(.8, h * .70, -.2), .07)); what = 3.; float n = noise(q.xy * 2.1 + q.z * 1.7 + seed * 9.) * .75 + noise(q.zy * 4.3 + q.x * 3.7) * .45 + noise(q.xz * 9. + q.y * 7.) * .22; float c = min(ball(q - vec3(.1, h * .74, 0.), vec3(1.75, h * .24, 1.6)), min(ball(q - vec3(-.95, h * .64, .1), vec3(1.05, h * .17, 1.)), ball(q - vec3(1.05, h * .66, -.2), vec3(1.0, h * .17, .95)))) + n * .62 - .22; if (c < t) { t = c; what = 7.; } return t * .62; }
  float d = brick(q - vec3(0., h * .5, 0.), vec3(b.x, h * .5, b.y), .07); return max(d, -max(max(abs(q.x), abs(q.z)) - b.x + .13, h - .4 - q.y)); }
float house(vec3 q, int i, out float what) { vec4 s = BB[i], k = BC[i]; float h = s.w; vec2 b = s.xy; what = 2.;
  if (k.x > 6.5) return thing(q, h, b, k.x, k.w, what);
  if (k.x > 5.5) { what = 4.; float f = k.w > .5 ? 1. : -1., u = h, r = h * .062; vec2 a = q.xz; vec3 p = vec3(q.x * f, q.yz); float d = length(vec3(p.x, p.y - clamp(p.y, -2., u), p.z)) - r;
#define ARM(A, B, R) { vec3 pa = p - A, ba = B - A; d = min(d, length(pa - ba * clamp(dot(pa, ba) / dot(ba, ba), 0., 1.)) - R); }
    ARM(vec3(0., u * .42, 0.), vec3(u * .19, u * .46, .02 * u), u * .040) ARM(vec3(u * .19, u * .46, .02 * u), vec3(u * .20, u * .78, .02 * u), u * .048) ARM(vec3(0., u * .32, 0.), vec3(-u * .16, u * .36, -.02 * u), u * .036) ARM(vec3(-u * .16, u * .36, -.02 * u), vec3(-u * .17, u * .62, -.02 * u), u * .043)
    return d - .012 * u * .25 * sin(atan(q.z, q.x) * 11.); }
  float rough = (noise(q.xy * .9 + k.w * 37. + q.z * .8) - .5) * .075 + (noise(q.xy * 3.1 + q.z * 3. + k.w * 11.) - .5) * .022; b -= .03 * max(q.y, 0.); if (k.x < .5 && h < 2.) h *= .86 + .20 * noise(vec2((q.x + q.z) * .33, k.w * 40.)) + .05 * noise(vec2((q.x + q.z) * 2.2, 5.));
  float d = brick(q - vec3(0., h * .5 - 1., 0.), vec3(b.x, h * .5 + 1., b.y), k.x < .5 ? .2 : .2) + rough;
  // buttresses: along the town wall, and two big ones that hold up the hall
  if (k.x < .5 && b.x > 3.) { float x = q.x - (floor(q.x / 5.2) + .5) * 5.2; d = join(d, brick(vec3(x, q.y - h * .30, q.z + b.y), vec3(.42, h * .42, .44 - .30 * clamp(q.y / h, 0., 1.)), .1) + rough, .25); }
  if (k.x < 2.5 && h > 5.) d = join(d, brick(vec3(abs(q.x + .3) - 2.9, q.y - h * .34, q.z + b.y), vec3(.46, h * .36, 1.0 - .85 * clamp(q.y / (h * .70), 0., 1.)), .12) * .9 + rough, .3);
  if (k.x > .5) { vec3 c = vec3(abs(q.x) - b.x + .36, abs(q.y - h) - .34, abs(q.z) - b.y + .36); d = cut(d, max(c.x, max(c.y, c.z)), .10); }
  if (k.x > 2.5 && k.x < 3.5) { d = min(d, brick(q - vec3(0., h - 3.2, 0.), vec3(b.x + .16, .13, b.y + .16), .06)); d = min(d, max(length(q - vec3(0., h - .3, 0.)) - 1.45, -(q.y - h + .3))); }
  if (k.x > 1.5 && k.x < 2.5) { float x = clamp(floor(q.x / .95 + .5), -floor(b.x / .95 - .4), floor(b.x / .95 - .4)) * .95; float v = max(length(q.xy - vec2(x, h - .72)) - .085, abs(q.z + b.y + .1) - .34); if (v < d) { d = v; what = 3.; } }
  int from = int(k.y + .5), to = from + int(k.z + .5);
  for (int j = from; j < to; j++) { vec4 o = OA[j], z = OB[j]; vec3 f = facing(q, b, o); if (max(abs(f.x) - z.x, abs(f.y) - z.y) > .6 || f.z < -.8) continue; float e = max(hole(f, z, o.w), abs(f.z) - .30); d = cut(d, e, .05);
    if (o.w < 1.5) { float l = brick(f - vec3(0., z.y + .10, .0), vec3(z.x + .22, .10, .09), .02); if (l < d) { d = l; what = 3.; } }
    if (o.w > .5 && o.w < 1.5) { float l = brick(f - vec3(0., -z.y - .06, .30), vec3(z.x + .22, .10, .34), .03); if (l < d) { d = l; what = 5.; } } else if (o.w < .5) { float l = brick(f - vec3(0., -z.y - .05, .03), vec3(z.x + .1, .05, .10), .02); if (l < d) { d = l; what = 2.; } }
    if (f.z < -.24 && e < .03 && d > -.02) what = 10. + float(j); }
  return d; }
float map(vec3 p, out float what) { float g = land(p.xz), d = (p.y - g) * mix(.80, .22, smoothstep(120., 170., p.z)); what = 0.; if (p.y - g < .8 && p.z < 90.) { vec2 c = floor(p.xz / 1.9), f = p.xz - (c + .5) * 1.9; float k = hash(c + 3.); if (k > (p.z > 33. && p.z < 45. ? .95 : .60)) { float z = .05 + .20 * pow(hash(c + 8.), 3.); float s = ball(vec3(f.x + (hash(c) - .5) * 1.2, p.y - g - z * .25, f.y + (hash(c + 1.) - .5) * 1.2), z * vec3(1.3, .8, 1.)); if (s < d) { d = s; what = 5.; } }
    vec2 at = p.xz + vec2(sin(p.z * .37), sin(p.x * .29)) * 1.1; c = floor(at / 3.9); f = at - (c + .5) * 3.9; k = hash(c + 13.) * .6 + noise(c * .55 + 4.) * .75; if (k > .78 && (p.z < 32.2 && abs(p.x - trail(p.z)) > 2.6 || abs(p.x) > 36. || p.z > 88.)) { float z = .14 + .46 * pow(hash(c + 18.), 1.6); vec3 q = vec3(f.x + (hash(c + 2.) - .5) * 2.6, p.y - g - z * .45, f.y + (hash(c + 4.) - .5) * 2.6); float s = (ball(q, z * vec3(1.35, .9, 1.35)) + (noise(q.xy * 13. + q.z * 9.) + noise(q.zy * 21. + q.x * 15.) * .7 - .8) * .26) * .6; if (s < d) { d = s; what = 7.; } } }
  if (p.z > 100. || p.y > g + 14.) return d;
  for (int i = 0; i < NB; i++) { vec2 q = turn(p.xz - BA[i].xy, BA[i].zw); vec4 b = BB[i]; float wide = BC[i].x > 10.5 && BC[i].x < 11.5 ? .4 : BC[i].x > 5.5 && BC[i].x < 6.5 ? b.w * .24 : BC[i].x < 2.5 && b.w > 5. ? .9 : .35; float f = length(vec2(length(max(abs(q) - b.xy - wide, 0.)), max(p.y - b.z - b.w - (BC[i].x > 2.5 && BC[i].x < 3.5 ? 1.2 : 0.), 0.))); if (f > .8) { d = min(d, f - .55); continue; } float w, e = house(vec3(q.x, p.y - b.z, q.y), i, w); if (e < d) { d = e; what = w; } }
  return d; }
`;
  const [pShape, pLit, pShow, pSoft, pFilm] = await Promise.all([program(gl, QUAD, `${SHAPE}
layout(location = 0) out vec4 a0; layout(location = 1) out vec4 a1; layout(location = 2) out vec4 a2; uniform vec3 moon;
// One loop does it all, in turns, so the town is written into the program once: walk to the surface, halve the last step far
// away, see what was hit, its slope (4 looks), what stands close by (6) and what stands in the way of the moon
void main() { vec3 ro = cam, rd = ray(v), p = vec3(0.), n = vec3(0.), o = p, at = ro + rd * 14.; float t = 14., k = 14., e = 0., ao = 0., s = 1., w = 0., what = 0.; int turn_ = 0, c = 0;
  for (int i = 0; i < 380; i++) { float kind, d = map(at, kind); c++;
    if (turn_ == 0) { if (d < .00035 * t || c > 280) { turn_ = t > 150. ? 1 : 2; c = 0; at = ro + rd * (turn_ == 1 ? (k + t) * .5 : t); continue; } k = t; t += max(d * .9, .0006 * t); if (t > 520.) break; at = ro + rd * t; }
    else if (turn_ == 1) { float m = (k + t) * .5; if (d < 0.) t = m; else k = m; if (c > 7) { turn_ = 2; c = 0; at = ro + rd * t; } else at = ro + rd * (k + t) * .5; }
    else if (turn_ == 2) { what = kind; p = at; e = .0005 * t * mix(1., 6., smoothstep(110., 200., t)); turn_ = 3; c = 0; at = p + vec3(e, -e, -e); }
    else if (turn_ == 3) { n += (c == 1 ? vec3(1., -1., -1.) : c == 2 ? vec3(-1., -1., 1.) : c == 3 ? vec3(-1., 1., -1.) : vec3(1.)) * d; at = p + e * (c == 1 ? vec3(-1., -1., 1.) : c == 2 ? vec3(-1., 1., -1.) : vec3(1.)); if (c > 3) { n = normalize(n); turn_ = 4; c = 0; w = .12; at = p + n * w; } }
    else if (turn_ == 4) { ao += max(0., w - d) / w * (.34 - float(c - 1) * .035); w *= 1.75; at = p + n * w; if (c > 5) { turn_ = 5; c = 0; o = p + n * .03; w = .15; at = o + moon * w; } }
    else { s = min(s, .5 + .5 * d / (.035 * w + .01)); if (s < 0. || c > 55 || w > 46.) break; w += clamp(d, .10, 2.5); at = o + moon * w; } }
  if (t > 520.) { a0 = vec4(0., 0., -1., 0.); a1 = a2 = vec4(0.); return; }
  ao = clamp(1. - ao, 0., 1.); s = smoothstep(0., 1., max(s, 0.));
  float in_ = inside(p.xz), r = smoothstep(.6, 2.5, rock(p.xz)); if (what < .5) { float way = smoothstep(37., 33., p.z) * smoothstep(2.2, .9, abs(p.x - trail(p.z))), f = 1.0 * exp(-max(t - 32., 0.) * .040) * (1. - r) * (1. - in_) * (1. - way); vec2 c = vec2(.04, 0.); n = normalize(n + vec3(ripple(p.xz - c) - ripple(p.xz + c), 0., ripple(p.xz - c.yx) - ripple(p.xz + c.yx)) * f); }
  float fine = exp(-t * .008); if (what < 2.5 && r < .5) { vec3 b = p * (what < .5 ? mix(12., 7., in_) : 3.2); vec2 c = vec2(.35, 0.); float z = noise(b.xz + b.y * 1.3); vec3 g = vec3(noise(b.xz + c.xy + b.y * 1.3) - z, what < .5 ? 0. : noise(b.xz + (b.y + .35) * 1.3) - z, noise(b.xz + c.yx + b.y * 1.3) - z); n = normalize(n - g * fine * (what < .5 ? mix(.30, .46, in_) : .22)); }
  vec3 alb = mix(vec3(.60, .345, .185), vec3(.70, .43, .25), noise(p.xz * .35)); vec2 uv = vec2(0.);
  if (what < .5) { alb *= .86 + .12 * noise(p.xz * 2.2) + .20 * noise(p.xz * 17.) * exp(-t * .01); { float lane = min(min(abs(p.z - 40.4), abs(p.z - 52.4)), min(abs(p.z - 64.0), abs(p.z - 75.6))); lane = min(lane, abs(p.x + 3.2) + 6. * step(77., p.z)); lane += (noise(p.xz * .6) - .5) * 1.4; vec3 dirt = mix(vec3(.60, .43, .28), vec3(.40, .26, .16), smoothstep(.6, 2.6, lane)) * (.78 + .36 * noise(p.xz * 2.7)); dirt *= 1. - .16 * smoothstep(.16, .06, abs(lane - .75)); alb = mix(alb, dirt, in_ * .9);
    float q = p.x - trail(p.z) + (noise(p.xz * .4) - .5) * .7, way = smoothstep(37., 33., p.z) * (1. - smoothstep(1.0, 2.3, abs(q) + (noise(p.xz * 1.3) - .5) * .9)); alb = mix(alb, vec3(.62, .46, .31) * (.80 + .3 * noise(p.xz * 3.1)), way * .75); alb *= 1. - .34 * way * smoothstep(.30, .10, abs(abs(q) - .78)); alb *= 1. + (hash(floor(p.xz * 26.)) - .5) * .34 * exp(-max(t - 26., 0.) * .05); } float st = p.y * .75 + noise(p.xz * .05) * 1.8; alb = mix(alb, mix(vec3(.44, .21, .125), vec3(.56, .30, .185), smoothstep(.2, .8, noise(vec2(st * .8, 3. + p.x * .01)))) * (.90 + .15 * noise(vec2(st * 3.1, p.x * .05)) + .10 * noise(p.xz * .3)), r); }
  else { int at = 0; float best = 1e9; vec3 q = vec3(0.); for (int i = 0; i < NB; i++) { vec2 z = turn(p.xz - BA[i].xy, BA[i].zw), b = abs(z) - BB[i].xy; float f = max(max(b.x, b.y), p.y - BB[i].z - BB[i].w); if (what > 9.5) f = abs(what - 10. - BC[i].y - BC[i].z * .5 + .5) < BC[i].z * .5 ? -9. : 9.; if (f < best) { best = f; at = i; q = vec3(z.x, p.y - BB[i].z, z.y); } } float c = BC[at].w, h2 = BB[at].w;
    if (what < 2.5) { alb = mix(vec3(.60, .37, .22), vec3(.74, .56, .39), fract(c * 7.3)); if (fract(c * 3.7) > .72) alb = vec3(.74, .65, .53); if (BC[at].x < .5) alb = vec3(.78, .66, .53); else if (h2 > 5. && BC[at].x < 3.5) alb = vec3(.80, .69, .56); float run = q.x + q.z; alb *= .84 + .22 * noise(vec2(run * .45, q.y * .6) + c * 50.) + .10 * noise(vec2(run * 6., q.y * 6.)); alb *= 1. - .22 * smoothstep(.55, .85, noise(vec2(run * 2.6, q.y * .22 + c * 9.))) * smoothstep(h2 - 2.2, h2, q.y); alb = mix(alb, vec3(.46, .30, .18), .55 * smoothstep(.75, .05, q.y + noise(vec2(run * 1.4, 3.)) * .5)); }
    else if (what < 3.5) alb = vec3(.24, .145, .085) * (.7 + .6 * noise(vec2(q.x * 9., q.y * 2.))); else if (what < 4.5) alb = vec3(.19, .23, .12) * (.75 + .4 * step(0., sin(atan(q.z, q.x) * 11.))); else if (what < 5.5) alb = vec3(.42, .31, .22) * (.8 + .4 * noise(q.xz * 5.)); else if (what < 6.5) alb = vec3(.52, .24, .13) * (.75 + .4 * noise(vec2(q.y * 14., 2.))); else if (what < 7.5) alb = vec3(.16, .17, .085) * (.45 + .9 * noise(q.xy * 7. + q.z * 5.));
    else { int j = int(what - 9.5); vec3 f = facing(q, BB[at].xy - .03 * max(q.y, 0.), OA[j]); uv = f.xy / OB[j].xy * .5 + .5; alb = vec3(.05, .038, .03); } }
  a0 = vec4(n.x, n.z, t, what); a1 = vec4(s, ao, uv); a2 = vec4(sqrt(alb), 1.); }`),
  program(gl, QUAD, `${LAND}
layout(location = 0) out vec4 b0; layout(location = 1) out vec4 b1; uniform sampler2D G0; uniform vec4 OP[NO], ON[NO];
// the light of each door and window on this point: a soft glow, and the bright patch a lamp inside throws through the opening
float window(vec3 p, vec3 n, int i) { vec3 o = OP[i].xyz, u = vec3(ON[i].x, 0., ON[i].y), side = vec3(-u.z, 0., u.x), r = p - o; float dn = dot(r, u); if (dn < -.34) return 0.; vec2 h = ON[i].zw; vec3 l = o + u * .05 - p; float r2 = dot(l, l), a = h.x * h.y * 4.; if (r2 > 700.) return 0.;
  float e = a * (dn < .02 ? .5 : clamp(dn / sqrt(r2) * 1.2, 0., 1.)) * max(dot(n, l) / sqrt(r2), 0.) / (r2 + .30) * 1.25;
  if (OP[i].w < 1.5) { vec3 b = o + u * 1.5 - vec3(0., OP[i].w > .5 ? h.y - .1 : 1.45, 0.) - p; float z = dot(b, b); e += a * .42 * max(dot(n, b) / sqrt(z), 0.) / (z + .8); }
  if (dn > 0. && i != TARGET && OP[i].w != 2.) { vec3 lamp = o - u * 1.9 + vec3(0., .55, 0.), c; float f = dn / (dn + 1.9); c = mix(p, lamp, f) - o; float w = .05 + .20 * f; vec2 q = vec2(dot(c, side), c.y) / h; if (OP[i].w > .5) q.y = (q.y - .72) / .28; vec2 m = smoothstep(1. + w, 1. - w, abs(q)); vec3 z = lamp - p; float z2 = dot(z, z); e += m.x * m.y * max(dot(n, z) / sqrt(z2), 0.) * 8.5 / (z2 + 2.); }
  return e; }
void main() { vec4 g = texture(G0, v); b0 = b1 = vec4(0.); if (g.z < 0. || g.z > 150.) return; vec3 n = vec3(g.x, sqrt(max(0., 1. - g.x * g.x - g.y * g.y)), g.y), p = cam + ray(v) * g.z; vec4 w = vec4(0.), id = vec4(0.);
  for (int i = 0; i < NO; i++) { float e = window(p, n, i); if (e > w.x) { w = vec4(e, w.xyz); id = vec4(float(i), id.xyz); } else if (e > w.y) { w = vec4(w.x, e, w.yz); id = vec4(id.x, float(i), id.yz); } else if (e > w.z) { w = vec4(w.xy, e, w.z); id = vec4(id.xy, float(i), id.z); } else if (e > w.w) { w.w = e; id.w = float(i); } }
  for (int k = 0; k < 4; k++) { if (w[k] < .0002) { w[k] = 0.; continue; } int i = int(id[k]); w[k] *= reach(p + n * .05, OP[i].xyz + vec3(ON[i].x, 0., ON[i].y) * .30, .6); }
  w = sqrt(min(w / 6., 1.)); b0 = vec4(id.x / 255., w.x, id.y / 255., w.y); b1 = vec4(id.z / 255., w.z, id.w / 255., w.w); }`),
  program(gl, QUAD, `${LAND}
out vec4 o; uniform sampler2D G0, G1, G2, W0, W1; uniform vec2 off; uniform float t, door, night, wheel; uniform vec3 smoke[3]; uniform vec3 moon; uniform vec4 S[NO], L[3], C[3]; uniform vec4 OP[NO], ON[NO];
// the room behind an opening: a box with a lamp in it, so an open door shows a real floor and a back wall
vec3 room(vec2 q, vec3 rd, int i, vec3 light) { vec3 u = vec3(ON[i].x, 0., ON[i].y); vec2 h = ON[i].zw; float id = float(i), up = OP[i].w > .5 ? h.y : 1.55, x0 = (hash(vec2(id, 3.)) - .5) * .9; vec3 d = vec3(dot(rd, vec3(-u.z, 0., u.x)), rd.y, -dot(rd, u)), p = vec3((q - .5) * 2. * h, .0), lo = vec3(x0 - 1.7, -up, 0.), hi = vec3(x0 + 1.7, 2.6 - up, 2.5);
  vec3 a = (mix(lo, hi, step(0., d)) - p) / (abs(d) + 1e-4) * sign(d); float t = min(a.x, min(a.y, a.z)); vec3 n = t == a.z ? vec3(0., 0., -1.) : t == a.x ? vec3(-sign(d.x), 0., 0.) : vec3(0., -sign(d.y), 0.), w = p + d * t; vec3 lamp = vec3(x0 + (hash(vec2(id, 8.)) - .5) * 1.8, 1.75 - up, 1.5), l = lamp - w; float r2 = dot(l, l), e = .10 + .95 * max(dot(n, l) / sqrt(r2), 0.) / (.25 + r2);
  float hx = w.x - x0 + (hash(vec2(id, 5.)) - .5) * 1.6; if (t == a.z) { float y = w.y + up; e *= 1. - .72 * step(abs(hx), .55) * step(y, .95) - .55 * step(abs(hx + 1.1), .26) * step(abs(y - 1.62), .24); } if (t == a.y && d.y < 0.) e *= .7;
  float b = clamp(dot(lamp - p, d), 0., t); vec3 z = p + d * b - lamp; return light * (e * 1.5 + 1.8 * exp(-dot(z, z) * 90.) + .16 * exp(-dot(z, z) * 5.)); }
vec3 sky(vec3 rd) { float h = max(rd.y, 0.); return mix(vec3(.022, .019, .018), vec3(.0055, .0055, .007), smoothstep(0., .34, h)) + vec3(.075, .030, .013) * exp(-h * 14.) * smoothstep(-.5, .5, rd.x); }
// a lamp in dusty air: how much of its light the air between us and p sends our way
float air(vec3 rd, float far_, vec3 l) { vec3 q = l - cam; float b = dot(q, rd), c = sqrt(max(dot(q, q) - b * b, .002)); return (atan((far_ - b) / c) + atan(b / c)) / c; }
void main() { ivec2 at = ivec2(gl_FragCoord.xy + off); vec2 uv = (vec2(at) + .5) / res; vec4 a = texelFetch(G0, at, 0), m = texelFetch(G1, at, 0); vec3 rd = ray(uv), col; float far_ = a.z < 0. ? 400. : a.z;
  if (a.z < 0.) { col = sky(rd); vec2 s = vec2((uv.x - .5) * res.x / res.y, uv.y - hor);
    vec2 q = rd.xz / (rd.y + .16); float cl = fbm(q * vec2(.55, 1.25) + vec2(t * .008, 1.5)); cl = smoothstep(.52, .88, cl) * smoothstep(.0, .12, rd.y); col = mix(col, vec3(.022, .021, .021), cl * .55);
    float an = 1.05 + t * .0022 + wheel; vec2 c0 = s - vec2(.36, .50), w = mat2(cos(an), -sin(an), sin(an), cos(an)) * c0; float band = exp(-pow((w.x * .8 + w.y * .5) * 3.6, 2.)), dust = fbm(w * 5. + 3.), vis = smoothstep(.0, .10, s.y) * (1. - cl * .8);
    col += (vec3(.30, .28, .29) * smoothstep(.32, .85, dust) + vec3(.34, .22, .15) * smoothstep(.55, .9, dust) * .6) * band * .36 * vis;
    for (int k = 0; k < 3; k++) { float sc = 52. + 46. * float(k); vec2 c = floor(w * sc), f = fract(w * sc) - .5; float r = hash(c + float(k) * 31.), big = pow(hash(c + 7.), 16.); vec2 of = (vec2(hash(c + 1.), hash(c + 2.)) - .5) * .7; float d = length(f - of), tw = .72 + .28 * sin(t * (1.5 + r * 4.) + r * 40.); col += mix(vec3(.92, .95, 1.), vec3(1., .82, .62), hash(c + 5.)) * step(mix(.935, .80, band), r) * tw * (smoothstep(.15, .02, d) * (.20 + .5 * hash(c + 11.) + 1.6 * big) + exp(-d * 9.) * big * .5) * vis; }
  } else { vec3 p = cam + rd * a.z, n = vec3(a.x, sqrt(max(0., 1. - a.x * a.x - a.y * a.y)), a.y), alb = texelFetch(G2, at, 0).rgb, e; alb *= alb;
    e = vec3(.42, .43, .46) * 1.05 * max(dot(n, moon), 0.) * m.x + vec3(.020, .019, .021) * (.5 + .5 * n.y) * m.y + vec3(.044, .037, .034) * m.y * max(-n.z, 0.); if (a.z > 140.) e += vec3(.044, .035, .030) * (.35 + .65 * max(dot(n, normalize(vec3(-.8, .3, -.5))), 0.)); e *= night;
    vec4 w0 = texelFetch(W0, at, 0), w1 = texelFetch(W1, at, 0); vec4 id = floor(vec4(w0.xz, w1.xz) * 255. + .5), w = vec4(w0.yw, w1.yw); w *= w * 6.; for (int k = 0; k < 4; k++) e += S[int(id[k])].rgb * w[k] * mix(.7, 1., m.y);
    for (int i = 0; i < 3; i++) { if (C[i].w <= 0.) continue; vec3 d = L[i].xyz - p; float r2 = dot(d, d); if (r2 > C[i].w) continue; float f = max(dot(n, d) / sqrt(r2), 0.); if (a.w < .5) f = mix(f, .5, .35); if (f <= 0.) continue; e += C[i].rgb * f * reach(p + n * .06, L[i].xyz, .22) * mix(.6, 1., m.y) * smoothstep(C[i].w, C[i].w * .4, r2) / (.5 + r2); }
    // the open door: a wedge of light across the street, narrower as the door closes
    float lamp_ = S[TARGET].r * S[TARGET].w * smoothstep(.10, .40, door); if (lamp_ > .001) { vec3 u = vec3(ON[TARGET].x, 0., ON[TARGET].y), side = vec3(-u.z, 0., u.x), lamp = OP[TARGET].xyz - u * 1.7 + vec3(0., .45, 0.); float dn = dot(p - OP[TARGET].xyz, u); if (dn > 0. && dn < 24.) { float f = dn / (dn + 1.7), s = .05 + .16 * f; vec3 c = mix(p, lamp, f) - OP[TARGET].xyz; vec2 q = vec2(dot(c, side), c.y) / ON[TARGET].zw; float lit = smoothstep(1. - 2. * door - s, 1. - 2. * door + s, q.x) * smoothstep(1. + s, 1. - s, q.x) * smoothstep(1. + s, 1. - s, abs(q.y)); if (lit > 0.) { vec3 z = lamp - p; float z2 = dot(z, z); e += vec3(1., .057, .037) * lamp_ * lit * max(dot(n, z) / sqrt(z2), .0) * 30. / (z2 + 3.) * reach(p + n * .06, OP[TARGET].xyz + u * .2, .1); } } }
    col = alb * e;
    if (a.w > 9.5) { int i = int(a.w - 9.5); vec2 q = m.zw; vec3 c = S[i].rgb; float kind = OP[i].w, red = S[i].w;
      vec2 b = abs(q - .5) * 2.; float edge = smoothstep(1., .86, max(b.x, b.y));
      if (kind < .5) { vec2 g = abs(vec2(q.x - .5, q.y - .5)); float bar = smoothstep(.018, .045, g.x) * smoothstep(.016, .038, g.y), cloth = smoothstep(.0, .05, abs(q.x - .5) - .5 + .34 * step(.45, hash(vec2(float(i), 1.))) * (.8 + .3 * q.y)); col += (room(q, rd, i, c) * mix(1., .0, cloth) + c * cloth * (.36 + .10 * sin(q.x * 70.))) * mix(.10, 1., bar) * mix(.25, 1., edge); }
      else if (kind > 1.5) { float bell = smoothstep(.03, -.03, length((q - vec2(.5, .50)) * vec2(1., 1.5)) - .23) + smoothstep(.02, -.02, max(abs(q.x - .5) - .05, abs(q.y - .8) - .2)); col += c * (1. - .95 * min(bell, 1.)) * (.55 + .7 * smoothstep(.75, .0, length(q - vec2(.5, .12)))); }
      else { float planks = .75 + .25 * smoothstep(.0, .06, abs(fract(q.x * 5.) - .5)), top = smoothstep(.70, .72, q.y), bar = smoothstep(.02, .05, abs(q.x - .5)) * smoothstep(.735, .755, q.y) * smoothstep(.965, .945, q.y), gap = smoothstep(.965, 1., b.x) + smoothstep(.022, .0, q.y); vec3 wood = vec3(.20, .115, .065) * planks * min(e, vec3(.5) + e * .08); vec3 shut = mix(wood, vec3(.01), top) + c * (top * bar * edge * .80 + .42 * gap * (1. - top));
        float open_ = i == TARGET ? door : red; col = shut; if (open_ > 0.) { float x = 1. - open_ * .82, leaf = smoothstep(x + .03, x, q.x), rim = smoothstep(.06, .0, abs(q.x - x)); col = mix(room(q, rd, i, c * .82) * mix(.3, 1., edge) * smoothstep(.06, .30, open_), wood * .7 + c * .05 * (.3 + rim * 2.) * open_, leaf); } } }
    float fog = 1. - exp(-pow(a.z * .0030, 1.7)); col = mix(col, sky(normalize(vec3(rd.x, .02, rd.z))) * .55, fog * .85); }
  for (int i = 0; i < 3; i++) { float k = (smoke[i].z - cam.z) / rd.z; if (a.z > 0. && a.z < k) continue; vec3 q = cam + rd * k - smoke[i]; if (q.y < 0. || q.y > 9. || abs(q.x - q.y * .3) > 3.) continue; float x = q.x - q.y * q.y * .045 - (noise(vec2(q.y * .7 - t * .45, float(i) * 7.)) - .5) * q.y * .55, w = .13 + q.y * .13; col += vec3(.075, .070, .068) * exp(-x * x / (w * w)) * exp(-q.y * .30) * smoothstep(0., .25, q.y) * (.45 + 1.1 * noise(vec2(q.x * 2.2 + float(i) * 5., q.y * 1.5 - t * .9))); }
  for (int i = 0; i < 3; i++) { if (C[i].w <= 0. || L[i].w > 0.) continue; float h = air(rd, far_, L[i].xyz); col += C[i].rgb * (h * .0042 + pow(h, 3.) * .000024); }
  o = vec4(max(col, 0.), a.z < 0. ? 0. : 1.); }`),
  // the bright parts, small and soft, for the glow a lens gives them
  program(gl, QUAD, `in vec2 v; out vec4 o; uniform sampler2D I; uniform vec2 d; uniform float cut_; void main() { if (cut_ > 0.) { vec3 c = vec3(0.); for (int y = -1; y <= 1; y++) for (int x = -1; x <= 1; x++) c += min(texture(I, v + vec2(x, y) * d).rgb, vec3(6.)); c /= 9.; float l = max(c.r, max(c.g, c.b)); o = vec4(c * smoothstep(.18, .9, l), 1.); return; } vec3 c = texture(I, v).rgb * .2; for (int i = 1; i < 6; i++) { float w = .2 * exp(-float(i * i) * .11); c += (texture(I, v + d * (float(i) * 1.5 - .5)).rgb + texture(I, v - d * (float(i) * 1.5 - .5)).rgb) * w; } o = vec4(c * .62, 1.); }`),
  // film: smooth edges, the glow, tone and grain
  program(gl, QUAD, `${NOISE} in vec2 v; out vec4 o; uniform sampler2D I, N1, N2; uniform vec2 px; uniform float t, slip; vec3 film(vec3 c) { return c * (2.51 * c + .03) / (c * (2.43 * c + .59) + .14); } vec3 at(vec2 u) { return film(texture(I, u).rgb); } float lum(vec3 c) { return sqrt(dot(c, vec3(.35, .5, .15))); }
void main() { vec2 v = vec2(v.x + slip, v.y); vec3 m = at(v); float a = lum(at(v + vec2(-1., -1.) * px)), b = lum(at(v + vec2(1., -1.) * px)), c = lum(at(v + vec2(-1., 1.) * px)), d = lum(at(v + px)), e = lum(m), lo = min(e, min(min(a, b), min(c, d))), hi = max(e, max(max(a, b), max(c, d))); vec3 col = m;
  if (hi - lo > max(.03, hi * .10) && texture(I, v).a > .001) { vec2 q = vec2(-((c + d) - (a + b)), (a + c) - (b + d)); q = clamp(q / (min(abs(q.x), abs(q.y)) + max((a + b + c + d) * .03, .008)), -7., 7.) * px; vec3 x = .5 * (at(v + q * -.1667) + at(v + q * .1667)), y = x * .5 + .25 * (at(v - q * .5) + at(v + q * .5)); float l = lum(y); col = l < lo || l > hi ? x : y; }
  vec3 g = texture(N1, v).rgb * .16 + texture(N2, v).rgb * .20; col = 1. - (1. - col) * (1. - film(g) * .85);
  col *= 1. - .42 * smoothstep(.5, 1.12, length((v - vec2(.5, .52)) * vec2(1.02, 1.22))); col = mix(vec3(.0275, .0275, .0314), col, smoothstep(0., .10, v.y)); col += (hash(gl_FragCoord.xy + t) - .5) * .013; o = vec4(pow(max(col, 0.), vec3(.4545 * 1.72)), 1.); }`)]);
  // asked for now, before anything is drawn: later the answer would have to wait for the graphics card, and freeze Safari
  const VIEW = "res hor foc cam BA BB "; [[pShape, VIEW + "BC OA OB moon"], [pLit, VIEW + "OP ON G0"], [pShow, VIEW + "OP ON G0 G1 G2 W0 W1 off t door night wheel moon S L C smoke"], [pSoft, "I d cut_"], [pFilm, "I N1 N2 px slip t"]].forEach(([p, names]) => names.split(" ").forEach((n) => p.u(n)));
  const drawShape = quad(gl, pShape), drawLit = quad(gl, pLit), drawShow = quad(gl, pShow), drawSoft = quad(gl, pSoft), drawFilm = quad(gl, pFilm), beats = [...box.querySelectorAll(".d-beat")], marks = [...box.querySelectorAll(".t-list li")], figure = box.querySelector(".t-count b");
  let W, H, D, T = 0, made = "", tiles = 0, G = null, GW, GH, CW, CH, wide = 1, hor, foc, cam, shown = -9, told = -1, pan = -1, pace = 1, again = 0, counting = false;
  const round = along(ROUND), when = SPOT.map((s) => round.near(s.x + s.nx * 2, s.z + s.nz * 2)), on = new Float32Array(N), order = [...when].map((w, i) => [w, i]).sort((a, b) => a[0] - b[0]);
  const target = (w, h, kind) => { const x = gl.createTexture(); gl.activeTexture(gl.TEXTURE0); gl.bindTexture(gl.TEXTURE_2D, x); gl.texImage2D(gl.TEXTURE_2D, 0, kind ? gl.RGBA16F : gl.RGBA8, w, h, 0, gl.RGBA, kind ? gl.HALF_FLOAT : gl.UNSIGNED_BYTE, null); const f = kind === 2 ? gl.LINEAR : gl.NEAREST; for (const [k, q] of [[gl.TEXTURE_WRAP_S, gl.CLAMP_TO_EDGE], [gl.TEXTURE_WRAP_T, gl.CLAMP_TO_EDGE], [gl.TEXTURE_MAG_FILTER, f], [gl.TEXTURE_MIN_FILTER, f]]) gl.texParameteri(gl.TEXTURE_2D, k, q); return x; };
  const sheet = (w, h, kinds) => { const f = gl.createFramebuffer(), x = kinds.map((k) => target(w, h, k)); gl.bindFramebuffer(gl.FRAMEBUFFER, f); x.forEach((q, i) => gl.framebufferTexture2D(gl.FRAMEBUFFER, gl.COLOR_ATTACHMENT0 + i, gl.TEXTURE_2D, q, 0)); gl.drawBuffers(x.map((_, i) => gl.COLOR_ATTACHMENT0 + i)); if (gl.checkFramebufferStatus(gl.FRAMEBUFFER) !== gl.FRAMEBUFFER_COMPLETE) throw new Error("no float targets"); gl.bindFramebuffer(gl.FRAMEBUFFER, null); return { f, x, w, h }; };
  const build = () => { const key = [canvas.width, canvas.height].join(); if (key === made) return; made = key; if (G) Object.values(G).forEach((s) => { s.x.forEach((x) => gl.deleteTexture(x)); gl.deleteFramebuffer(s.f); }); const s = Math.min(1.2, 1840 / (canvas.width * wide), 1100 / canvas.height); CW = Math.round(canvas.width * s); CH = GH = Math.round(canvas.height * s); GW = Math.round(CW * wide); const q = (n) => Math.max(2, Math.round(n));
    G = { shape: sheet(GW, GH, [1, 1, 0]), lit: sheet(GW, GH, [0, 0]), film: sheet(CW, CH, [2]), n1: sheet(q(CW / 3), q(CH / 3), [2]), n2: sheet(q(CW / 3), q(CH / 3), [2]), n3: sheet(q(CW / 12), q(CH / 12), [2]), n4: sheet(q(CW / 12), q(CH / 12), [2]) }; tiles = 0; };
  const put = (p) => { p.use(); gl.uniform2f(p.u("res"), GW, GH); gl.uniform1f(p.u("hor"), hor); gl.uniform1f(p.u("foc"), foc); gl.uniform3f(p.u("cam"), ...cam); gl.uniform4fv(p.u("BA"), BA); gl.uniform4fv(p.u("BB"), BB); }, feed = (p, names, list) => list.forEach((x, i) => { gl.activeTexture(gl.TEXTURE0 + i); gl.bindTexture(gl.TEXTURE_2D, x); gl.uniform1i(p.u(names[i]), i); });
  const TILES = 96, MOON = (() => { const a = -1.12, e = .56; return [Math.sin(a) * Math.cos(e), Math.sin(e), Math.cos(a) * Math.cos(e)]; })();
  const shape = (n) => { gl.enable(gl.SCISSOR_TEST); while (n-- && tiles < TILES * 1.25) { const first = tiles < TILES, k = first ? TILES / 2 : TILES / 4, i = first ? tiles : tiles - TILES, y = Math.floor(i / (first ? 2 : 1)), half = first ? i % 2 : 0, y0 = Math.floor(GH * y / k), w = Math.ceil(GW / (first ? 2 : 1)); const s = first ? G.shape : G.lit, p = first ? pShape : pLit; put(p); if (first) { gl.uniform4fv(p.u("BC"), BC); gl.uniform4fv(p.u("OA"), OA); gl.uniform4fv(p.u("OB"), OB); gl.uniform3f(p.u("moon"), ...MOON); } else { gl.uniform4fv(p.u("OP"), OP); gl.uniform4fv(p.u("ON"), ON); feed(p, ["G0"], [G.shape.x[0]]); }
      gl.bindFramebuffer(gl.FRAMEBUFFER, s.f); gl.viewport(0, 0, GW, GH); gl.scissor(half * w, y0, w, Math.floor(GH * (y + 1) / k) - y0); (first ? drawShape : drawLit)(); tiles++; } gl.disable(gl.SCISSOR_TEST); gl.bindFramebuffer(gl.FRAMEBUFFER, null); };
  const see = (x, y, z) => { const q = z - cam[2]; return [((.5 + foc * (x - cam[0]) / q / (GW / GH)) * GW - pan) / CW * W, H * (1 - hor - foc * (y - cam[1]) / q)]; };
  const bell = (v, a, b, f) => Math.min(span(v, a, a + f), 1 - span(v, b - f, b));
  // the attacker: in through the gate, two shut doors, then the open one. It backs off to the gate, and that is when the
  // door is closed: your team did that, not the attacker's visit. It comes back, the door holds, and it goes
  const IN = [[-34, 26], [-22, 28.6], [-10, 30.8], [-3.2, 34.4], [-4.2, 39], [-9.4, 40.2]], M1 = [[-9.4, 40.2], [-6, 39], [0, 39.2], [4.6, 40.2]], M2 = [[4.6, 40.2], [6.6, 39.2], [10.6, 38.8], [13.7, 39.9]];
  const BACK = [[13.7, 39.9], [11, 38.6], [3, 38.8], [-2.7, 36.6], [-1.6, 32], [1.2, 28.8]], AGAIN = [[1.2, 28.8], [-1.8, 32], [-2.7, 36.8], [3, 39], [10.4, 38.6], [13.6, 39.7]], OUT = [[13.6, 39.7], [10, 38.5], [2, 38.8], [-2.8, 37], [-3.4, 32.5], [2, 27], [16, 22]];
  const LEGS = [[.548, .620, along(IN)], [.640, .676, along(M1)], [.696, .730, along(M2)], [.754, .806, along(BACK)], [.850, .890, along(AGAIN)], [.914, .964, along(OUT)]];
  const TRIED = [is(3, 1.6), is(2, .5)], SHUT = [.814, .834, .844, .854], HELD = .891;
  const frame = (t, dt) => {
    if (tiles < TILES * 1.25) { shape(pace = dt > .028 ? Math.max(1, pace >> 1) : Math.min(5, pace + 1)); if (tiles < TILES * 1.25) return; } canvas.style.visibility = "";
    T += (read(box) - T) * (1 - Math.exp(-dt * 6)); const phone = W < 700, idle = 1 - span(T, .010, .030), dusk = bell(T, .010, .062, .020), S = new Float32Array(N * 4), L = new Float32Array(12), C = new Float32Array(12);
    // our light: before anyone scrolls it walks the front street by itself; then night falls, and it goes through the whole town
    const walk = (t * .015 + .045) % .30, s = idle > 0 ? walk : span(T, .052, .355), late = span(T, .966, .982); again = late ? (again + dt * .016) % 1 : .012; const me = round.at(late ? again : s), ends = (v, a) => span(v, 0, .015) * (1 - span(v, a - .015, a)), glow = late ? late * ends(again, 1) : idle > 0 ? idle * ends(s, .30) : span(T, .046, .056) * (1 - span(T, .365, .39));
    let n = 0; on.forEach((v, i) => { const lit = idle > 0 ? (() => { const d = (s - when[i] + .30) % .30; return when[i] < .30 && d < .27 ? 1 - span(d, .22, .27) : 0; })() : s >= when[i] - .004 || T > .37 ? 1 : 0; on[i] += (lit - v) * (1 - Math.exp(-dt * (lit > v || dusk > 0 ? 9 : 2.2))); if (T > .05 && (s >= when[i] - .004 || T > .37)) n++; });
    if (T < .03) counting = false; else if (T > .075 || Math.max(...on) < .06 && T > .044) counting = true;
    // every closing is teal, and the rest of that house keeps its lamps low while it lasts
    const calm = mix(1, .62, bell(T, .385, .80, .04)), lure = bell(T, .728, .770, .014), shut = LEFT.map((_, k) => span(T, SHUT[k], SHUT[k] + .016)), teal = new Float32Array(N), hush = {};
    LEFT.forEach(([i], k) => { teal[i] = k ? bell(T, SHUT[k] + .008, SHUT[k] + .034, .008) : Math.max(bell(T, SHUT[0] + .009, .866, .010), bell(T, HELD + .006, HELD + .040, .008)); }); TRIED.forEach((i, k) => { const a = LEGS[k][1]; teal[i] = bell(T, a - .002, a + .022, .007); }); OPEN.forEach((o, i) => { hush[o[0]] = Math.max(hush[o[0]] || 0, teal[i]); });
    for (let i = 0; i < N; i++) { const k = LEFT.findIndex((x) => x[0] === i), flick = .80 + .30 * ((i * .618) % 1) + .05 * Math.sin(t * (2.1 + i % 5) + i * 2.4) * Math.sin(t * 1.3 + i), up = Math.max(on[i], i === TARGET ? idle : 0) * (1 - dusk), gone = k < 0 ? 1 : shut[k];
      const red = up * (1 - span(gone, 0, .8)) * 1.35 * (.92 + .08 * Math.sin(t * 3 + i)) * (i === TARGET ? 1 + 1.3 * lure : 1), warm = up * span(gone, .6, 1) * (k < 0 ? calm : 1) * (1 - .75 * hush[OPEN[i][0]]) * (1 - teal[i]), cool = teal[i] * 1.15;
      S.set([(1.5 * red + 1.55 * warm + .04 * cool) * flick, (.085 * red + .80 * warm + 1.05 * cool) * flick, (.055 * red + .30 * warm + .86 * cool) * flick, 1 - gone], i * 4); }
    if (glow > 0) { L.set([me[0], ground(...me) + 1.25, me[1], 0], 0); C.set([.05 * 12 * glow, .95 * 12 * glow, .78 * 12 * glow, 700], 0); }
    // a teal lamp over the door that was closed, while the closing lasts
    if (teal[TARGET] > 0) { const p = SPOT[TARGET], k = 7.5 * teal[TARGET]; L.set([p.x + p.nx * 1.5, p.y + 1.7, p.z + p.nz * 1.5, 1], 8); C.set([.04 * k, .95 * k, .78 * k, 300], 8); }
    // the attacker
    let him = null, fear = 1; if (T > .54 && T < .985) { him = LEGS[0][2].at(0); LEGS.forEach(([a, b, way]) => { if (T >= a) him = way.at(ease(span(T, a, b))); }); [LEGS[0][1], LEGS[1][1], LEGS[2][1], HELD].forEach((b, i) => { const k = i === 2 ? bell(T, b, b + .026, .007) : bell(T, b - .002, b + .010, .005); if (k > 0) him = [him[0] + Math.sin(t * 9) * .08 * k, him[1] + (i === 2 ? 1.5 : .9) * k]; });
      fear = span(T, .540, .560) * (1 - .55 * lure) * (1 - span(T, .950, .972)) * (1 - .5 * bell(T, .790, .866, .016)) * (1 - .72 * Math.max(bell(T, .622, .644, .007), bell(T, .678, .700, .007), bell(T, HELD + .006, .942, .009))); }
    if (idle > 0 && !him) { const a = t * .26 + 1.1; him = phone ? [5 + 7.5 * Math.sin(a), 27.4 + 2.2 * Math.sin(a * 2)] : [-10 + 11 * Math.sin(a), 30.6 + 1.3 * Math.sin(a * 2)]; fear = idle * .85; }
    if (him && fear > 0) { L.set([him[0], ground(...him) + 1.15, him[1], 0], 4); const f = fear * (.93 + .07 * Math.sin(t * 7) * Math.sin(t * 4.1)); C.set([1.5 * 9 * f, .075 * 9 * f, .05 * 9 * f, 520], 4); }
    // where the picture looks: a phone sees part of the town at a time, and follows what matters
    { const eye = T < .04 ? 8.5 : T < .37 ? me[0] : T < .54 ? mix(13, -10.5, ease(span(T, .445, .490))) : T < .755 && him ? him[0] + 2 * span(T, .64, .70) : 8, q = (T < .37 && T > .04 ? me[1] : 42) - cam[2]; const to = clamp((.5 + foc * (eye - cam[0]) / q / (GW / GH)) * GW - CW / 2, 0, GW - CW - 1); pan = pan < 0 || dt === 0 || dt > .04 ? to : pan + (to - pan) * (1 - Math.exp(-dt * 2.4)); if (GW - CW < 2) pan = 0; }
    const door = 1 - shut[0];
    // light it, soften the bright parts, and finish it like film
    put(pShow); gl.bindFramebuffer(gl.FRAMEBUFFER, G.film.f); gl.viewport(0, 0, CW, CH); feed(pShow, ["G0", "G1", "G2", "W0", "W1"], [...G.shape.x, ...G.lit.x]); gl.uniform2f(pShow.u("off"), Math.floor(pan), 0); gl.uniform1f(pShow.u("t"), t % 900); gl.uniform1f(pShow.u("door"), door); gl.uniform1f(pShow.u("night"), 1 - .54 * dusk); gl.uniform1f(pShow.u("wheel"), -.62 * ease(span(T, .010, .062))); gl.uniform3fv(pShow.u("smoke"), smoke.flat()); gl.uniform3f(pShow.u("moon"), ...MOON); gl.uniform4fv(pShow.u("S"), S); gl.uniform4fv(pShow.u("L"), L); gl.uniform4fv(pShow.u("C"), C); gl.uniform4fv(pShow.u("OP"), OP); gl.uniform4fv(pShow.u("ON"), ON); drawShow();
    pSoft.use(); const soften = (from, to, dx, dy, cut) => { gl.bindFramebuffer(gl.FRAMEBUFFER, to.f); gl.viewport(0, 0, to.w, to.h); feed(pSoft, ["I"], [from.x[0]]); gl.uniform2f(pSoft.u("d"), dx, dy); gl.uniform1f(pSoft.u("cut_"), cut); drawSoft(); };
    soften(G.film, G.n2, 1 / CW, 1 / CH, 1); soften(G.n2, G.n1, 1 / G.n1.w, 0, 0); soften(G.n1, G.n2, 0, 1 / G.n1.h, 0); soften(G.n2, G.n3, 1 / G.n3.w, 0, 0); soften(G.n3, G.n4, 0, 1 / G.n3.h, 0);
    pFilm.use(); gl.bindFramebuffer(gl.FRAMEBUFFER, null); gl.viewport(0, 0, canvas.width, canvas.height); feed(pFilm, ["I", "N1", "N2"], [G.film.x[0], G.n2.x[0], G.n4.x[0]]); gl.uniform2f(pFilm.u("px"), 1 / CW, 1 / CH); gl.uniform1f(pFilm.u("slip"), (pan % 1) / CW); gl.uniform1f(pFilm.u("t"), t % 900); drawFilm();
    // names
    g.setTransform(D, 0, 0, D, 0, 0); g.clearRect(0, 0, W, H); const say = (text, x, y, v) => { if (v <= 0) return; g.font = `600 ${phone ? 14 : 17}px ${FONT}`; const w = g.measureText(text).width / 2 + 10; g.textAlign = "center"; g.fillStyle = `rgba(255,255,255,${v})`; g.shadowColor = "#000"; g.shadowBlur = 12; x = clamp(x, w, W - w); g.fillText(text, x, y); g.fillText(text, x, y); g.shadowBlur = 0; };
    // each name sits on the wall right above its own opening
    const above = (i) => { const p = SPOT[i], [x, y] = see(p.x, p.y + p.h, p.z); return [x, y - (phone ? 9 : 14)]; };
    LEFT.forEach(([i, name], k) => { const [x, y] = above(i); say(name, x, y, bell(T, .388 + k * .012, .545, .016) * span(Math.min(x, W - x), 8, 40)); });
    say("Closed", ...above(TARGET), bell(T, .824, .884, .008));
    if (n !== told) { told = n; figure.textContent = n; } box.classList.toggle("counting", counting && T < .54); const area = T < .05 || T > .54 ? -1 : T > .375 ? 6 : SPOT[order[Math.min(N - 1, Math.max(0, n - 1))][1]].area; marks.forEach((m, i) => { m.classList.toggle("on", i === area); m.classList.toggle("done", i < area); });
    const now = T < .036 ? 0 : T < .375 ? 1 : T < .540 ? 2 : T < .786 ? 3 : 4; if (now !== shown) { shown = now; beats.forEach((b, i) => b.classList.toggle("on", i === now)); }
  };
  canvas.style.visibility = "hidden";
  return { size(w, h, dpr) { W = w; H = h; D = dpr; const as = w / h; over.width = canvas.width; over.height = canvas.height; wide = as < 1.25 ? Math.max(1.05, 1.24 / as) : 1.05; hor = as < 1.25 ? .575 : .66; foc = as < 1.25 ? 1.24 : Math.max(1.46, 1.46 * Math.min(as, 1.95) / 1.73); cam = as < 1.25 ? [0, 14.5, -11] : [0, 13.5, -6]; build(); }, frame };
});

})();
