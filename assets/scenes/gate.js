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

// Conditional Access: one great wooden gate across a canyon, on a night road. Everyone who comes to sign in is a small
// lantern on that road. While the policy only reports, the gate hangs open: a teal lamp marks who would be stopped, and
// they walk in all the same, the attacker (red) too. Your team sorts out its own two, lets the gate down, and then the red
// light finds it shut while your people go in by the small door. What closes the gate is Microsoft's Conditional Access.
// Like How it works, the land is worked out once, in tiles, and every frame only lights it. The gate, its wheel and the
// lanterns are drawn fresh each time, and the light that comes through the opening is cut by the gate's own edge.

// the steps, as parts of the scroll: the title, it only reports, who it would stop, sorting those out, the gate comes down
const STEPS = [.03, .19, .38, .55];
// who comes along the road, in turn: the attacker, people, and two of your own that still sign in the old way
const COMING = ["red", "you", "copier", "you", "dispatch", "you"];
const NAMES = { red: "Attacker", copier: "Office copier", dispatch: "Dispatch PC" };
// the gate: half its width, its height, how far it is lifted; the small door: half its width, its height
const HALF = 4.9, TALL = 7, LIFT = 5.6, DOOR = [.78, 2.55];
// what stands about: boulders (x, z, size) and cactuses (x, z, height, which way)
const STONES = [[-7.4, -5.2, 1.25], [-9.6, -8.6, .8], [6.9, -8.4, .95], [4.7, -13.6, .62], [-3.3, -10.4, .5], [9.9, -5.4, 1.5], [-10.4, -13.2, .95], [1.9, -17.2, .42], [-6.2, -2.2, .7], [11.6, -10.6, .7]];
const CACTI = [[-8.6, -15.2, 3.3, 1], [8.7, -12.2, 4.3, -1]];
// the customer's lamps inside, and the lamp that marks people
const INSIDE = [[3.75, 3.3, 4.4], [-5.2, 3.6, 15.2]], MARKER = [-4.55, 4.35, -1.85], SECOND = [4.75, 4.35, -1.85], WHEEL = [7.55, 1.55, -2.3];
const roadX = (z) => { const u = clamp(-z, 0, 30); return u * (.3667 + u * (-.0229 - .000521 * u)); }, bendX = (z) => { const k = Math.max(z - 5, 0); return k < 9 ? -.055 * k * k : -4.455 - .99 * (k - 9); };
const f1 = (n) => { const s = String(+n.toFixed(4)); return s.includes(".") ? s : s + "."; }, v3 = (a) => `vec3(${a.map(f1).join(", ")})`, v4 = (a) => `vec4(${a.map(f1).join(", ")})`;

scene("gate", async (canvas, box) => {
  const over = document.createElement("canvas"); canvas.after(over); over.className = "scene-canvas"; over.setAttribute("aria-hidden", "true"); const g = over.getContext("2d"), gl = gl2(canvas);
  if (!gl.getExtension("EXT_color_buffer_float") && !gl.getExtension("EXT_color_buffer_half_float")) throw new Error("no float targets");
  const LAND = `${NOISE}
in vec2 v; uniform vec2 res; uniform float hor, foc, mid; uniform vec3 cam;
const float HALF = ${f1(HALF)}, TALL = ${f1(TALL)}; const vec3 W1 = ${v3(INSIDE[0])}, W2 = ${v3(INSIDE[1])}, MARKER = ${v3(MARKER)}, SECOND = ${v3(SECOND)}, WHEEL = ${v3(WHEEL)};
const vec3 STONE[${STONES.length}] = vec3[](${STONES.map(v3).join(", ")});
const vec4 POLE[4] = vec4[](${[...CACTI.map(([x, z, h]) => [x, z, h * .075, h]), [-5.42, -.1, .62, 14], [5.42, -.1, .62, 14]].map(v4).join(", ")});
vec3 ray(vec2 v) { return normalize(vec3((v.x - mid) * res.x / res.y, v.y - hor, foc)); }
float road(float z) { float u = clamp(-z, 0., 30.); return u * (.3667 + u * (-.0229 - .000521 * u)); }
float bend(float z) { float k = max(z - 5., 0.); return k < 9. ? -.055 * k * k : -4.455 - .99 * (k - 9.); }`;
  const SHAPE = `${LAND}
float smax(float a, float b, float k) { float h = clamp(.5 + .5 * (a - b) / k, 0., 1.); return mix(b, a, h) + k * h * (1. - h); }
float smin(float a, float b, float k) { return -smax(-a, -b, k); }
float brick(vec3 p, vec3 b, float r) { vec3 q = abs(p) - b + r; return length(max(q, 0.)) + min(max(q.x, max(q.y, q.z)), 0.) - r; }
float stick(vec3 p, vec3 a, vec3 b, float r) { vec3 pa = p - a, ba = b - a; return length(pa - ba * clamp(dot(pa, ba) / dot(ba, ba), 0., 1.)) - r; }
float ball(vec3 p, vec3 r) { float k = length(p / r); return k * (k - 1.) / length(p / (r * r)); }
float wave(vec3 p) { return noise(p.xy + p.z * .7) * .5 + noise(p.zy * 1.1 + p.x * .6 + 9.) * .5; }
float beside(vec2 p) { return abs(p.x - road(p.y)); }
float land(vec2 p) { float off = smoothstep(1.6, 6., p.y > 0. ? 0. : beside(p)), h = .016 * p.y; h += off * (.95 * noise(p * vec2(.16, .22) + 4.) + .30 * noise(p * .55) - .35); return h + .05 * noise(p * 1.3) - .06 * smoothstep(1.7, .6, p.y > 0. ? 9. : beside(p)); }
// table mountains far behind: where, how wide, how high
const vec4 HILL[3] = vec4[3](vec4(70., 190., 30., 44.), vec4(142., 230., 44., 66.), vec4(34., 280., 30., 54.));
float far_(vec2 p) { float h = 0.; if (p.y < 90.) return h; for (int i = 0; i < 3; i++) { vec4 m = HILL[i]; vec2 q = p - m.xy; float d = length(q * vec2(1., 1.2)) / m.z; if (d > 1.7) continue; float a = atan(q.y, q.x); d += (noise(vec2(a * 2.6 + float(i) * 9., 1.)) - .5) * .4 + (noise(vec2(a * 9., 4.)) - .5) * .12; h = max(h, m.w * (.14 * smoothstep(1.25, .98, d) + .60 * smoothstep(1., .95, d) + .26 * smoothstep(.80, .75, d))); } return h; }
// the canyon: a wall that opens toward us like a funnel, and the way through it, worn smooth by water
float bed(float s) { float i = floor(s), f = s - i; return mix(hash(vec2(i, 1.)), hash(vec2(i + 1., 1.)), smoothstep(.80, 1., f)); }
float cliff(vec3 p) { vec2 q = p.xz; float x = q.x, y = p.y, in_ = smoothstep(.5, 4.5, q.y);
  float outer = (-(x < 0. ? .78 * max(-x - 5.6, 0.) : .40 * max(x - 5.6, 0.)) - q.y) / 1.2 + .4, slope = q.y > 5. ? .11 * min(q.y - 5., 9.) : 0.;
  float wide = mix(5.7, 4.5, in_), inner = (wide - abs(x - bend(q.y))) / sqrt(1. + slope * slope);
  float s = y + 1.7 * noise(q * .10) + .5 * noise(q * .45), flute = (noise(q * .20 + 3.) - .5) * 4.4 + (noise(q * .62 + 8.) - .5) * 1.1;
  float along = dot(q, x < 0. ? vec2(.78, .61) : vec2(.93, -.37)) + .5 * noise(q * .9 + y * .2), split = abs(noise(vec2(along * .55 + noise(p.xy * .7) * .5, y * .11 + 47.)) - .5), slab_ = noise(vec2(along * .8 + 31., floor(s * .42) * 3.7 + 12.));
  float rough = flute + (bed(s * .42) - .4) * mix(1.5, .4, smoothstep(9.5, 12., y)) + (bed(s * 1.35 + 73.) - .5) * .50 * smoothstep(12.5, 9., y) + (smoothstep(.3, .7, slab_) - .5) * .8 * smoothstep(12.5, 9., y) - .13 * smoothstep(.022, .0, split) * smoothstep(12.5, 9., y) + (wave(p * .8 + 3.) - .5) * 1.3 + (wave(p * 2.1) - .5) * .62 + (wave(p * 5.) - .5) * .20 + .10 * y + 1.2 * smoothstep(6.4, 7., s) + 1.4 * smoothstep(11.6, 12.1, s);
  float w = y * .62 + 2.4 * noise(q * .16 + 2.) + q.y * .28, worn = .62 * sin(w) + .30 * sin(w * 2.3 + 1.7 + q.y * .3) + .13 * sin(w * 5.1 + noise(q * .5) * 4.) + .07 * y;
  float d = smax(outer + rough * mix(1., .0, in_ * .9) * smoothstep(5.4, 8.5, abs(x)), inner + worn * in_ + .05 * y * (1. - in_), .9);
  if (x > 8. && x < 13.) { vec3 f = p - vec3(10.4, 5.3, -1.4); d -= .7 * exp(-dot(f, f) * .55); } // a hollow that caught the light badly
  float top = 14.6 + 10.5 * smoothstep(-6.5, -13., x) - 2.6 * smoothstep(7., 12., x) + 4.6 * smoothstep(15.5, 21., x) + (noise(q * .23 + 5.) - .5) * 3.2 + (noise(q * .8) - .5) * .9; return smax(d, y - top, .5); }
float saguaro(vec3 q, float u, float f) { vec3 p = vec3(q.x * f, q.yz); float r = u * .062, d = length(vec3(p.x, p.y - clamp(p.y, -1., u), p.z)) - r; d = min(d, stick(p, vec3(0., u * .42, 0.), vec3(u * .19, u * .46, 0.), u * .040)); d = min(d, stick(p, vec3(u * .19, u * .46, 0.), vec3(u * .20, u * .78, 0.), u * .048)); d = min(d, stick(p, vec3(0., u * .32, 0.), vec3(-u * .16, u * .36, 0.), u * .036)); d = min(d, stick(p, vec3(-u * .16, u * .36, 0.), vec3(-u * .17, u * .62, 0.), u * .043)); return d - .003 * u * sin(atan(q.z, q.x) * 11.); }
// the frame the gate hangs in, the stand of its wheel, and what the lamps hang from
float timber(vec3 p) { vec3 m = vec3(abs(p.x), p.yz); float grain = (noise(vec2(p.y * .7, p.x * 7. + p.z * 5.)) - .5) * .05, cross_ = (noise(vec2(p.x * .7, p.y * 7. + p.z * 5.)) - .5) * .05;
  float d = brick(m - vec3(HALF + .52, 6.9, -.1), vec3(.52, 7.3, .68), .10) + grain; d = min(d, brick(p - vec3(0., 14.0, -.1), vec3(7.3, .50, .56), .10) + cross_); d = min(d, brick(m - vec3(HALF + .52, 13.4, -.1), vec3(.80, .18, .80), .05));
  d = min(d, brick(m - vec3(HALF + .52, .25, -.1), vec3(.86, .55, .95), .12));
  vec3 a = m - vec3(4.0, 12.55, -.1); a.xy = mat2(.7071, -.7071, .7071, .7071) * a.xy; d = min(d, brick(a, vec3(1.35, .20, .26), .05));
  d = min(d, max(abs(length(p.xy - vec2(sign(p.x) * 3.2, 13.25)) - .20) - .12, abs(p.z + .1) - .16));
  vec3 w = p - WHEEL; if (length(w) < 4.) { vec3 k = vec3(w.x, w.y, w.z - .55); d = min(d, stick(k, vec3(-.75, -1.8, .15), vec3(0., .15, 0.), .12)); d = min(d, stick(k, vec3(.75, -1.8, .15), vec3(0., .15, 0.), .12)); d = min(d, stick(w, vec3(0., 0., -.1), vec3(0., 0., 1.2), .22)); d = min(d, stick(w, vec3(-.7, -1.8, 1.25), vec3(0., .1, 1.15), .11)); d = min(d, stick(w, vec3(.7, -1.8, 1.25), vec3(0., .1, 1.15), .11)); }
  return d; }
float iron(vec3 p) { vec3 m = vec3(p.x < 0. ? p.x : -p.x + .2, p.yz); float d = stick(m, vec3(-HALF - .1, 5.15, -.7), vec3(MARKER.x, 5.05, MARKER.z), .05); d = min(d, stick(m, vec3(-HALF - .1, 4.3, -.7), vec3(MARKER.x - .15, 5.0, MARKER.z + .3), .035)); d = min(d, stick(m, vec3(MARKER.x, 5.05, MARKER.z), MARKER + vec3(0., .3, 0.), .018));
  d = min(d, stick(p, W1 + vec3(1.4, .75, .2), W1 + vec3(0., .7, 0.), .05)); d = min(d, stick(p, W1 + vec3(0., .7, 0.), W1 + vec3(0., .25, 0.), .02)); return min(d, stick(p, vec3(HALF + 1.7, 13.9, -.75), WHEEL + vec3(.2, .1, .75), .045)); }
// what: 0 sand, 1 rock, 2 wood, 3 boulder, 4 cactus, 5 brush, 6 iron and rope
float map(vec3 p, out float what) { float g = land(p.xz) + far_(p.xz), d = (p.y - g) * (p.z > 80. ? .3 : .85); what = p.z > 80. ? 1. : 0.;
  if (p.z < 60. && p.y < 30.) { float c = cliff(p) * .40; if (c < d) { what = 1.; } d = smin(d, c, .5); }
  if (p.y - g < 1.2 && p.z < 1. && p.z > -30.) { vec2 c = floor(p.xz / 1.5), f = p.xz - (c + .5) * 1.5; float k = hash(c + 3.); if (k > .58 && beside(p.xz) > 1.2) { float z = .05 + .20 * pow(hash(c + 8.), 3.), s = ball(vec3(f.x + (hash(c) - .5) * .9, p.y - g - z * .25, f.y + (hash(c + 1.) - .5) * .9), z * vec3(1.35, .62, 1.)) + (wave(p * 6.) - .5) * z * .7; s *= .8; if (s < d) { d = s; what = 3.; } }
    c = floor(p.xz / 3.4); f = p.xz - (c + .5) * 3.4; k = hash(c + 13.); if (k > .66 && beside(p.xz) > 2.6) { float z = .16 + .34 * hash(c + 18.); vec3 q = vec3(f.x + (hash(c + 2.) - .5) * 1.8, p.y - g - z * .45, f.y + (hash(c + 4.) - .5) * 1.8); float s = (ball(q, z * vec3(1.35, .9, 1.35)) + (noise(q.xy * 13. + q.z * 9.) + noise(q.zy * 21. + q.x * 15.) * .7 - .8) * .26) * .6; if (s < d) { d = s; what = 5.; } } }
  for (int i = 0; i < ${STONES.length}; i++) { vec3 b = STONE[i], q = vec3(p.x - b.x, p.y - land(b.xy) - b.z * .42, p.z - b.y); float f = length(q) - b.z * 1.5; if (f > .6) { d = min(d, f); continue; } float s = (ball(q, b.z * vec3(1.15, .82, 1.)) + (wave(q * 1.6 / b.z + b.x) - .5) * b.z * .55 + (wave(q * 4.2 + b.y) - .5) * .12) * .7; if (s < d) { d = s; what = 3.; } }
  ${CACTI.map(([x, z, h, f]) => `{ vec3 q = p - vec3(${f1(x)}, 0., ${f1(z)}); q.y -= land(vec2(${f1(x)}, ${f1(z)})); float f = length(q - vec3(0., ${f1(h / 2)}, 0.)) - ${f1(h * .66)}; if (f > .5) d = min(d, f); else { float s = saguaro(q, ${f1(h)}, ${f1(f)}); if (s < d) { d = s; what = 4.; } } }`).join("\n  ")}
  float f = length(max(abs(p - vec3(1.2, 7., -.8)) - vec3(8.6, 8.2, 2.8), 0.)); if (f > .8) d = min(d, f); else { float t = timber(p); if (t < d) { d = t; what = 2.; } t = iron(p); if (t < d) { d = t; what = 6.; } }
  if (p.z > 1. && p.z < 9.) { float t = iron(p); if (t < d) { d = t; what = 6.; } }
  return d; }
`;
  const [pShape, pShow, pSoft, pFilm] = await Promise.all([program(gl, QUAD, `${SHAPE}
layout(location = 0) out vec4 a0; layout(location = 1) out vec4 a1; layout(location = 2) out vec4 a2; uniform vec3 moon;
// One loop does it all, in turns, so the land is written into the program once: walk to the surface, halve the last step far
// away, its slope (4 looks), what stands close by (6), and what stands in the way of the moon and of the two lamps inside
void main() { vec3 ro = cam, rd = ray(v), p = vec3(0.), n = vec3(0.), o = p, to = moon, at = ro + rd * 8.; float t = 8., k = 8., e = 0., ao = 0., s = 1., w = 0., what = 0., reach = 40.; vec3 lit = vec3(0.); int turn = 0, c = 0, which = 0;
  for (int i = 0; i < 560; i++) { float kind, d = map(at, kind); c++;
    if (turn == 0) { if (d < .0004 * t || c > 300) { turn = 1; c = 0; at = ro + rd * (k + t) * .5; continue; } k = t; t += max(d, .0008 * t); if (t > 420.) break; at = ro + rd * t; }
    else if (turn == 1) { float m = (k + t) * .5; if (d < .0004 * t) t = m; else k = m; if (c > 4) { turn = 2; c = 0; at = ro + rd * t; } else at = ro + rd * (k + t) * .5; }
    else if (turn == 2) { what = kind; p = at; e = .0007 * t * mix(1., 7., smoothstep(80., 140., t)); turn = 3; c = 0; at = p + vec3(e, -e, -e); }
    else if (turn == 3) { n += (c == 1 ? vec3(1., -1., -1.) : c == 2 ? vec3(-1., -1., 1.) : c == 3 ? vec3(-1., 1., -1.) : vec3(1.)) * d; at = p + e * (c == 1 ? vec3(-1., -1., 1.) : c == 2 ? vec3(-1., 1., -1.) : vec3(1.)); if (c > 3) { n = normalize(n); turn = 4; c = 0; w = .14; at = p + n * w; } }
    else if (turn == 4) { ao += max(0., w - d * 1.5) / w * (.34 - float(c - 1) * .035); w *= 1.8; at = p + n * w; if (c > 5) { turn = 5; c = 0; o = p + n * .05; w = .10; at = o + to * w; } }
    else { s = min(s, .5 + .5 * d / (.040 * w + .012)); if (s < 0. || c > 46 || w > reach) { lit[which] = smoothstep(0., 1., max(s, 0.)); which++; if (which > 2) break; vec3 l = (which == 1 ? W1 : W2) - o; reach = length(l) - .35; to = l / (reach + .35); s = 1.; c = 0; w = .10; at = o + to * w; if (dot(n, to) < -.1 || reach > 46.) { s = -1.; } continue; } w += clamp(d * 1.2, .07, 2.); at = o + to * w; } }
  if (t > 420.) { a0 = vec4(0., 0., -1., 0.); a1 = a2 = vec4(0.); return; }
  ao = clamp(1. - ao, 0., 1.); float near = exp(-t * .012), in_ = smoothstep(.5, 4.5, p.z);
  // grain and cracks too fine for the walk
  if (what < 3.5) { vec2 c = vec2(.03 + .0006 * t, 0.); vec3 f; if (what < .5) { float r = exp(-max(t - 12., 0.) * .05) * smoothstep(1.2, 3., p.z > 0. ? 0. : beside(p.xz)); vec2 q = p.xz; 
#define RIP(q) (sin(q.y * 8.5 + q.x * 5.5 + noise(q * .8) * 6.) * .5 + noise(q * 9.) * .7)
      f = vec3(RIP((q + c.xy)) - RIP((q - c.xy)), 0., RIP((q + c.yx)) - RIP((q - c.yx))) * mix(.12, .52, r); }
    else { vec3 q = p * (what < 1.5 ? vec3(1.6, 3.4, 1.6) : what < 2.5 ? vec3(7., .9, 7.) : vec3(4.6)); 
#define ROU(q) (noise(q.xy + q.z) + noise(q.zy * 2.3 + q.x) * .6 + noise(q.xz * 4.7 + q.y * 4.) * .35)
      vec3 u = vec3(.12, 0., 0.); f = vec3(ROU((q + u.xyy)), ROU((q + u.yxy)), ROU((q + u.yyx))) - ROU(q); f *= what < 1.5 ? mix(1.15, .24, in_) : what < 2.5 ? .8 : 1.25; }
    n = normalize(n - f * near); }
  if (p.z > 80.) n = normalize(vec3((noise(vec2(p.x * .16, 3.)) - .5) * 1.7 + (noise(vec2(p.x * .6, 9.)) - .5) * .7, n.y > .7 ? 1.2 : .12, -.8));
  vec3 alb;
  if (what < .5) { alb = mix(vec3(.56, .33, .19), vec3(.68, .43, .26), noise(p.xz * .35)) * (.84 + .14 * noise(p.xz * 2.2) + .20 * noise(p.xz * 19.) * near); float q = (p.z > 0. ? p.x - bend(p.z) : p.x - road(p.z)) + (noise(p.xz * .5) - .5) * .6, way = 1. - smoothstep(1.1, 2.4, abs(q) + (noise(p.xz * 1.4) - .5) * .8); alb = mix(alb, vec3(.60, .44, .30) * (.78 + .34 * noise(p.xz * 3.3)), way * .8); alb *= 1. - .30 * way * smoothstep(.34, .12, abs(abs(q) - .74)); }
  else if (what < 1.5 || what > 2.5 && what < 3.5) { float s = p.y * 1.5 + noise(p.xz * .10) * 2.6 + noise(p.xz * .6) * .5; alb = mix(vec3(.42, .19, .105), vec3(.62, .335, .20), smoothstep(.25, .75, noise(vec2(s, 3.)))) * (.78 + .24 * noise(vec2(s * 4.3, p.x * .15)) + .20 * noise(p.xz * 2.3 + p.y)); alb = mix(alb, vec3(.70, .45, .30), .45 * smoothstep(.62, .80, noise(vec2(s * .7, 21.)))); alb *= 1. - .42 * (1. - in_) * smoothstep(.55, .80, noise(vec2((p.x + p.z) * 1.1, p.y * .10 + 4.))); alb = mix(alb, vec3(.66, .35, .19) * (.86 + .22 * noise(vec2(p.y * 5. + p.z * 2., p.x))), in_ * .7); if (what > 2.) alb *= .72 + .34 * noise(p.xz * 5. + p.y * 7.); }
  else if (what < 2.5) { bool up = abs(p.x) > HALF && p.y < 13.4; alb = mix(vec3(.24, .155, .10), vec3(.38, .27, .19), noise(up ? vec2(p.x * 9. + p.z * 7., p.y * .8) : vec2(p.y * 9. + p.z * 7., p.x * .8))); }
  else if (what < 4.5) alb = vec3(.17, .21, .11); else if (what < 5.5) alb = vec3(.15, .15, .08) * (.5 + .9 * noise(p.xy * 7. + p.z * 5.)); else alb = vec3(.085, .07, .06);
  a0 = vec4(n.xy, t, what + (n.z > 0. ? 32. : 0.)); a1 = vec4(lit.x, ao, lit.yz); a2 = vec4(sqrt(alb), 1.); }`),
  program(gl, QUAD, `${LAND}
out vec4 o; uniform sampler2D G0, G1, G2; uniform float t, low, wick, spin, burst, mark, shut; uniform vec3 moon, glow; uniform vec4 beam; uniform vec4 L[14], C[14]; uniform vec2 K[14];
const vec3 WARM = vec3(1.42, .66, .23), TEAL = vec3(.05, .95, .78);
float brick(vec3 p, vec3 b, float r) { vec3 q = abs(p) - b + r; return length(max(q, 0.)) + min(max(q.x, max(q.y, q.z)), 0.) - r; }
// the gate: planks, three rails, two braces, iron bolts, and a small door that swings inward; then the wheel
float wood(vec3 p, out float what) { what = 0.; vec3 q = vec3(p.x, p.y - low, p.z); float id = floor(q.x / .613), x = q.x - (id + .5) * .613, h = hash(vec2(id, 3.)), top = TALL + .30 * hash(vec2(id, 9.)) - .22, hole = max(abs(q.x) - ${f1(DOOR[0])}, q.y - ${f1(DOOR[1])});
  float d = brick(vec3(x, q.y - top * .5, q.z - .05 * h), vec3(.293, top * .5, .12), .035); vec3 m = vec3(abs(q.x), q.yz); float ry = q.y < 2.1 ? .50 : q.y < 5.0 ? 3.55 : 6.05;
  d = min(d, brick(vec3(q.x, q.y - ry, q.z + .22), vec3(HALF, .23, .13), .035)); vec2 a = m.xy - vec2(4.55, .75), b = vec2(-3.45, 5.1); float l = clamp(dot(a, b) / dot(b, b), 0., 1.); d = min(d, max(length(a - b * l) - .20, abs(q.z + .19) - .11));
  d = max(d, -hole - .02); d = min(d, max(max(abs(q.x) - ${f1(DOOR[0] + .20)}, q.y - ${f1(DOOR[1] + .22)}), max(-hole, abs(q.z + .16) - .22)));
  { float bx = mod(q.x + .306, .613) - .306; float s = length(vec3(bx, q.y - ry, q.z + .35)) - .055; if (s < d && (ry > 1. || abs(q.x) > ${f1(DOOR[0])})) { d = s; what = 1.; } }
  { float an = 1.75 * wick, c = cos(an), s = sin(an); vec2 e = vec2(q.x + ${f1(DOOR[0])}, q.z + .04); e = vec2(c * e.x + s * e.y, -s * e.x + c * e.y); vec3 f = vec3(e.x - ${f1(DOOR[0])}, q.y - ${f1(DOOR[1] / 2)}, e.y); float l = brick(f, vec3(${f1(DOOR[0] - .025)}, ${f1(DOOR[1] / 2 - .02)}, .07), .02); l = min(l, brick(vec3(f.x, abs(f.y) - .82, f.z + .09), vec3(.70, .11, .05), .02)); if (l < d) { d = l; what = 2.; } }
  { vec3 r = vec3(abs(q.x) - 3.2, 0., q.z + .1); float s = max(length(r.xz) - .055, max(q.y + low - 13.2, TALL - .5 - q.y)); if (s < d) { d = s; what = 1.; } }
  vec3 w = p - WHEEL; if (length(w) < 2.2) { float c = cos(spin), s = sin(spin); w.xy = mat2(c, s, -s, c) * w.xy; float r = length(w.xy), an = mod(atan(w.y, w.x) + .3927, .7854) - .3927; vec2 z = r * vec2(cos(an), sin(an)); float e = max(max(abs(r - .92) - .07, abs(w.z) - .09), -9.); e = min(e, max(max(abs(z.y) - .042, z.x - 1.32), abs(w.z) - .05)); e = min(e, max(r - .20, abs(w.z) - .16)); if (e < d) { d = e; what = 3.; } }
  return d; }
vec2 slab(vec3 rd, vec3 c, vec3 h) { vec3 a = (c - h - cam) / rd, b = (c + h - cam) / rd, lo = min(a, b), hi = max(a, b); return vec2(max(lo.x, max(lo.y, lo.z)), min(hi.x, min(hi.y, hi.z))); }
// how much of a lamp at l reaches p past the gate: through the opening, over the top, or by the small door
float past(vec3 p, vec3 l, float R) { if (p.z < 0. == l.z < 0.) return 1.; float f = p.z / (p.z - l.z); vec3 c = mix(p, l, f); float w = .03 + R * f, side = smoothstep(w, -w, abs(c.x) - HALF); float open_ = smoothstep(w, -w, c.y - low) + smoothstep(-w, w, c.y - low - TALL) * smoothstep(w, -w, c.y - 13.4);
  open_ = max(open_, smoothstep(w, -w, abs(c.x + (1. - wick) * ${f1(DOOR[0])}) - ${f1(DOOR[0])} * wick) * smoothstep(w, -w, c.y - low - ${f1(DOOR[1])}) * smoothstep(0., .2, wick)); return side * min(open_, 1.); }
float stones(vec3 p, vec3 l) { vec3 d = l - p; float D = length(d), s = 1.; d /= D; if (p.y < 5.) for (int i = 0; i < ${STONES.length}; i++) { vec3 b = STONE[i], q = vec3(b.x, b.z * .36, b.y) - p; float r = b.z * .92; float own = smoothstep(1.4, 2.3, dot(q, q) / (r * r)); if (own <= 0.) continue; float m = dot(q, d); if (m < 0. || m > D) continue; float h = length(q - d * m) / r, w = .05 + .22 * m / D; s = min(s, mix(1., smoothstep(1. - w, 1. + w, h), own)); }
  for (int i = 0; i < 4; i++) { vec4 b = POLE[i]; vec2 q = b.xy - p.xz; float m = dot(q, normalize(d.xz)), E = length(l.xz - p.xz); if (m < b.z * 1.5 || m > E) continue; float h = length(q - normalize(d.xz) * m) / b.z, w = .08 + .30 * m / E, y = mix(p.y, l.y, m / E); s = min(s, max(smoothstep(1. - w, 1. + w, h), smoothstep(b.w - .2, b.w + .2, y))); } return s; }
vec3 sky(vec3 rd) { float h = max(rd.y, 0.); return mix(vec3(.020, .018, .018), vec3(.0055, .0055, .007), smoothstep(0., .40, h)) + vec3(.045, .020, .010) * exp(-h * 9.) * smoothstep(-.6, .5, rd.x); }
float air(vec3 rd, float far_, vec3 l) { vec3 q = l - cam; float b = dot(q, rd), c = sqrt(max(dot(q, q) - b * b, .002)); return (atan((far_ - b) / c) + atan(b / c)) / c; }
vec3 light(vec3 p, vec3 n, vec4 m, float what, float moving) {
  // the ledges of the wall stand back behind the gate, but they are still outside: what is lit inside only reaches them through it
  bool in_ = p.z > 0. && abs(p.x - bend(p.z)) < 6.7 && !(p.z < 5. && p.x > HALF + 1.2 + p.z * .2); vec3 side = in_ || p.z < 0. ? p : vec3(p.xy, -.05);
  vec3 e = vec3(.42, .43, .46) * (moving > .5 ? 1.15 : p.z > 80. ? .30 : what < .5 ? .52 : .74) * max(dot(n, moon), 0.) * m.x + vec3(.020, .019, .021) * (.5 + .5 * n.y) * m.y + vec3(.030, .026, .025) * m.y * max(-n.z, 0.);
  // the lamps inside, and the glow of the rock they light, which leaves by the same opening
  for (int k = 0; k < 2; k++) { vec3 l = k == 0 ? W1 : W2, d = l - p; float r2 = dot(d, d), f = max(dot(n, d) / sqrt(r2), 0.) * (k == 0 ? m.z : m.w); if (f > 0.) e += WARM * (k == 0 ? 9.5 : 17.) * (in_ ? 1. : .8) * f * (moving > .5 ? 1. : past(side, l, .30)) * stones(p + n * .05, l) / (1.2 + r2) * mix(.6, 1., m.y); }
  bool rock = what > .5 && what < 1.5 && !in_; vec3 bounce = WARM * .085 * glow.x + vec3(1.5, .075, .05) * glow.y * (rock ? .08 : 1.); if (in_) e += bounce * m.y * exp(-p.y * .10) * smoothstep(-.6, 2., p.z);
  else { float high = clamp(low, .02, 6.); vec3 c = vec3(0., high * .5, 0.) - side; float r2 = dot(c, c), a = HALF * 2. * high; e += bounce * 1.5 * a * max(-c.z * -1. / sqrt(r2), 0.) * max(dot(n, c) / sqrt(r2) * .8 + .2, 0.) / (r2 + a * .6) * mix(.4, 1., m.y); }
  vec3 ring = vec3(0.); float hush = 1.;
  for (int i = 0; i < 14; i++) { float far2 = K[i].y; if (far2 <= 0.) continue; if (rock && abs(L[i].w - 1.) < .1) far2 *= .25; vec3 l = L[i].xyz, d = l - p; float r2 = dot(d, d); if (r2 > far2) continue; float r = sqrt(r2), f = max(dot(n, d) / r, 0.); if (what < .5) f = mix(f, .5, .25); if (K[i].x > 0. && what < .5) { float z = length(d.xz), q = K[i].x * smoothstep(1.62, 1.48, z) * (.30 + .70 * smoothstep(.95, 1.45, z)); hush *= 1. - min(q * 1.5, .96); ring += TEAL * q * 2.0; } if (f <= 0.) continue;
    e += C[i].rgb * f * past(side, l, .10) * stones(p + n * .05, l) * smoothstep(far2, far2 * .35, r2) / (.35 + r2) * mix(.6, 1., m.y); }
  return e * hush + ring; }
void main() { ivec2 at = ivec2(gl_FragCoord.xy); vec2 uv = (vec2(at) + .5) / res; vec4 a = texelFetch(G0, at, 0), m = texelFetch(G1, at, 0); vec3 rd = ray(uv), col; float far_ = a.z < 0. ? 400. : a.z, what = mod(a.w, 32.), sky_ = 0.;
  // the wood that moves
  vec2 s1 = slab(rd, vec3(0., (low + 13.3) * .5, .5 * wick - .06), vec3(HALF + .02, (13.3 - low) * .5 + .02, .42 + .6 * wick)), s2 = slab(rd, WHEEL, vec3(1.36, 1.36, .24)); float kind = -1.; vec3 p, n; { bool h1 = s1.y > max(s1.x, 0.), h2 = s2.y > max(s2.x, 0.); if (h1 || h2) { float k = min(h1 ? s1.x : 1e3, h2 ? s2.x : 1e3), end = min(max(h1 ? s1.y : 0., h2 ? s2.y : 0.), far_), w; vec3 at_ = cam + rd * k, e = vec3(0.); int c = 0; n = vec3(0.);
    // walk to it, then four looks around it for its slope, in one loop so it is written into the program once
    for (int i = 0; i < 50; i++) { float d = wood(at_, w); if (kind < -.5) { if (d < .004) { kind = w; p = at_; } else { k += d * .92; at_ = cam + rd * k; if (k > end || i > 44) break; continue; } } else { n += e * d; if (++c > 3) break; } e = vec3(c == 0 || c == 3 ? 1. : -1., c == 2 || c == 3 ? 1. : -1., c == 1 || c == 3 ? 1. : -1.) * .012; at_ = p + e; } n = normalize(n + 1e-9); if (kind > -.5) { far_ = k; p = cam + rd * k; } } }
  vec3 alb; vec4 mm = m; float moving = 0.; if (kind > -.5) { vec3 q = vec3(p.x, p.y - low, p.z); float id = floor(q.x / .613), g = noise(vec2(q.x * 15. + id * 7., q.y * .9)) * .6 + noise(vec2(q.x * 44., q.y * 2.1 + id)) * .4; bool rail = p.z < -.26 && kind < .5; if (rail) g = noise(vec2(q.y * 15., q.x * .9)) * .6 + noise(vec2(q.y * 44., q.x * 2.)) * .4;
    alb = mix(vec3(.20, .130, .080), vec3(.50, .36, .25), g) * (rail ? .92 : .70 + .5 * hash(vec2(id, 5.))); alb *= 1. - .35 * smoothstep(1.2, .0, q.y) * step(kind, .5); if (kind > .5 && kind < 1.5) alb = vec3(.10, .085, .075); if (kind > 1.5 && kind < 2.5) alb *= 1.12; if (kind > 2.5) alb = vec3(.36, .25, .165) * (.7 + .5 * noise(p.xy * 9.));
    if (kind < 1.5) n = normalize(n - vec3(rail ? 0. : g - .5, rail ? g - .5 : 0., 0.) * .5); float ao = kind > 2.5 ? .9 : rail ? 1. : .72; mm = vec4(.85, ao, 1., 1.); what = 2.; moving = 1.; }
  else if (a.z < 0.) { col = sky(rd); sky_ = 1.; vec2 s = vec2((uv.x - .5) * res.x / res.y, uv.y - hor);
    vec2 q = rd.xz / (rd.y + .16); float cl = fbm(q * vec2(.55, 1.25) + vec2(t * .008, 1.5)); cl = smoothstep(.52, .88, cl) * smoothstep(.0, .12, rd.y); col = mix(col, vec3(.022, .021, .021), cl * .55);
    float an = .62 + t * .0022; vec2 c0 = s - vec2(.42, .30), w = mat2(cos(an), -sin(an), sin(an), cos(an)) * c0; float band = exp(-pow((w.x * .8 + w.y * .5) * 3.2, 2.)), dust = fbm(w * 5. + 3.), vis = smoothstep(.0, .10, s.y) * (1. - cl * .8);
    col += (vec3(.30, .28, .29) * smoothstep(.32, .85, dust) + vec3(.34, .22, .15) * smoothstep(.55, .9, dust) * .6) * band * .40 * vis;
    for (int k = 0; k < 3; k++) { float sc = 52. + 46. * float(k); vec2 c = floor(w * sc), f = fract(w * sc) - .5; float r = hash(c + float(k) * 31.), big = pow(hash(c + 7.), 16.); vec2 of = (vec2(hash(c + 1.), hash(c + 2.)) - .5) * .7; float d = length(f - of), tw = .72 + .28 * sin(t * (1.5 + r * 4.) + r * 40.); col += mix(vec3(.92, .95, 1.), vec3(1., .82, .62), hash(c + 5.)) * step(mix(.935, .80, band), r) * tw * (smoothstep(.15, .02, d) * (.20 + .5 * hash(c + 11.) + 1.6 * big) + exp(-d * 9.) * big * .5) * vis; } }
  else { p = cam + rd * a.z; n = vec3(a.xy, sqrt(max(0., 1. - dot(a.xy, a.xy))) * (a.w > 31.5 ? 1. : -1.)); alb = texelFetch(G2, at, 0).rgb; alb *= alb; }
  if (sky_ < .5) { col = alb * light(p, n, mm, what, moving); float fog = 1. - exp(-pow(far_ * .0042, 1.7)); col = mix(col, vec3(.022, .018, .016), fog * .85); }
  // dust in the light that comes out under the gate
  { float z0 = -13., z1 = min(5., cam.z + rd.z * far_); if (z1 > z0) { float w = (z1 - z0) / 9.; vec3 sum = vec3(0.); float j = hash(gl_FragCoord.xy + .37); for (int i = 0; i < 9; i++) { float z = z0 + (float(i) + j) * w; vec3 q = cam + rd * (z - cam.z) / rd.z; if (q.y > 11. || q.y < 0.) continue; vec3 l = W1 - q; float thick = (.55 + .8 * noise(q.xz * .45 + q.y * .5 + vec2(t * .10, t * .05))) * exp(-q.y * .16); float fade = q.z < 0. ? smoothstep(HALF + 2.5, HALF - 2., abs(q.x) + q.z * .12) : 1.; sum += past(q, W1, .3) * (WARM * 9. * glow.x / (6. + dot(l, l)) + vec3(1.5, .07, .045) * glow.y * 1.2 / (3. + .1 * dot(q, q))) * thick * fade; } col += sum * w * .0075; } }
  // the lamps that hang still
  for (int k = 0; k < 3; k++) { vec3 l = k == 0 ? W1 : k == 1 ? MARKER : SECOND; float s = k == 0 ? 1. : k == 1 ? .5 + 1.5 * max(mark, shut) : 2. * shut; vec3 c = k == 0 ? WARM : TEAL * 1.25; float z = (l.z - cam.z) / rd.z; if (z < far_ + .25) { vec2 q = (cam + rd * z - l).xy; float w = z / (foc * res.y) * 1.2, cage = max(abs(q.x) - .15, abs(q.y) - .20), cap = max(abs(q.y - .25) - .05, abs(q.x) - .19 + (q.y - .20) * .9); vec3 flame = c * s * (1.6 + 5. * exp(-dot(q * vec2(1.5, 1.), q) * 90.)); col = mix(col, flame, smoothstep(w, -w, cage)); col = mix(col, vec3(.015), smoothstep(w, -w, min(cap, max(abs(q.y + .22) - .035, abs(q.x) - .18)))); col = mix(col, vec3(.02), smoothstep(w, -w, max(abs(abs(q.x) - .075) - .008, abs(q.y) - .20)) * .8); } float h = air(rd, far_, l); col += c * s * (h * .010 + pow(h, 3.) * .00006); }
  // the lamp turns its light on the one it marks
  if (beam.w > .003) { vec3 u = beam.xyz - MARKER; float E = length(u); u /= E; vec3 q = cam - MARKER; float b = dot(rd, u), d0 = dot(rd, q), e0 = dot(u, q), k = max(1. - b * b, .001), m = clamp((e0 - b * d0) / k, 0., E); float z = dot(MARKER + u * m - cam, rd); if (z < far_ + .6) { float d = length(cam + rd * z - MARKER - u * m), w = .07 + .62 * m / E; float k2 = min(beam.w * exp(-d * d / (w * w) * 1.6) * (.10 / w + .14), .8); col = mix(col, TEAL * .8, k2); } }
  // the lanterns on the road: a small frame, a flame, and the staff it hangs from
  for (int i = 0; i < 14; i++) { if (K[i].y <= 0.) continue; vec3 l = L[i].xyz; float kind = L[i].w, z = (l.z - cam.z) / rd.z, k = C[i].a; if (kind > 2.5) continue; if (z < far_ + .1) { vec2 q = (cam + rd * z - l).xy; float w = z / (foc * res.y) * 1.2; if (dot(q, q) < 5.) {
        if (kind < .5) { float sw = .10 * sin(t * 4.6 + float(i) * 1.7); vec2 u = q / 1.25; u.x += (u.y - .42) * sw; float loop_ = max(abs(length(u - vec2(0., .28)) - .075) - .012, .24 - u.y); col = mix(col, vec3(.03, .02, .014) + C[i].rgb * .004, k * smoothstep(w, -w, loop_)); float cage = max(abs(u.x) - .105, abs(u.y) - .15), cap = min(max(abs(u.y - .19) - .04, abs(u.x) - .14 + (u.y - .15) * .9), max(abs(u.y + .17) - .025, abs(u.x) - .13)); vec3 flame = C[i].rgb * .22 + vec3(1.5, 1.1, .7) * 4. * exp(-dot(u * vec2(1.6, 1.), u) * 150.); col = mix(col, flame, k * smoothstep(w, -w, cage)); col = mix(col, vec3(.02, .014, .01), k * smoothstep(w, -w, cap)); }
        else { float r = length(q) / mix(1., 1.4, smoothstep(16., 34., z)); col = mix(col, vec3(1.5, .035, .025), k * .66 * exp(-r * r * 2.6)); col = mix(col, vec3(3.6, .05, .03), k * smoothstep(.42, .16, r)); col += vec3(3., .62, .40) * exp(-r * r * 130.) * k * k + vec3(1., .03, .02) * exp(-r * 4.5) * k; } } }
    float h = air(rd, far_, l); if (kind > .5) h = min(h, 7.); col += C[i].rgb * (h * .0050 + pow(h, 3.) * .00003); }
  // the dust it throws up as it lands
  if (burst > 0. && burst < 1.) { float z = (-1.1 - cam.z) / rd.z; if (z < far_ + 1.5) { vec3 q = cam + rd * z; float up = q.y / (.5 + 2.9 * sqrt(burst)), w = (abs(q.x) - HALF - 1.6 * burst) / 1.2, k = exp(-up * up * 1.6) * smoothstep(1., -.4, w) * smoothstep(-.35, .1, q.y) * (1. - burst) * (1. - burst) * smoothstep(0., .05, burst); k *= .35 + .9 * fbm(vec2(q.x * .8, q.y * 1.1 - burst * 1.6) + 5.); col = mix(col, vec3(.17, .125, .085) + vec3(.01, .15, .12) * smoothstep(1., 3.5, abs(q.x)), clamp(k * 1.5, 0., .85)); } }
  o = vec4(max(col, 0.), sky_ > .5 ? 0. : 1.); }`),
  // the bright parts, small and soft, for the glow a lens gives them
  program(gl, QUAD, `in vec2 v; out vec4 o; uniform sampler2D I; uniform vec2 d; uniform float cut_; void main() { if (cut_ > 0.) { vec3 c = vec3(0.); for (int y = -1; y <= 1; y++) for (int x = -1; x <= 1; x++) c += min(texture(I, v + vec2(x, y) * d).rgb, vec3(6.)); c /= 9.; float l = max(c.r, max(c.g, c.b)); o = vec4(c * smoothstep(.18, .9, l), 1.); return; } vec3 c = texture(I, v).rgb * .2; for (int i = 1; i < 6; i++) { float w = .2 * exp(-float(i * i) * .11); c += (texture(I, v + d * (float(i) * 1.5 - .5)).rgb + texture(I, v - d * (float(i) * 1.5 - .5)).rgb) * w; } o = vec4(c * .62, 1.); }`),
  // film: smooth edges, the glow, tone and grain; and the slow push in toward the gate
  program(gl, QUAD.replace("out vec2 v; void main() { v", "out vec2 vv; void main() { vv"), `${NOISE} in vec2 vv; out vec4 o; uniform sampler2D I, N1, N2; uniform vec2 px; uniform float t; uniform vec3 push; vec3 film(vec3 c) { return c * (2.51 * c + .03) / (c * (2.43 * c + .59) + .14); } vec3 at(vec2 u) { return film(texture(I, u).rgb); } float lum(vec3 c) { return sqrt(dot(c, vec3(.35, .5, .15))); }
void main() { vec2 s = vv, v = push.xy + (vv - push.xy) / push.z; vec3 m = at(v); float a = lum(at(v + vec2(-1., -1.) * px)), b = lum(at(v + vec2(1., -1.) * px)), c = lum(at(v + vec2(-1., 1.) * px)), d = lum(at(v + px)), e = lum(m), lo = min(e, min(min(a, b), min(c, d))), hi = max(e, max(max(a, b), max(c, d))); vec3 col = m;
  if (hi - lo > max(.03, hi * .10) && texture(I, v).a > .001) { vec2 q = vec2(-((c + d) - (a + b)), (a + c) - (b + d)); q = clamp(q / (min(abs(q.x), abs(q.y)) + max((a + b + c + d) * .03, .008)), -7., 7.) * px; vec3 x = .5 * (at(v + q * -.1667) + at(v + q * .1667)), y = x * .5 + .25 * (at(v - q * .5) + at(v + q * .5)); float l = lum(y); col = l < lo || l > hi ? x : y; }
  vec3 g = texture(N1, v).rgb * .16 + texture(N2, v).rgb * .20; col = 1. - (1. - col) * (1. - film(g) * .85);
  col *= 1. - .42 * smoothstep(.5, 1.12, length((s - vec2(.5, .52)) * vec2(1.02, 1.22))); col = mix(vec3(.0275, .0275, .0314), col, smoothstep(0., .10, s.y)); col += (hash(gl_FragCoord.xy + t) - .5) * .013; o = vec4(pow(max(col, 0.), vec3(.4545 * 1.72)), 1.); }`)]);
  // asked for now, before anything is drawn: later the answer would have to wait for the graphics card, and freeze Safari
  const VIEW = "res hor foc mid cam "; [[pShape, VIEW + "moon"], [pShow, VIEW + "G0 G1 G2 t low wick spin burst mark shut moon glow beam L C K"], [pSoft, "I d cut_"], [pFilm, "I N1 N2 px t push"]].forEach(([p, names]) => names.split(" ").forEach((n) => p.u(n)));
  const drawShape = quad(gl, pShape), drawShow = quad(gl, pShow), drawSoft = quad(gl, pSoft), drawFilm = quad(gl, pFilm), beats = [...box.querySelectorAll(".d-beat")], figure = box.querySelector(".g-count b"), checks = [...box.querySelectorAll(".g-list span")];
  let W, H, D, T = 0, made = "", tiles = 0, G = null, CW, CH, hor, foc, mid, cam, shown = -9, pace = 1, phone = false;
  const target = (w, h, kind) => { const x = gl.createTexture(); gl.activeTexture(gl.TEXTURE0); gl.bindTexture(gl.TEXTURE_2D, x); gl.texImage2D(gl.TEXTURE_2D, 0, kind ? gl.RGBA16F : gl.RGBA8, w, h, 0, gl.RGBA, kind ? gl.HALF_FLOAT : gl.UNSIGNED_BYTE, null); const f = kind === 2 ? gl.LINEAR : gl.NEAREST; for (const [k, q] of [[gl.TEXTURE_WRAP_S, gl.CLAMP_TO_EDGE], [gl.TEXTURE_WRAP_T, gl.CLAMP_TO_EDGE], [gl.TEXTURE_MAG_FILTER, f], [gl.TEXTURE_MIN_FILTER, f]]) gl.texParameteri(gl.TEXTURE_2D, k, q); return x; };
  const sheet = (w, h, kinds) => { const f = gl.createFramebuffer(), x = kinds.map((k) => target(w, h, k)); gl.bindFramebuffer(gl.FRAMEBUFFER, f); x.forEach((q, i) => gl.framebufferTexture2D(gl.FRAMEBUFFER, gl.COLOR_ATTACHMENT0 + i, gl.TEXTURE_2D, q, 0)); gl.drawBuffers(x.map((_, i) => gl.COLOR_ATTACHMENT0 + i)); if (gl.checkFramebufferStatus(gl.FRAMEBUFFER) !== gl.FRAMEBUFFER_COMPLETE) throw new Error("no float targets"); gl.bindFramebuffer(gl.FRAMEBUFFER, null); return { f, x, w, h }; };
  const build = () => { const key = [canvas.width, canvas.height].join(); if (key === made) return; made = key; if (G) Object.values(G).forEach((s) => { s.x.forEach((x) => gl.deleteTexture(x)); gl.deleteFramebuffer(s.f); }); const s = Math.min(1.2, 1840 / canvas.width, 1100 / canvas.height); CW = Math.round(canvas.width * s); CH = Math.round(canvas.height * s); const q = (n) => Math.max(2, Math.round(n));
    G = { shape: sheet(CW, CH, [1, 0, 0]), film: sheet(CW, CH, [2]), n1: sheet(q(CW / 3), q(CH / 3), [2]), n2: sheet(q(CW / 3), q(CH / 3), [2]), n3: sheet(q(CW / 12), q(CH / 12), [2]), n4: sheet(q(CW / 12), q(CH / 12), [2]) }; tiles = 0; };
  const put = (p) => { p.use(); gl.uniform2f(p.u("res"), CW, CH); gl.uniform1f(p.u("hor"), hor); gl.uniform1f(p.u("foc"), foc); gl.uniform1f(p.u("mid"), mid); gl.uniform3f(p.u("cam"), ...cam); }, feed = (p, names, list) => list.forEach((x, i) => { gl.activeTexture(gl.TEXTURE0 + i); gl.bindTexture(gl.TEXTURE_2D, x); gl.uniform1i(p.u(names[i]), i); });
  const TILES = 180, MOON = (() => { const m = [-.56, .56, -.62], l = Math.hypot(...m); return m.map((x) => x / l); })();
  const shape = (n) => { gl.enable(gl.SCISSOR_TEST); put(pShape); gl.uniform3f(pShape.u("moon"), ...MOON); gl.bindFramebuffer(gl.FRAMEBUFFER, G.shape.f); gl.viewport(0, 0, CW, CH); while (n-- && tiles < TILES) { const y = Math.floor(tiles / 2), k = TILES / 2, y0 = Math.floor(CH * y / k), w = Math.ceil(CW / 2); gl.scissor(tiles % 2 * w, y0, w, Math.floor(CH * (y + 1) / k) - y0); drawShape(); tiles++; } gl.disable(gl.SCISSOR_TEST); gl.bindFramebuffer(gl.FRAMEBUFFER, null); };
  let push = [.6, .4, 1];
  const see = (x, y, z) => { const q = z - cam[2], u = mid + foc * (x - cam[0]) / q / (CW / CH), v = hor + foc * (y - cam[1]) / q; return [W * (push[0] + (u - push[0]) * push[2]), H * (1 - push[1] - (v - push[1]) * push[2])]; };

  // ---- the road, measured in steps along it: where it starts, the gate, and the bend where people leave our sight
  const WAY = []; for (let z = -27, s = 0; z < 19; z += .25) { const x = z < 0 ? roadX(z) : bendX(z), l = WAY[WAY.length - 1]; if (l) s += Math.hypot(x - l[1], z - l[2]); WAY.push([s, x, z]); }
  const END = WAY[WAY.length - 1][0], GATE = WAY.find((w) => w[2] >= 0)[0], where = (s) => { let i = 1; while (i < WAY.length - 1 && WAY[i][0] < s) i++; const a = WAY[i - 1], b = WAY[i], k = (s - a[0]) / (b[0] - a[0]); return [mix(a[1], b[1], k), mix(a[2], b[2], k)]; };
  // Everyone moves by themselves, in time: the scroll only says which step we are at. So nothing stands still when you stop,
  // and nothing is skipped when you go fast.
  let lit = null, aim = [0, 0, 0], people = [], next = 0, held = 0, proved = false, still = 99, low = LIFT, down = 0, wick = 0, burst = 1, mark = 0, step = 0, since = 0, team = null;
  const SPOT = () => ({ copier: [-2.6, -4.6], dispatch: [phone ? 3 : 4.1, -7.2] }), TRY = [[-3.1, -1.5, .14], [-.1, -1.4, .55], [-4.6, -5.4, 0], [-9.5, -12.5, 0], [-17, -18, 0]], LURK = () => (phone ? [-4.9, -11.6] : [-8.9, -11.4]);
  const arrive = (kind, more = {}) => { const p = { kind, s: 0, x: WAY[0][1], z: WAY[0][2], on: 0, mark: 0, side: 0, stop: 0, wait: 0, gait: people.length * 1.7, ...more }; people.push(p); return p; };
  const toward = (p, x, z, go) => { const d = Math.hypot(x - p.x, z - p.z), k = d < go ? 1 : go / d; p.x += (x - p.x) * k; p.z += (z - p.z) * k; p.gait += Math.min(d, go) * 1.6; return d <= go + .02; };
  const live = (dt, now, hurry) => {
    since += dt; still = wick > .005 ? 0 : still + dt;
    if (now !== step) { step = now; since = 0;
      // whoever is red and on the road is from another night, and so is one who has tried the gate
      people.forEach((p) => { if (p.kind === "red" && (now > 2 ? !p.lurk : p.foe)) { p.leave = 1; p.met = 0; } });
      if (now === 3) { people.forEach((p) => { if (p.kind !== "you" && p.s < GATE - .5) p.leave = p.lurk ? 0 : 1; }); ["copier", "dispatch"].forEach((kind, i) => { const [x, z] = SPOT()[kind]; arrive(kind, { x, z: z - .5, s: GATE - 5 - i * 3, mark: 1, set: 1, mine: 1 }); }); team = team || { x: -.6, z: -3.4, on: 0, gait: 0 }; }
      if (now === 4) { people.forEach((p) => { if (p.kind !== "you" && p.kind !== "red" && p.s < GATE - .5) { if (p.set) { p.mark = Math.min(p.mark, .6); p.set = 3; } else p.leave = 1; } }); next = 0; proved = false; team = team || { x: 1, z: -4.6, on: 0, gait: 0 }; }
      if (now < 3 && team) team.leave = 1; if (now < 3) people.forEach((p) => { if (p.set) p.leave = 1; }); if (now > 2 && team) team.leave = 0; }
    // someone new comes along the road
    // (once the gate is down only your people do, in small groups, with a long stretch of empty road after each)
    const shut = now === 4, gap = shut ? (next % 6 === 5 ? 29 : 4.6) : now === 3 ? 6 : 4.3, last = people.reduce((m, p) => (p.set || p.leave || p.foe ? m : Math.min(m, p.s)), 99); if (last > gap) { arrive(now > 2 ? "you" : COMING[next % COMING.length]); next++; }
    // the gate: it waits until nobody is under it, then it comes down
    const under = people.some((p) => (p.s > GATE - 2.2 && p.s < GATE + 1.6 || p.z > -2 && p.z < 1.4) && p.on > .02), can = shut && (down > 0 || (since > .3 && !under));
    if (can && down < 1) { down = Math.min(1, down + dt / 1.7 * (hurry ? 3.5 : 1)); if (down === 1) burst = 0; } if (!shut && down > 0) down = Math.max(0, down - dt / 1.4);
    low = LIFT * (1 - (down < 1 ? down * down * (1.6 - .6 * down) : 1)); burst = Math.min(1, burst + dt / 1.7);
    // One attacker at a time, out of the dark. The gate was let down before he moves, and the small door has been shut a while:
    // nobody shuts it on him. He finds it closed, and goes.
    const closed = down === 1, empty = (m) => !people.some((p) => p.kind !== "red" && !p.leave && p.s > GATE - m && p.s < GATE + 1.8);
    if (now > 2 && !people.some((p) => p.kind === "red") && (now === 3 || !proved || closed && still > .2 && empty(22))) arrive("red", { x: LURK()[0], z: LURK()[1], s: GATE - 14, lurk: 1, foe: 1 });
    const near = people.some((p) => p.foe && !p.leave && !p.lurk && (p.stop < 2 || Math.hypot(p.x, p.z + 1.3) < 8));
    // the small door opens for your people, never while someone red is about
    let want = 0, ahead = 99; const line = people.filter((p) => !p.leave).sort((a, b) => b.s - a.s);
    for (const p of line) { const bad = p.kind === "red"; let to = 99;
      // someone waits in the dark until the gate is down, and then tries it
      if (p.lurk) { p.on = Math.min(1, p.on + dt * 1.6); const [x, z] = LURK(); if (!closed || burst < .25 || still < 1 || p.on < 1 || proved && !empty(15)) { toward(p, x + 1.3 * Math.sin(since * .9), z + .5 * Math.sin(since * 1.7), dt * 2); continue; } p.lurk = 0; }
      p.on = Math.min(1, p.on + dt * 2.5); if (p.set === 3) p.mark = Math.max(0, p.mark - dt * 3.5);
      // two of your own wait beside the road until the team has seen to each
      if (p.set === 1) { toward(p, ...SPOT()[p.kind], dt * 2.6); p.on = Math.min(1, p.on + dt * 4); continue; }
      if (p.set === 2) { p.mark = Math.max(0, p.mark - dt * 3.5); if ((p.hold = (p.hold || 0) + dt) > .3) p.set = 3; continue; }
      if (p.foe) { const [x, z, rest] = TRY[p.stop] || TRY[4]; if (toward(p, x, z, dt * (p.stop > 1 ? 6.5 : 8))) { if (closed && p.stop < 2) p.met = 1; if ((p.rest = (p.rest || 0) + dt) > rest) { p.rest = 0; p.stop++; if (p.stop === 2) proved = true; } } if (p.stop > 3) p.leave = 1; continue; }
      if (!bad && (shut || down > 0) && p.s < GATE + .4) { const go = closed && !near && proved || p.s > GATE - 1.6; to = !go ? GATE - 4.6 : wick > .8 ? 99 : GATE - 1.7; if (down > .25 && p.s > GATE - 1.6) want = 1; p.side += ((go ? 0 : 1.9) - p.side) * Math.min(1, dt * 3); if (p.s > GATE - 1.4 || !down && p.s > GATE - 2.4) to = 99; to = Math.min(to, ahead - 1.7); if (p.s > GATE - 3.4 && closed && !near && proved) want = 1; ahead = p.s; }
      if (!bad && down > .25 && p.s >= GATE + .4 && p.s < GATE + 1.6) want = 1; if (!shut && !down) p.side *= Math.max(0, 1 - dt * 2);
      const v = (shut ? 3.2 : 2.7) * (p.set ? 1.15 : 1) * (shut && !down && p.s > GATE - 4 ? 1.7 : 1), was = p.s; p.s = Math.min(p.s + dt * v, Math.max(p.s, to)); const [x, z] = where(p.s); if (p.set) { if (toward(p, x, z, dt * 3.2)) p.set = 0; if (p.s > GATE - 3 && Math.abs(p.x) < 3) p.set = p.set && 3; } else { p.x = x + p.side; p.z = z; } p.gait += (p.s - was) * 1.6;
      if (p.kind !== "you" && !shut && now < 3 && p.s > GATE - .7) { if (!p.mark) { mark = 1; lit = p; } p.mark = Math.min(1, p.mark + dt * 6); } }
    for (const p of people) { if (p.leave) { p.on -= dt * (p.stop > 3 ? .9 : 2.4); if (p.foe) toward(p, ...TRY[4], dt * 6.5); else if (!p.set) { p.s += dt * 2.7; const [x, z] = where(p.s); p.x = x + p.side; p.z = z; } } if (p.s > END - 3) p.on = Math.min(p.on, (END - p.s) / 3); }
    people = people.filter((p) => p.s < END - .05 && !(p.leave && p.on <= 0));
    wick = clamp(wick + dt * (want ? 2.8 : -2.4)); mark = Math.max(0, mark - dt * .9);
    // your team: first to the two on the list, then to the wheel
    if (team) { if (team.leave) { team.on -= dt * 2; if (team.on <= 0) team = null; } else { team.on = Math.min(1, team.on + dt * 3); const one = people.find((p) => p.set === 1); if (shut) toward(team, WHEEL[0] - 1.75, WHEEL[2] - .8, dt * 6.5); else if (one) { if (toward(team, SPOT()[one.kind][0] + (one.kind === "copier" ? -1.5 : 1.5), SPOT()[one.kind][1] + .1, dt * 9.5)) { team.rest = (team.rest || 0) + dt; if (team.rest > .22) { one.set = 2; team.rest = 0; } } } else toward(team, 4.6, -5.4, dt * 3); } }
  };
  for (let i = 0; i < 566; i++) live(.02, 0);
  const said = new Map();
  let warm = false;
  const frame = (t, dt) => {
    // one dot of the finished picture first: the graphics card gets it ready now, while nothing moves yet, and not as it appears
    if (!warm) { warm = true; put(pShow); gl.bindFramebuffer(gl.FRAMEBUFFER, G.film.f); gl.viewport(0, 0, CW, CH); gl.enable(gl.SCISSOR_TEST); gl.scissor(0, 0, 1, 1); feed(pShow, ["G0", "G1", "G2"], G.shape.x); drawShow(); gl.disable(gl.SCISSOR_TEST); gl.bindFramebuffer(gl.FRAMEBUFFER, null); return; }
    if (tiles < TILES) { shape(pace = dt > .021 ? Math.max(1, pace >> 1) : Math.min(6, pace + 1)); if (tiles < TILES) return; } canvas.style.visibility = "";
    T += (read(box) - T) * (1 - Math.exp(-dt * 6)); const now = STEPS.filter((x) => T >= x).length; if (dt > 0) live(dt, now, now === 4 && T > STEPS[3] + .16);
    const L = new Float32Array(56), C = new Float32Array(56), K = new Float32Array(28); let n = 0, red = 0;
    const lamp = (x, y, z, kind, c, k, on, ring, far) => { if (n > 13 || on <= 0) return; L.set([x, y, z, kind], n * 4); C.set([c[0] * k * on, c[1] * k * on, c[2] * k * on, on], n * 4); K.set([ring * on, far], n * 2); n++; };
    held += ((down === 1 ? .55 + .9 * Math.max(0, 1 - burst * 1.4) + .3 * mark : 0) - held) * (1 - Math.exp(-Math.max(dt, 0) * 7)); lamp(...MARKER, 3, [.05, .95, .78], 2.4 + 8 * mark + 11 * held, 1, 0, 300); lamp(...SECOND, 3, [.05, .95, .78], 13 * held, held > .01 ? 1 : 0, 0, 300); if (team) lamp(team.x, 1.15 + .03 * Math.sin(team.gait * 2.6), team.z, 0, [1.45, .74, .32], 4.4, team.on, 0, 140);
    people.sort((a, b) => Math.abs(a.s - GATE) - Math.abs(b.s - GATE)).forEach((p, i) => { const bad = p.kind === "red", f = .94 + .06 * Math.sin(t * 7 + p.gait) * Math.sin(t * 4.1 + i); const foot = see(p.x, p.z * .016 + 1, p.z)[1], seen = p.on * span(H - foot, H * .05, H * .13); p.y = p.z * .016 + (bad ? .85 : 1.08) + .035 * Math.sin(p.gait * 2.6); if (bad) { lamp(p.x, p.y, p.z, 1, [1.5, .075, .05], (6.4 + 4 * span(p.z, -13, -2)) * f * (p.lurk ? .72 : 1), seen, p.mark, 420); if (p.z > 0) red = Math.max(red, p.on * span(p.z, 0, 4)); } else lamp(p.x, p.y, p.z, 0, [1.45, .68, .24], 2.4 * f, seen, p.mark, 90); });
    if (lit) aim = [lit.x, .7, lit.z]; push = [phone ? .5 : .62, phone ? .25 : .42, 1 + .09 * ease(span(T, .02, .42)) - .06 * ease(span(T, .57, .70))];
    put(pShow); gl.bindFramebuffer(gl.FRAMEBUFFER, G.film.f); gl.viewport(0, 0, CW, CH); feed(pShow, ["G0", "G1", "G2"], G.shape.x); const u = (name, v) => gl.uniform1f(pShow.u(name), v); u("t", t % 900); u("low", low); u("wick", wick); u("spin", (LIFT - low) * 2.6); u("burst", burst); u("mark", mark); u("shut", held); gl.uniform3f(pShow.u("moon"), ...MOON); gl.uniform3f(pShow.u("glow"), 1 - .5 * red, red * .5, 0); gl.uniform4f(pShow.u("beam"), ...aim, now < 4 ? Math.min(1, mark * 1.5) : 0); gl.uniform4fv(pShow.u("L"), L); gl.uniform4fv(pShow.u("C"), C); gl.uniform2fv(pShow.u("K"), K); drawShow();
    pSoft.use(); const soften = (from, to, dx, dy, cut) => { gl.bindFramebuffer(gl.FRAMEBUFFER, to.f); gl.viewport(0, 0, to.w, to.h); feed(pSoft, ["I"], [from.x[0]]); gl.uniform2f(pSoft.u("d"), dx, dy); gl.uniform1f(pSoft.u("cut_"), cut); drawSoft(); };
    soften(G.film, G.n2, 1 / CW, 1 / CH, 1); soften(G.n2, G.n1, 1 / G.n1.w, 0, 0); soften(G.n1, G.n2, 0, 1 / G.n1.h, 0); soften(G.n2, G.n3, 1 / G.n3.w, 0, 0); soften(G.n3, G.n4, 0, 1 / G.n3.h, 0);
    pFilm.use(); gl.bindFramebuffer(gl.FRAMEBUFFER, null); gl.viewport(0, 0, canvas.width, canvas.height); feed(pFilm, ["I", "N1", "N2"], [G.film.x[0], G.n2.x[0], G.n4.x[0]]); gl.uniform2f(pFilm.u("px"), 1 / CW, 1 / CH); gl.uniform1f(pFilm.u("t"), t % 900); gl.uniform3f(pFilm.u("push"), ...push); drawFilm();
    g.setTransform(D, 0, 0, D, 0, 0); g.clearRect(0, 0, W, H);
    // names, each right above its own light
    const say = (who, lines, x, y, z, v, under) => { const k = said.get(who) || 0, q = clamp(k + (v ? 1 : -1) * Math.max(dt, 0) * 5); if (q <= 0) return said.delete(who); said.set(who, q); let [px, py] = see(x, y + .42, z); py += under ? 44 : -12; g.textAlign = "center"; g.shadowColor = "#000"; const size = phone ? 14 : 17; [...lines].reverse().forEach(([text, teal], i) => { g.font = `600 ${size}px ${FONT}`; const w = g.measureText(text).width / 2 + 10, at = clamp(px, w, W - w); g.shadowBlur = 12; g.fillStyle = teal ? `rgba(127,234,219,${q})` : `rgba(255,255,255,${q})`; for (let j = 0; j < 2; j++) g.fillText(text, at, py - i * (size + 5)); g.shadowBlur = 0; }); };
    for (const k of said.keys()) if (k.kind && (k.leave || !people.includes(k))) said.delete(k);
    people.forEach((p) => { const name = NAMES[p.kind], bad = p.kind === "red", in_ = p.s > GATE + 4; if (!name || p.leave) return;
      if (now === 4) { if (bad && p.met && down === 1) say(p, [["Stopped"]], p.x, p.y, p.z, p.stop < 3); else said.delete(p); return; }
      if (now === 3) { if (p.mine) say(p, p.mark > .5 ? [[name], ["would be stopped", 1]] : [[name], ["sorted out", 1]], p.x, p.y, p.z, (p.set === 1 || p.set === 2 || p.mark < .5) && p.s < GATE - 1 && p.on > .5); else said.delete(p); return; }
      say(p, in_ && bad ? [[name], ["got in"]] : [[name], ["would be stopped", 1]], p.x, p.y, p.z, p.mark > .3 && (bad || now === 2) && p.s < GATE + (bad ? 7 : 4.2)); });
    say("door", [["Your people get in"]], 0, 2.6, -.4, now === 4 && proved && wick > .6);
    if (team) say("team", [["Your team"]], team.x, 1.15, team.z, team.on > .6 && (now === 3 || !(down === 1 && burst > .6)), now === 3);
    // how many it would stop; and what has to be true before it is switched on
    if (now === 2) figure.textContent = Math.round(60 * ease(clamp((since - .2) / 2.2))); const left = people.filter((p) => p.set === 1 || p.set === 2 && p.mark > .4).length; checks.forEach((c, i) => c.classList.toggle("done", now === 3 && since > .5 && (!i || i === 1 && left < 1 || i === 2 && left < 1 && since > 1)));
    if (now !== shown) { shown = now; beats.forEach((b, i) => b.classList.toggle("on", i === now)); }
  };
  canvas.style.visibility = "hidden";
  return { size(w, h, dpr) { W = w; H = h; D = dpr; const as = w / h; phone = as < 1.25; over.width = canvas.width; over.height = canvas.height; foc = phone ? 1.22 : 1.3; cam = [-5, 5, -34.2]; hor = phone ? .365 : .47; mid = (phone ? .465 : .62) - foc * 5 / 34.2 / as; build(); }, frame };
});

})();
