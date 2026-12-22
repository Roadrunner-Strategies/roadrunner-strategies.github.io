(() => {
  const FEATHERS = [[1177,263,1215,203,1215,203],[1190,254,1238,180,1238,180],[1203,245,1251,172,1308,111],[1217,240,1266,162,1321,105],[1228,238,1282,155,1338,96],[1236,237,1292,155,1353,90],[1243,237,1301,156,1364,90],[1250,236,1310,156,1376,91],[1255,237,1316,159,1399,86],[1261,237,1324,160,1419,82],[1266,238,1329,162,1430,83],[1269,240,1335,164,1436,88],[1273,241,1342,167,1439,95],[1279,242,1347,169,1441,104],[1284,242,1353,172,1446,111],[1288,244,1359,175,1461,115],[1292,245,1365,178,1473,119],[1299,245,1370,181,1481,123],[1302,246,1377,185,1484,131],[1306,249,1384,188,1485,139],[1311,251,1391,192,1484,148],[1317,252,1397,197,1486,157],[1321,253,1401,201,1502,162],[1324,256,1407,206,1529,164],[1326,258,1411,210,1544,168],[1328,261,1416,213,1552,176],[1332,261,1421,217,1556,184],[1336,262,1425,220,1554,195],[1338,265,1430,224,1554,206],[1343,266,1434,228,1555,216],[1345,269,1440,232,1558,227],[1348,271,1445,238,1562,238],[1350,274,1449,243,1566,248],[1357,275,1454,249,1559,256],[1360,278,1460,257,1550,263],[1365,280,1464,263,1551,277],[1371,283,1470,272,1559,292],[1378,286,1472,281,1562,303],[1382,290,1480,291,1557,313],[1390,295,1487,301,1551,325],[1400,300,1496,315,1552,340],[1409,307,1505,330,1552,353],[1423,316,1515,348,1552,370],[1438,328,1525,369,1557,396],[1459,344,1534,392,1561,414],[1492,378,1544,420,1564,430],[1526,429,1552,445,1552,445],[1546,460,1567,485,1567,485]];
  const N = FEATHERS.length, LAG = 14, SIZE = [1672, 941], LMAX = 420, SPLATS = 6;
  const VERT = "#version 300 es\nin vec2 a; out vec2 v; void main() { v = vec2(a.x, 1. - a.y); gl_Position = vec4(a * 2. - 1., 0., 1.); }";
  const FRAG = "#version 300 es\n" + `
precision highp float;
uniform sampler2D photo, rig, springs;
uniform vec4 crop, view;       // the part of the photo this file holds, and the part of it that is on screen
uniform float t, gust, blink, pupil;
uniform vec2 look, gaze;
uniform vec3 red;              // Contact only: an attacker's light in the dark, x, y and strength
uniform float tilt, glint;     // Contact only: the head turns, and a teal light in the eye
uniform vec4 splat[6];         // where the pointer pushed: x, y, seconds ago, reach
uniform vec2 push[6];
in vec2 v; out vec4 o;
const vec2 SIZE = vec2(1672., 941.);
const vec2 EYE = vec2(1268.5, 408.5);
const float LMAX = 420., W = 1.185;

vec3 rigAt(vec2 p, float half_) { vec2 u = clamp(p / SIZE, vec2(.002), vec2(.998)); return texture(rig, vec2(u.x, (u.y + half_) * .5)).rgb; }
float hash(float n) { return fract(sin(n) * 43758.5453); }
float noise(float x) { float i = floor(x), f = fract(x); f = f * f * (3. - 2. * f); return mix(hash(i), hash(i + 1.), f) * 2. - 1.; }

// how far the photo's point q has moved
vec2 shift(vec2 q, out float turn, out float speed) {
  vec3 a = rigAt(q, 0.);
  float body = rigAt(q, 1.).r;
  float ang = radians(a.r * 240. - 100.), w = a.g * W, along = pow(w, .6667);
  vec2 dir = vec2(cos(ang), sin(ang)), side = vec2(-dir.y, dir.x);
  // the crest: turned about the root, the tip a moment behind it
  vec2 s = texture(springs, vec2((a.b * float(${N}.) + .5) / (float(${N}.) + 1.), (along * float(${LAG}. - 2.) + .5) / float(${LAG}.))).rg;
  turn = s.r; speed = s.g * w;
  vec2 d = side * turn * LMAX * w - dir * .5 * turn * turn * LMAX * w;
  // loose barbs tremble at the tips
  d += side * sin(t * 12. + a.b * 40. + along * 4.) * noise(t * 2.1 + a.b * 17.) * w * w * (.5 + 1.8 * gust) * (1. - smoothstep(.72, .95, a.b));
  // the small feathers: wind crosses the coat in waves
  float fur = noise(dot(q, vec2(.0085, .0045)) - t * 1.05) * (.6 + 1.5 * gust) + noise(dot(q, vec2(.006, -.009)) - t * .7 + 40.) * .6;
  d += (side * fur * 2.2 - dir * max(0., fur) * 1.6) * body;
  for (int i = 0; i < 6; i++) {
    vec2 r = q - splat[i].xy; float age = splat[i].z;
    float g = exp(-dot(r, r) / (2. * splat[i].w * splat[i].w)) * exp(-age * 2.6) * cos(max(0., age * 9. - length(r) * .012));
    d += push[i] * g * body;
  }
  // it breathes
  d += vec2(sin(t * .55) * .9, sin(t * 1.1 + .6) * 1.1) * smoothstep(700., 1300., q.x);
  return d;
}

vec3 eye(vec2 q, vec3 c) {
  vec2 e = q - EYE; float r = length(e);
  if (r > 46.) return c;
  // the iris looks about, and its pupil opens when something has the bird's attention
  float inside = 1. - smoothstep(27., 34., r);
  vec2 s = q - gaze * inside; vec2 k = s - EYE; float kr = length(k);
  s = EYE + k * (1. - pupil * smoothstep(33., 15., kr));
  c = texture(photo, (s / SIZE - crop.xy) / crop.zw).rgb;
  // the lids: skin from the ring around the eye, drawn over it
  float x = e.x / 36.5;
  if (abs(x) < 1. && blink > .001) {
    float h = 34.5 * sqrt(1. - x * x), top = -h + blink * h * 1.5, low = h - blink * h * .52;
    float over = smoothstep(top + 1., top - 1., e.y) * smoothstep(-h - 1.5, -h + 1.5, e.y), under = smoothstep(low - 1., low + 1., e.y) * smoothstep(h + 1.5, h - 1.5, e.y);
    vec2 near = vec2(1209., 424.) + e * vec2(.42, .3);
    vec3 skin = mix(vec3(.15, .145, .17), texture(photo, (near / SIZE - crop.xy) / crop.zw).rgb, .26);
    float dome = sqrt(max(0., 1. - dot(e, e) / 1500.));
    vec3 a = skin * (.62 + .62 * dome) * (1. - .55 * smoothstep(5., 0., top - e.y)) + .05 * smoothstep(3.4, 1.8, abs(top - e.y - 3.4)), b = skin * (.5 + .5 * dome);
    c = mix(mix(c * (1. - .3 * blink * smoothstep(top + 14., top, e.y)), a, over), b, under);
  }
  return c;
}

void main() {
  vec2 p = (crop.xy + (view.xy + v * view.zw) * crop.zw) * SIZE;
  if (tilt != 0.) { vec2 n = p - vec2(1610., 980.); float a = tilt; p = vec2(1610., 980.) + vec2(n.x * cos(a) - n.y * sin(a), n.x * sin(a) + n.y * cos(a)); }
  vec2 q = p;
  float turn, speed;
  for (int i = 0; i < 6; i++) q = mix(q, p - shift(q, turn, speed), i < 2 ? 1. : .7); // find the feather that has moved here
  vec3 c = texture(photo, (q / SIZE - crop.xy) / crop.zw).rgb;
  c = eye(q, c);
  // light: a feather turning into the wind catches it, and the sheen along each one follows the pointer
  vec3 a = rigAt(q, 0.), b = rigAt(q, 1.);
  float ang = radians(a.r * 240. - 100.), lum = dot(c, vec3(.3, .59, .11));
  float th = dot(vec2(cos(ang), sin(ang)), normalize(look)), sheen = pow(max(0., 1. - th * th), 7.);
  float cover = b.g * smoothstep(.1, .6, b.r + a.g);
  c *= 1. + clamp(-speed * .7, -.22, .32) * cover;
  c += c * (vec3(1.15, 1., .82) * sheen * (.16 + .3 * gust)) * cover * smoothstep(.02, .3, lum) * (1. - .85 * smoothstep(.35, .8, lum));
  if (glint > .001) { vec2 g = p - EYE - vec2(-11., -10.); c += vec3(.10, 1., .84) * glint * (exp(-dot(g, g) / 14.) * 1.6 + exp(-dot(g, g) / 110.) * .5) * (1. - blink); }
  if (red.z > .001) {
    vec2 r = p - red.xy; float d = dot(r, r), bird = smoothstep(.62, 1., b.g) * smoothstep(.045, .15, lum), front = smoothstep(1500., 760., p.x);
    vec3 ember = vec3(1., .13, .085);
    float l = sqrt(d), core = exp(-l / 7.), glow = exp(-l / 24.) * .62 + exp(-l / 85.) * .30 + exp(-l / 330.) * .13;
    c = 1. - (1. - c) * (1. - min(vec3(1.), (ember * glow + vec3(1., .74, .64) * core) * red.z * (1. - bird)));
    c += (c * 2.3 + .010) * ember * red.z * exp(-sqrt(d) / 430.) * bird * (.35 + .9 * front) * (1. + .8 * sheen);
    vec2 g = p - EYE - normalize(red.xy - EYE) * vec2(14., 11.); c += vec3(1., .24, .16) * red.z * (exp(-dot(g, g) / 16.) * 1.5 + exp(-dot(g, g) / 90.) * .35) * (1. - blink);
  }
  o = vec4(c, 1.);
}`;

  const box = document.querySelector(".band-photo"), img = box && box.querySelector("img");
  const still = matchMedia("(prefers-reduced-motion: reduce)");
  if (!img || still.matches || (navigator.connection && navigator.connection.saveData)) return;
  const film = () => {
    const v = document.createElement("video"); v.muted = v.loop = v.playsInline = true; v.setAttribute("aria-hidden", "true"); v.tabIndex = -1;
    v.addEventListener("playing", () => { v.classList.add("on"); box.dataset.bird = "film"; }, { once: true });
    v.src = box.dataset.film; img.after(v); v.play().catch(() => v.remove());
    new IntersectionObserver((e) => { if (e[e.length - 1].isIntersecting) v.play().catch(() => {}); else v.pause(); }).observe(box);
    still.addEventListener("change", () => { if (still.matches) v.remove(); });
  };
  const canvas = document.createElement("canvas");
  canvas.setAttribute("aria-hidden", "true");
  const gl = canvas.getContext("webgl2", { alpha: false, antialias: false, depth: false, stencil: false, powerPreference: "low-power", failIfMajorPerformanceCaveat: true });
  if (!gl) return film();
  // no real graphics card, as on a virtual desktop or with acceleration switched off
  const card = gl.getExtension("WEBGL_debug_renderer_info");
  if (/swiftshader|llvmpipe|softpipe|software|basic render/i.test(gl.getParameter(card ? card.UNMASKED_RENDERER_WEBGL : gl.RENDERER))) return film();
  const quit = () => { stop(); canvas.remove(); };
  let raf = 0, ready = false, seen = true, held = false;
  const stop = () => { cancelAnimationFrame(raf); raf = 0; };

  // Building the shader takes up to a second on some machines. The browser does it on the side, and we look in each frame:
  // asking for the result any earlier would freeze the page.
  const program = () => new Promise((done, fail) => {
    const side = gl.getExtension("KHR_parallel_shader_compile"), p = gl.createProgram();
    for (const [type, src] of [[gl.VERTEX_SHADER, VERT], [gl.FRAGMENT_SHADER, FRAG]]) { const s = gl.createShader(type); gl.shaderSource(s, src); gl.compileShader(s); gl.attachShader(p, s); }
    gl.linkProgram(p);
    const look = () => {
      if (side && !gl.isContextLost() && !gl.getProgramParameter(p, side.COMPLETION_STATUS_KHR)) return requestAnimationFrame(look);
      if (gl.getProgramParameter(p, gl.LINK_STATUS)) done(p); else fail(new Error(gl.getShaderInfoLog(gl.getAttachedShaders(p)[1]) || gl.getProgramInfoLog(p)));
    };
    requestAnimationFrame(look);
  });
  const texture = (unit) => {
    const tex = gl.createTexture();
    gl.activeTexture(gl.TEXTURE0 + unit); gl.bindTexture(gl.TEXTURE_2D, tex);
    for (const [k, val] of [[gl.TEXTURE_WRAP_S, gl.CLAMP_TO_EDGE], [gl.TEXTURE_WRAP_T, gl.CLAMP_TO_EDGE], [gl.TEXTURE_MIN_FILTER, gl.LINEAR], [gl.TEXTURE_MAG_FILTER, gl.LINEAR]]) gl.texParameteri(gl.TEXTURE_2D, k, val);
  };
  const bitmap = (url) => fetch(url).then((r) => { if (!r.ok) throw new Error(r.status); return r.blob(); }).then((b) => createImageBitmap(b, { colorSpaceConversion: "none", premultiplyAlpha: "none" }));

  // ---- the springs
  const angle = new Float32Array(N), rate = new Float32Array(N), past = new Float32Array(LAG * (N + 1) * 2), force = new Float32Array(N);
  const hum = (x) => { const i = Math.floor(x), f = x - i, s = f * f * (3 - 2 * f), h = (n) => { const q = Math.sin(n * 127.1) * 43758.5453; return (q - Math.floor(q)) * 2 - 1; }; return h(i) * (1 - s) + h(i + 1) * s; };
  let now = 0, gust = 0, blowing = 0, nextGust = 2.1, rest = 0, wantRest = 0, alertUntil = 0, nextAlert = 9, watch = 0;
  let blink = 0, blinkAt = 1e9, pupil = 0, scrollPush = 0, lastY = scrollY, lagClock = 0;
  const gusts = [];
  const blow = (power, long, from = now) => gusts.push({ at: from, power, long });
  const perk = (long) => { alertUntil = Math.max(alertUntil, now + long); if (now > blinkAt + .4 || blinkAt > 1e8) blinkAt = now + .12; };
  const gustAt = (time) => { let g = 0; for (const x of gusts) { const k = (time - x.at) / x.long; if (k > 0 && k < 1) g += x.power * Math.sin(Math.PI * Math.pow(k, .6)) ** 2; } return g; };
  function step(dt) {
    now += dt;
    if (now > nextGust) { blow(.45 + Math.random() * .6, 1.8 + Math.random() * 1.6); nextGust = now + 3.4 + Math.random() * 4.6; }
    if (now > nextAlert) { perk(1.7 + Math.random()); nextAlert = now + 9 + Math.random() * 9; }
    const alert = now < alertUntil || watch;
    wantRest = alert ? -.035 : .055 + .02 * Math.sin(now * .31);
    rest += (wantRest - rest) * (1 - Math.exp(-dt * (alert ? 11 : 1.6)));
    scrollPush *= Math.exp(-dt * 3.2);
    for (let i = 0; i < N; i++) {
      const u = i / (N - 1), late = now - u * .38, soft = 1 - .5 * u;
      const wind = .012 * hum(late * .8 + u * 1.5) + gustAt(late) * (.1 + .055 * hum(late * 3.1 + u * 6) + .03 * hum(late * 7.3 + i * 1.7)) + scrollPush;
      const w0 = 7.6 + 1.7 * hum(i * 5.3), target = rest * (1 - .45 * u) + wind * soft;
      const near = ((i ? angle[i - 1] : angle[i]) + (i < N - 1 ? angle[i + 1] : angle[i])) / 2 - angle[i];
      rate[i] += (w0 * w0 * (target - angle[i]) + 380 * near - 2 * .2 * w0 * rate[i] + force[i]) * dt;
    }
    // a feather stiffens near the end of its reach, and never bends so far from its neighbor that the photo would crumple
    for (let i = 0; i < N; i++) { const over = angle[i] > .17 ? angle[i] - .17 : angle[i] < -.055 ? angle[i] + .055 : 0; rate[i] -= (over * 900 + (over ? rate[i] * 9 : 0)) * dt; angle[i] += rate[i] * dt; force[i] *= Math.exp(-dt * 22); }
    for (let pass = 0; pass < 6; pass++) for (let i = 1; i < N; i++) { const d = angle[i] - angle[i - 1], x = Math.abs(d) - .014; if (x > 0) { const c = Math.sign(d) * x / 2; angle[i] -= c; angle[i - 1] += c; rate[i] -= c * 20; rate[i - 1] += c * 20; } }
    lagClock += dt;
    if (lagClock >= 1 / 90) { lagClock = 0; past.copyWithin((N + 1) * 2, 0, (N + 1) * 2 * (LAG - 1)); }
    for (let i = 0; i <= N; i++) { const k = Math.min(i, N - 1); past[i * 2] = angle[k]; past[i * 2 + 1] = rate[k]; }
  }

  // ---- the pointer, in photo pixels
  const splats = Array.from({ length: SPLATS }, () => ({ x: 0, y: 0, at: -99, reach: 90, px: 0, py: 0 }));
  let turnOf = 0, lx = 0, ly = 0, lt = 0, lookX = -.5, lookY = -.8, aimX = -.5, aimY = -.8, gazeX = 0, gazeY = 0, rect = null, view = [0, 0, 1, 1], crop = [0, 0, 1, 1];
  const toPhoto = (x, y) => [(crop[0] + (view[0] + (x - rect.left) / rect.width * view[2]) * crop[2]) * SIZE[0], (crop[1] + (view[1] + (y - rect.top) / rect.height * view[3]) * crop[3]) * SIZE[1]];
  function stir(e) {
    if (!ready || !seen) return;
    rect = canvas.getBoundingClientRect();
    const [x, y] = toPhoto(e.clientX, e.clientY), time = performance.now(), dt = Math.max(8, time - lt);
    const ex = x - 1268, ey = y - 408, far = Math.hypot(ex, ey) || 1;
    if (!prowls) { aimX = ex / far; aimY = ey / far; }
    if (time - lt < 120) {
      const vx = Math.max(-2.6, Math.min(2.6, (x - lx) / dt)), vy = Math.max(-2.6, Math.min(2.6, (y - ly) / dt)), speed = Math.hypot(vx, vy);
      if (speed > .05) {
        FEATHERS.forEach((f, i) => {
          let near = 0;
          for (let k = 0; k < 3; k++) near = Math.max(near, Math.exp(-((x - f[k * 2]) ** 2 + (y - f[k * 2 + 1]) ** 2) / 7200) * (.45 + .3 * k));
          if (near < .02) return;
          const dx = f[4] - f[0], dy = f[5] - f[1], l = Math.hypot(dx, dy) || 1;
          force[i] += (vx * -dy + vy * dx) / l * near * 14;
        });
        const s = splats[turnOf % SPLATS];
        if (now - splats[(turnOf + SPLATS - 1) % SPLATS].at > .07) { turnOf++; Object.assign(s, { x, y, at: now, reach: 80, px: vx * 9, py: vy * 9 }); }
      }
    }
    lx = x; ly = y; lt = time;
  }
  addEventListener("pointermove", stir, { passive: true });
  addEventListener("pointerdown", (e) => {
    if (!ready || !seen) return;
    rect = canvas.getBoundingClientRect();
    if (e.clientX < rect.left || e.clientX > rect.right || e.clientY < rect.top || e.clientY > rect.bottom) return;
    const [x, y] = toPhoto(e.clientX, e.clientY);
    if (x > 760 && x < 1672) { blow(1.1, 1.5); perk(1.8); }
  }, { passive: true });
  addEventListener("scroll", () => { const d = scrollY - lastY; lastY = scrollY; if (seen) scrollPush = Math.max(-.1, Math.min(.13, scrollPush + d * .00055)); }, { passive: true });
  // it notices when you reach for a button
  document.querySelectorAll(".band .btn").forEach((b) => { for (const [on, off] of [["pointerenter", "pointerleave"], ["focus", "blur"]]) { b.addEventListener(on, () => { watch = 1; perk(.8); }); b.addEventListener(off, () => { watch = 0; }); } });

  // Contact: a red light keeps coming closer in the dark. Each time the bird turns, looks straight at it, and it slips away
  // (a teal glint in the eye). When you type, the bird watches your words instead.
  const prowls = "prowl" in box.dataset, form = prowls && document.querySelector("[data-contact-form]"), red = [420, 330, 0];
  let typing = -9, clock = 2.3, fled = -9, seenIt = 0, glint = 0, tilt = 0, wantTilt = 0;
  // where to look, from a point of the photo: the full range of the eye, not only a direction
  const eyeTo = (px, py, far = 620) => { aimX = Math.max(-1, Math.min(1, (px - 1268) / far)); aimY = Math.max(-1, Math.min(1, (py - 408) / 300)); };
  if (form) {
    const pen = document.createElement("canvas").getContext("2d");
    const at = (e) => { const f = e.target; if (!f.matches("input, textarea, select")) return; typing = now + 4; const r = f.getBoundingClientRect(), s = getComputedStyle(f); pen.font = s.font; const line = f.matches("select") ? "" : String(f.value || "").slice(0, f.selectionStart ?? undefined).split("\n").pop(); rect = canvas.getBoundingClientRect(); eyeTo(...toPhoto(r.left + 14 + Math.min(r.width - 28, pen.measureText(line).width), r.top + r.height / 2), 1150); wantTilt = aimY * .022 - .012; };
    form.addEventListener("focusin", (e) => { if (!watch) { fled = red[2] > .05 ? now : -9; blow(.8, 1.2); } watch = 1; perk(1); at(e); }); form.addEventListener("focusout", () => { watch = 0; typing = now + 1.2; }); form.addEventListener("input", at);
    form.addEventListener("submit", () => { blinkAt = now + .1; perk(2.4); });
  }
  const prowl = (dt) => {
    const left = (crop[0] + view[0] * crop[2]) * SIZE[0], wide = view[2] * crop[2] * SIZE[0], small = innerWidth <= 700, you = watch || now < typing;
    const far = [left + wide * (small ? .24 : .40), 150], near = small ? [left + wide * .34, 262] : [Math.max(870, left + wide * .47), 250]; // in the dark, and close to the bird
    if (!you) clock += dt; const c = clock % 7.4, soft = (k) => k * k * (3 - 2 * k), in_ = soft(Math.max(0, Math.min(1, (c - 2.6) / 1.9))), out = soft(Math.max(0, Math.min(1, (c - 4.9) / 1.5)));
    if (c > 4.45 && c < 5.6 && !seenIt && !you) { seenIt = 1; perk(1.5); blow(.75, 1.1); } if (c < 1) seenIt = 0;
    let x = far[0] + (near[0] - far[0]) * in_ + 26 * Math.sin(now * .9) * (1 - in_), y = far[1] + (near[1] - far[1]) * in_ + 34 * Math.sin(now * .63 + 1) * (1 - in_), k = .42 + .58 * in_;
    x += (left - 160 - x) * out; y += (90 - y) * out; k *= 1 - out;
    if (you) { const f = Math.min(1, (now - fled) / .8); x = red[0] + (left - 200 - red[0]) * f * .2; y = red[1] - 3 * f; k = red[2] * (1 - f * .12); if (f >= 1) k = 0; }
    const go = you ? 1 : 1 - Math.exp(-dt * 9); red[0] += (x - red[0]) * go; red[1] += (y - red[1]) * go; red[2] += (k * (.88 + .12 * Math.sin(now * 5.1) * Math.sin(now * 3.3)) - red[2]) * (you ? 1 : 1 - Math.exp(-dt * 7));
    const teal = you ? 0 : Math.max(0, 1 - Math.abs(c - 6.9) / .45); glint += (teal - glint) * (1 - Math.exp(-dt * 10));
    if (!you) { eyeTo(red[0], red[1]); wantTilt = c > 4.4 && c < 6 ? -.030 : -.004 + aimY * .006; }
    tilt += (wantTilt - tilt) * (1 - Math.exp(-dt * (c > 4.4 && c < 5 && !you ? 9 : 3.4)));
  };

  Promise.all([bitmap(img.currentSrc || img.src), bitmap(box.dataset.map), program()]).then(([photo, map, p]) => {
    gl.useProgram(p);
    const at = {}, u = (n) => at[n] || (at[n] = gl.getUniformLocation(p, n));
    gl.bindBuffer(gl.ARRAY_BUFFER, gl.createBuffer());
    gl.bufferData(gl.ARRAY_BUFFER, new Float32Array([0, 0, 2, 0, 0, 2]), gl.STATIC_DRAW);
    const a = gl.getAttribLocation(p, "a"); gl.enableVertexAttribArray(a); gl.vertexAttribPointer(a, 2, gl.FLOAT, false, 0, 0);
    gl.pixelStorei(gl.UNPACK_ALIGNMENT, 1);
    texture(0);
    texture(1); gl.texImage2D(gl.TEXTURE_2D, 0, gl.RGB, gl.RGB, gl.UNSIGNED_BYTE, map);
    texture(2);
    gl.uniform1i(u("photo"), 0); gl.uniform1i(u("rig"), 1); gl.uniform1i(u("springs"), 2);
    // the phone's photo is the right-hand part of the wide one
    const take = (b) => { photo = b; gl.activeTexture(gl.TEXTURE0); gl.texImage2D(gl.TEXTURE_2D, 0, gl.RGB, gl.RGB, gl.UNSIGNED_BYTE, b); crop = [1 - b.width / SIZE[0], 0, b.width / SIZE[0], 1]; gl.uniform4fv(u("crop"), crop); };
    take(photo);
    let sharp = Math.min(devicePixelRatio || 1, 2), slow = 0, frames = 0;
    const fit = () => {
      const w = box.clientWidth, h = box.clientHeight; if (!w || !h) return;
      canvas.width = Math.round(Math.min(w * sharp, 2600)); canvas.height = Math.round(canvas.width * h / w);
      gl.viewport(0, 0, canvas.width, canvas.height);
      // the same cut as the photo's own object-fit: cover
      const [ox, oy] = getComputedStyle(img).objectPosition.split(" ").map((s) => parseFloat(s) / 100), z = Math.max(w / photo.width, h / photo.height), vw = w / (photo.width * z), vh = h / (photo.height * z);
      view = [(1 - vw) * ox, (1 - vh) * oy, vw, vh]; gl.uniform4fv(u("view"), view);
    };
    const draw = (dt) => {
      const ease = (k) => 1 - Math.exp(-dt * k), n = Math.max(1, Math.min(8, Math.round(dt * 180)));
      for (let i = 0; i < n; i++) step(dt / n);
      while (gusts.length && now > gusts[0].at + gusts[0].long + 1) gusts.shift();
      if (prowls) prowl(dt);
      gust += (Math.min(1.2, gustAt(now - .15) + Math.abs(scrollPush) * 6) - gust) * ease(7.6);
      const k = now - blinkAt; blink = k < 0 || k > .24 ? 0 : k < .075 ? k / .075 : k < .11 ? 1 : 1 - (k - .11) / .13;
      if (k > .24 && blinkAt < 1e8) blinkAt = now + 4 + Math.random() * 5;
      pupil += ((now < alertUntil || watch ? .2 : -.03) - pupil) * ease(5.6);
      lookX += (aimX - lookX) * ease(3.7); lookY += (aimY - lookY) * ease(3.7); gazeX += (aimX * (prowls ? 8.5 : 2.6) - gazeX) * ease(9); gazeY += (aimY * (prowls ? 7 : 1.8) - gazeY) * ease(9);
      gl.activeTexture(gl.TEXTURE2);
      gl.texImage2D(gl.TEXTURE_2D, 0, gl.RG16F, N + 1, LAG, 0, gl.RG, gl.FLOAT, past);
      gl.uniform1f(u("t"), now % 3600); gl.uniform1f(u("gust"), gust); gl.uniform1f(u("blink"), blink * blink * (3 - 2 * blink)); gl.uniform1f(u("pupil"), pupil); gl.uniform3f(u("red"), red[0], red[1], prowls ? red[2] : 0); gl.uniform1f(u("tilt"), prowls ? tilt : 0); gl.uniform1f(u("glint"), prowls ? glint : 0);
      gl.uniform2f(u("look"), lookX, lookY || .001); gl.uniform2f(u("gaze"), gazeX, gazeY);
      gl.uniform4fv(u("splat"), splats.flatMap((s) => [s.x, s.y, now - s.at, s.reach])); gl.uniform2fv(u("push"), splats.flatMap((s) => [s.px, s.py]));
      gl.drawArrays(gl.TRIANGLES, 0, 3);
    };
    let last = 0;
    const frame = (time) => {
      raf = requestAnimationFrame(frame);
      const gap = time - last; last = time;
      if (gap <= 0) return;
      draw(Math.min(gap, 50) / 1000);
      // can't keep up: draw fewer pixels, and if that isn't enough play the film. 30 a second is fine: that is
      // all a phone saving its battery allows
      if (++frames > 30 && gap < 250) { slow = gap > (sharp > 1 ? 24 : 45) ? slow + 1 : Math.max(0, slow - .5); if (slow > 45) { slow = 0; frames = 0; if (sharp > 1) { sharp = Math.max(1, sharp * .7); fit(); } else { quit(); film(); } } }
    };
    const go = () => { const run = !held && seen && !document.hidden && !still.matches && canvas.isConnected; if (run && !raf) { last = performance.now(); frames = 0; raf = requestAnimationFrame(frame); } if (!run) stop(); };
    fit(); draw(.001);
    img.after(canvas); ready = true;
    requestAnimationFrame(() => { canvas.classList.add("on"); box.dataset.bird = "live"; });
    new ResizeObserver(() => { fit(); draw(.001); }).observe(box);
    new IntersectionObserver((e) => { seen = e[e.length - 1].isIntersecting; go(); }).observe(box);
    document.addEventListener("visibilitychange", go);
    still.addEventListener("change", () => { if (still.matches) quit(); });
    img.addEventListener("load", () => bitmap(img.currentSrc).then((b) => { take(b); fit(); draw(.001); }).catch(quit)); // the window crossed the phone width
    canvas.addEventListener("webglcontextlost", quit);
    // the first moment: a gust goes through the crest, then the bird looks up
    blow(1.15, 1.7, now + .25); perk(0); blinkAt = now + 1.75; nextAlert = now + 1.7;
    go();
    if (window.onfeathers) window.onfeathers({ draw, stop: () => { held = true; stop(); }, blow, perk, canvas, angle, set: (o) => { if ("blinkAt" in o) blinkAt = now + o.blinkAt; if ("watch" in o) watch = o.watch; if ("nextGust" in o) nextGust = now + o.nextGust; } }); // for the picture checks
  }).catch(() => { quit(); film(); });
})();
