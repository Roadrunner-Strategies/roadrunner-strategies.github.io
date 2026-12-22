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

// Scroll into the bird's eye: the iris is the 38 sources the product covers (collector/src/findings/registry.js, checked on
// v1.1.174: 38 in Coverage, without the six counts and the two that haven't shipped). Each lights in turn.
const SOURCES = ["Entra privileged roles", "MFA registration", "Conditional Access", "Old sign-in methods", "Sign-in and account settings", "App credentials", "Privileged Identity Management", "Attack paths", "Risky users", "Active Directory", "Intune devices", "Intune policies", "Defender vulnerabilities", "Defender protection", "Detection rules", "Incident triage", "Incidents in the SOC console", "Advanced hunting", "Threat intelligence", "Exchange Online", "Mailboxes", "Mail DNS records", "Defender for Office 365", "Teams", "SharePoint and OneDrive", "Mail and Teams access", "Purview Compliance Manager", "Secure Score", "Secure Score controls", "Defender for Cloud", "Defender for Cloud score", "Regulatory standards", "Compliance evidence", "Network exposure", "Azure logging", "Azure Advisor", "Azure cost", "Proactive measures"];
scene("eye", async (canvas, box) => {
  const gl = gl2(canvas), photo = await picture(box.dataset.photo), N = 38;
  const p = await program(gl, QUAD, `
uniform sampler2D photo; uniform vec2 res, look; uniform float k, t, lit[38], pick, open_; in vec2 v; out vec4 o;
const vec2 EYE = vec2(1268.5, 408.5), SIZE = vec2(1672., 941.); const float R = 33.5, TAU = 6.2831853;
${NOISE}
float ring(vec2 p, float per) { vec2 i = floor(p), f = fract(p); f = f * f * (3. - 2. * f); vec2 a = vec2(mod(i.x, per), i.y), b = vec2(mod(i.x + 1., per), i.y); return mix(mix(hash(a), hash(b), f.x), mix(hash(a + vec2(0, 1)), hash(b + vec2(0, 1)), f.x), f.y); }
float fibre(float a, float r) { float x = a / TAU, w = ring(vec2(x * 24., r * 3.), 24.) * .012; x = fract(x + w); float n = 0.; n += pow(1. - abs(2. * ring(vec2(x * 90., r * 2.2 + 3.), 90.) - 1.), 2.) * .5; n += pow(1. - abs(2. * ring(vec2(x * 210., r * 3.4 + 9.), 210.) - 1.), 3.) * .34; n += ring(vec2(x * 520., r * 6.), 520.) * .2; return n; }
void main() {
  vec2 px = (v - .5) * res; px.y = -px.y;
  float m = min(res.x, res.y), s0 = max(res.x / 1500., res.y / 900.), s1 = m * .4 / R, s = exp(mix(log(s0 * 1.75), log(s1), k));
  vec2 c = mix(vec2(min(1672. - res.x * .5 / s0, 1195.) + (res.x > res.y ? 190. : 40.), 425.), EYE, smoothstep(0., .62, k)); c.x = max(c.x, mix(res.x * .5 / s0, 0., k));
  vec2 q = c + px / s, d = q - EYE; float r = length(d) / R, a = mod(atan(d.x, -d.y) + TAU, TAU);
  vec3 col = texture(photo, q / SIZE).rgb;
  float near = smoothstep(.45, .85, k); vec3 far_ = col;
  // the lids fall out of focus and into the night as we come close
  if (near > 0.) { vec3 b = vec3(0.); for (int i = 0; i < 12; i++) { float g = float(i) * 2.4; b += texture(photo, (q + vec2(cos(g), sin(g)) * sqrt(float(i) / 12.) * mix(4., 9., smoothstep(1., 1.5, r))) / SIZE).rgb; } col = mix(col, b / 12. * mix(1., .34, near), near * smoothstep(1., 1.25, r)); col *= mix(1., smoothstep(2.6, 1.05, r), near); }
  float in_ = smoothstep(.38, .72, k) * smoothstep(1.03, .985, r);
  if (in_ > 0.) {
    float x = a / TAU * 38., id = floor(x), e = abs(fract(x) - .5) * 2., on = lit[int(clamp(id, 0., 37.))];
    float pupil = mix(.44, .5, open_) + (ring(vec2(a / TAU * 30., 1.), 30.) - .5) * .012, u = clamp((r - pupil) / (1. - pupil), 0., 1.);
    float f = fibre(a, u), fa = fibre(a + .006, u) - f, fr = fibre(a, u + .012) - f;
    vec2 n = vec2(fa, fr) * 1.6; float light = clamp(.62 + dot(n, vec2(-.8, .9)) * 1.5, 0., 1.8);
    vec3 deep = vec3(.085, .032, .014), gold = vec3(1., .55, .16), rust = vec3(.62, .2, .055);
    vec3 iris = mix(deep, mix(rust, gold, smoothstep(.75, .0, u)), f * 1.15) * light;
    iris += gold * pow(max(0., 1. - abs(u - .17) * 9.), 2.) * f * .7;                       // the bright ring around the pupil
    iris *= mix(1., .22, smoothstep(.78, 1., u)) * smoothstep(0., .06, u);
    vec3 dark = vec3(.03, .04, .06) + vec3(.05, .07, .1) * f * light * .5;
    float wave = lit[int(clamp(id, 0., 37.))];
    vec3 lit_ = iris * (1. + 1.5 * exp(-pow((wave * 1.5 - u) * 5., 2.)) * step(wave, .995));
    vec3 seg = mix(dark, lit_, smoothstep(u - .1, u + .02, wave * 1.15)); 
    float arc = (1. - e) * TAU / 38. * r * R * s * .5, gap = smoothstep(.6, 2.6, arc), sep = smoothstep(.62, .9, k);
    seg *= mix(1., gap, sep);
    float edge = (1. - on) * smoothstep(3.6, 2.4, arc) * smoothstep(1.4, 2.4, arc); seg += vec3(.32, .4, .5) * edge * sep * .8;
    if (pick >= 0. && abs(id - pick) < .5) seg = seg * 1.5 + vec3(.05, .03, .01);
    vec3 whole = mix(vec3(.004, .005, .01), seg, smoothstep(-.004, .02, r - pupil));
    // what the eye sees: the night sky over a ridge, bent by the cornea
    vec2 g = d / R - look * .035; float dome = length(g - vec2(-.02, -.3)) ; float hill = -.17 + .05 * fbm(vec2(g.x * 7. + 4., 1.)) + g.x * g.x * .3;
    float sky = smoothstep(.40, .33, dome) * smoothstep(hill + .012, hill - .012, g.y); whole += sky * mix(vec3(.16, .26, .5), vec3(.42, .55, .82), smoothstep(-.55, -.12, g.y)) * .34;
    whole += vec3(.7, .8, 1.) * smoothstep(.06, .0, length((g - vec2(-.36, -.06)) * vec2(1., .7))) * .3;
    whole *= 1. - .35 * smoothstep(.5, 1.02, r) * smoothstep(.2, -.9, d.y / R);
    col = mix(col, whole, in_);
  }
  col += (hash(gl_FragCoord.xy + t) - .5) * .012;
  o = vec4(col, 1.);
}`);
  p.use(); const draw = quad(gl, p), lit = new Float32Array(N), names = SOURCES; tex(gl, 0, photo); gl.uniform1i(p.u("photo"), 0);
  const line = box.querySelector(".eye-line"), count = box.querySelector(".eye-count b"), hud = box.querySelector(".scene-view"); let k = 0, pick = -1, look = [0, 0], open = 0, shown = "";
  const say = (s) => { if (s !== shown) { shown = s; line.innerHTML = s; } };
  const aim = (e) => { const r = canvas.getBoundingClientRect(), x = e.clientX - r.left - r.width / 2, y = e.clientY - r.top - r.height / 2, m = Math.min(r.width, r.height) * .4, d = Math.hypot(x, y) / m; look = [clamp(x / r.width * 2, -1, 1), clamp(y / r.height * 2, -1, 1)]; pick = k > .9 && d > .5 && d < 1.03 ? Math.floor(((Math.atan2(x, -y) + Math.PI * 2) % (Math.PI * 2)) / (Math.PI * 2) * N) : -1; };
  canvas.addEventListener("pointermove", aim, { passive: true }); canvas.addEventListener("pointerdown", aim, { passive: true }); canvas.addEventListener("pointerleave", () => { pick = -1; });
  return { size() { gl.viewport(0, 0, canvas.width, canvas.height); }, frame(t, dt) {
    const g = read(box); k += (ease(span(g, .02, .55)) - k) * (1 - Math.exp(-dt * 9));
    const at = span(g, .5, .86) * (N + 3); let n = 0;
    for (let i = 0; i < N; i++) { const want = clamp(at - i); lit[i] += (want - lit[i]) * (1 - Math.exp(-dt * 7)); if (lit[i] > .5) n++; }
    open += ((g > .55 ? 1 : 0) - open) * (1 - Math.exp(-dt * 3)); hud.classList.toggle("close", k > .93); count.textContent = n;
    const cur = Math.min(N - 1, Math.floor(at)); const i = pick >= 0 ? pick : at > .5 && at < N ? cur : -1;
    say(i >= 0 ? `<strong>${names[i]}</strong>` : at >= N ? "One view of Microsoft&nbsp;365, Azure and Active&nbsp;Directory." : "&nbsp;");
    gl.uniform2f(p.u("res"), canvas.width, canvas.height); gl.uniform1f(p.u("k"), k); gl.uniform1f(p.u("t"), t % 10); gl.uniform1fv(p.u("lit"), lit); gl.uniform1f(p.u("pick"), pick); gl.uniform1f(p.u("open_"), open); gl.uniform2f(p.u("look"), ...look); draw();
  } };
});

})();
