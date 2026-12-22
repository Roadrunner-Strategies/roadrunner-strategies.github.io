(() => {
  const menu = document.querySelector(".menu");
  if (menu) document.addEventListener("click", (e) => { if (menu.open && (e.target === menu || !menu.contains(e.target))) menu.open = false; });
  document.addEventListener("keydown", (e) => { if (e.key === "Escape" && menu && menu.open) { menu.open = false; menu.querySelector("summary").focus(); } });
  // The Solutions list in the header closes on a click anywhere else, on Escape, and when another one opens.
  const drops = [...document.querySelectorAll(".drop")];
  document.addEventListener("click", (e) => drops.forEach((d) => { if (d.open && !d.contains(e.target)) d.open = false; }));
  document.addEventListener("keydown", (e) => { const d = drops.find((x) => x.open); if (e.key === "Escape" && d) { d.open = false; d.querySelector("summary").focus(); } });
  drops.forEach((d) => d.addEventListener("toggle", () => { if (d.open) drops.forEach((x) => { if (x !== d) x.open = false; }); }));

  const all = (q, root = document) => [...root.querySelectorAll(q)];
  const make = (tag, cls, parent) => { const el = document.createElement(tag); el.className = cls; if (parent) parent.append(el); return el; };
  const clamp = (v, lo, hi) => Math.max(lo, Math.min(hi, v));
  const still = matchMedia("(prefers-reduced-motion: reduce)");
  const wide = matchMedia("(min-width: 1000px)");
  const phone = matchMedia("(max-width: 640px)");
  const low = matchMedia("(max-height: 479px)");
  const paper = matchMedia("print");
  let printing = false;
  addEventListener("beforeprint", () => { printing = true; });
  addEventListener("afterprint", () => { printing = false; });
  const bar = document.querySelector(".top");

  // Pages fade into each other (@view-transition in site/css.mjs). The demo is its own app and takes no part, so leaving
  // for it skips the fade; a browser would otherwise report the missing half as an error.
  addEventListener("pageswap", (e) => {
    const fade = e.viewTransition;
    if (!fade) return;
    [fade.ready, fade.finished, fade.updateCallbackDone].forEach((p) => p && p.catch(() => {}));
    if (e.activation && /\/demo\//.test(e.activation.entry.url)) fade.skipTransition();
  });

  // The demo opens dark, like the pictures. Until December 2026 this script saved "light" for every first visit, and the
  // demo can't tell that from a choice, so it is cleared once. A look picked in the demo after that is kept.
  try {
    if (!localStorage.getItem("rr-site-dark")) {
      if (localStorage.getItem("rr-theme-choice") === "light") ["rr-theme-choice", "rr-theme"].forEach((k) => localStorage.removeItem(k));
      localStorage.setItem("rr-site-dark", "1");
    }
  } catch (_) { /* storage is off: the demo opens in its own default, which is dark */ }

  // One scroll listener for everything that follows the page.
  const followers = [];
  let asked = 0;
  const follow = () => { if (!asked) asked = requestAnimationFrame(() => { asked = 0; followers.forEach((f) => f()); }); };
  followers.push(() => {
    const room = document.documentElement.scrollHeight - innerHeight;
    bar.style.setProperty("--read", (room > 0 ? clamp(scrollY / room, 0, 1) * 100 : 0).toFixed(2) + "%");
    bar.classList.toggle("away", scrollY > 8);
  });
  addEventListener("scroll", follow, { passive: true });
  addEventListener("resize", follow);

  // A picture has a desktop version and, usually, one taken at 390 px, each with its own declared size and regions.
  const small = (shot) => phone.matches && shot.querySelector("source");
  const sizeOf = (shot) => { const el = small(shot) || shot.querySelector("img"); return [+el.getAttribute("width"), +el.getAttribute("height")]; };
  const putRing = (ring, x, y, w, h, jump) => {
    if (jump) ring.style.transition = "none";
    ring.style.transform = "translate(" + x + "px," + y + "px)";
    ring.style.width = w + "px";
    ring.style.height = h + "px";
    if (jump) { ring.offsetWidth; ring.style.transition = ""; }
  };

  // Guided product screens: the picture stays in view, and moves to what the text beside it is about.
  function guide(root) {
    const beats = all(".beat", root);
    const shots = all(".shot", root);
    const homes = shots.map((s) => s.parentNode);
    const shotOf = beats.map((b) => shots.indexOf(b.closest(".chapter").querySelector(".shot")));
    const regionOf = (b, s) => {
      const text = small(s) || (phone.matches && !s.querySelector("source") && b.dataset.phone) ? b.dataset.phone : b.dataset.at;
      return text ? text.split(",").map(Number) : null;
    };
    let stage, frame, ring, marks, label, text, now = -2, on = false, later = 0;

    function camera(shot, at) {
      const [w, h] = sizeOf(shot);
      const W = frame.clientWidth, H = frame.clientHeight, pad = wide.matches ? 26 : 12;
      const tall = !wide.matches, air = h > w && !tall ? 28 : 0;
      let z = tall ? W / w : Math.min(W / w, (H - 2 * air) / h), cx = w / 2, cy = tall ? 0 : h / 2;
      if (at) {
        const most = small(shot) ? 1.12 : 1.3;
        z = clamp(Math.min((W - 2 * pad) / at[2], (H - 2 * pad) / at[3]), Math.min(z, most), most);
        if (!tall) z = Math.max(z, Math.min(W / w, most));
        cx = at[0] + at[2] / 2; cy = at[1] + at[3] / 2;
      }
      const place = (room, size, c) => (size <= room ? (room - size) / 2 : clamp(room / 2 - c * z, room - size, 0));
      return { x: place(W, w * z, cx), y: place(H, h * z, cy), z, W, H };
    }
    const move = (shot, v) => { shot.style.transform = "translate(" + v.x.toFixed(2) + "px," + v.y.toFixed(2) + "px) scale(" + v.z.toFixed(4) + ")"; };

    function show(n, jump) {
      if (n === now && !jump) return;
      const beat = beats[n], shot = shots[shotOf[n] || 0], same = !jump && shot.classList.contains("up");
      const at = beat ? regionOf(beat, shot) : null;
      now = n;
      clearTimeout(later);
      const v = camera(shot, at);
      if (!same) {
        shot.style.transition = "none";
        move(shot, jump ? v : camera(shot, null));
        shot.offsetWidth;
        shot.style.transition = "";
        ring.classList.remove("lit");
      }
      move(shot, v);
      beats.forEach((b, i) => b.classList.toggle("now", i === n));
      marks.forEach((m, i) => m.classList.toggle("past", i <= n));
      shots.forEach((s) => { const up = s === shot; s.classList.toggle("up", up); s.querySelector("a").tabIndex = up ? 0 : -1; });
      frame.classList.toggle("desk", sizeOf(shot)[1] > sizeOf(shot)[0] && !small(shot));
      root.classList.toggle("whole", !at);
      label.textContent = shot.dataset.name;
      text.href = shot.querySelector("a").href;
      if (!at) return ring.classList.remove("lit");
      const edge = 5;
      const x = clamp(v.x + at[0] * v.z, edge, v.W - edge), y = clamp(v.y + at[1] * v.z, edge, v.H - edge);
      const r = [x, y, clamp(v.x + (at[0] + at[2]) * v.z, edge, v.W - edge) - x, clamp(v.y + (at[1] + at[3]) * v.z, edge, v.H - edge) - y].map(Math.round);
      const light = (cut) => { ring.style.setProperty("--hl", beat.style.getPropertyValue("--hl")); putRing(ring, ...r, cut); ring.classList.add("lit"); };
      if (same) light(!ring.classList.contains("lit"));
      else later = setTimeout(() => light(true), jump ? 0 : 1000);
    }

    // The beat being read is the last one to pass the reading line. Before the first one (-1) the whole screen shows.
    function pick(jump) {
      const box = root.getBoundingClientRect();
      if (!jump && (box.bottom < -200 || box.top > innerHeight + 200)) return;
      const under = stage.getBoundingClientRect();
      const line = wide.matches ? bar.offsetHeight + (innerHeight - bar.offsetHeight) * .72 : under.bottom + (innerHeight - under.bottom) * .45;
      let n = -1;
      beats.forEach((b, i) => { const r = b.getBoundingClientRect(); if (r.top + (wide.matches ? r.height / 2 : 0) <= line) n = i; });
      show(n, jump);
    }

    function set(want) {
      if (want === on) { if (on) pick(true); return; }
      on = want;
      if (on) {
        const texts = make("div", "chapters");
        texts.append(...all(".chapter", root));
        stage = make("div", "stage");
        frame = make("div", "stage-frame", stage);
        frame.append(...shots);
        shots.forEach((s) => { const [w, h] = sizeOf(s); s.style.width = w + "px"; s.style.height = h + "px"; });
        ring = make("div", "ring", frame);
        const line = make("div", "stage-bar", stage);
        line.setAttribute("aria-hidden", "true");
        marks = beats.map((b) => { const m = make("i", "", line); m.style.setProperty("--hl", b.style.getPropertyValue("--hl")); return m; });
        const foot = make("p", "stage-name", stage);
        label = make("span", "", foot);
        text = make("a", "", foot);
        text.textContent = "Open this screen in the live demo";
        root.append(...(wide.matches ? [texts, stage] : [stage, texts]));
        root.classList.add("on");
        pick(true);
      } else {
        clearTimeout(later);
        root.classList.remove("on", "whole");
        shots.forEach((s, i) => { s.removeAttribute("style"); s.classList.remove("up"); s.querySelector("a").removeAttribute("tabindex"); homes[i].append(s); });
        beats.forEach((b) => b.classList.remove("now"));
        root.append(...all(".chapter", root));
        all(".chapters", root).forEach((el) => el.remove());
        stage.remove();
        now = -2;
      }
    }
    const fit = () => { const want = !still.matches && !low.matches && !paper.matches && !printing; if (on && want) set(false); set(want); };
    [still, wide, phone, low, paper].forEach((m) => m.addEventListener("change", fit));
    addEventListener("beforeprint", fit);
    addEventListener("afterprint", fit);
    followers.push(() => on && pick(false));
    let width = innerWidth;
    addEventListener("resize", () => { if (on && (wide.matches || innerWidth !== width)) { width = innerWidth; pick(true); } });
    fit();
    // Pictures load as the story comes near, and are ready before their turn.
    new IntersectionObserver((seen, io) => { if (seen.some((e) => e.isIntersecting)) { io.disconnect(); all("img", root).forEach((i) => { i.loading = "eager"; }); } }, { rootMargin: "1200px" }).observe(root);
  }

  // Once, when the first picture comes into view: each key phrase of the opening line, with the part of the screen it names.
  function tour(shot) {
    const keys = all(".band .k");
    const picture = shot.querySelector("picture"), img = picture.querySelector("img");
    const steps = JSON.parse(shot.dataset.tour);
    const run = async () => {
      await img.decode().catch(() => {});
      const pause = (ms) => new Promise((done) => setTimeout(done, ms));
      const box = make("span", "tour");
      picture.replaceWith(box);
      box.append(picture);
      const ring = make("span", "ring", box);
      for (const [i, step] of steps.entries()) {
        const [w] = sizeOf(shot), z = img.clientWidth / w;
        const at = (small(shot) && step.phone) || step.at;
        ring.style.setProperty("--hl", "var(--" + step.hl + ")");
        putRing(ring, ...at.map((v) => Math.round(v * z)), i === 0);
        ring.classList.add("lit");
        keys[i].classList.add("lit");
        await pause(1500);
      }
      ring.classList.remove("lit");
      await pause(500);
      box.replaceWith(picture);
    };
    const seen = new IntersectionObserver((es) => { if (es.some((e) => e.isIntersecting)) { seen.disconnect(); setTimeout(run, 1150); } }, { threshold: phone.matches ? .3 : .5 });
    seen.observe(shot);
  }

  // A list to explore: on a wide screen one name is always picked and its panel shows beside the list; on a phone it folds.
  const roomy = matchMedia("(min-width: 900px)"), mouse = matchMedia("(hover: hover) and (pointer: fine)");
  function explore(root) {
    const items = all(".x-item", root).map((el) => ({ button: el.querySelector("button"), panel: el.querySelector(".x-panel") }));
    const pick = (n) => items.forEach(({ button, panel }, i) => { button.setAttribute("aria-expanded", String(i === n)); panel.classList.toggle("now", i === n); });
    items.forEach(({ button }, i) => {
      let soon = 0;
      button.addEventListener("click", () => pick(!roomy.matches && button.getAttribute("aria-expanded") === "true" ? -1 : i));
      button.addEventListener("pointerenter", (e) => { if (roomy.matches && mouse.matches && e.pointerType === "mouse") soon = setTimeout(() => pick(i), 130); });
      button.addEventListener("pointerleave", () => clearTimeout(soon));
      button.addEventListener("keydown", (e) => {
        const to = { ArrowDown: i + 1, ArrowUp: i - 1, Home: 0, End: items.length - 1 }[e.key];
        if (to === undefined || !items[to]) return;
        e.preventDefault(); items[to].button.focus(); if (roomy.matches) pick(to);
      });
    });
    pick(0);
    root.classList.add("on");
    roomy.addEventListener("change", () => { if (roomy.matches && !root.querySelector(".x-panel.now")) pick(0); });
    // on paper everything is open
    addEventListener("beforeprint", () => root.classList.remove("on"));
    addEventListener("afterprint", () => root.classList.add("on"));
  }

  // One large sentence: its words light up as it comes up the window.
  function say(el) {
    const words = [];
    const split = (node) => [...node.childNodes].forEach((n) => {
      if (n.nodeType !== 3) return split(n);
      const bits = document.createDocumentFragment();
      n.data.split(/(\s+)/).forEach((w) => { if (!w.trim()) return bits.append(w); const s = make("span", "w", bits); s.textContent = w; words.push(s); });
      n.replaceWith(bits);
    });
    split(el);
    let done = 0;
    followers.push(() => {
      if (done === words.length) return;
      const box = el.getBoundingClientRect(), n = Math.round(clamp((innerHeight * .9 - box.top) / (box.height + innerHeight * .3), 0, 1) * words.length);
      for (; done < n; done++) words[done].classList.add("lit");
    });
  }

  // The pointer carries a lantern over every surface.
  const lantern = (el) => el.addEventListener("pointermove", (e) => {
    const box = el.getBoundingClientRect();
    el.style.setProperty("--mx", (e.clientX - box.left).toFixed(0) + "px");
    el.style.setProperty("--my", (e.clientY - box.top).toFixed(0) + "px");
  }, { passive: true });

  // The picture a page closes on moves a little slower than the page.
  function drift(el) {
    followers.push(() => {
      const box = el.getBoundingClientRect();
      if (box.bottom < 0 || box.top > innerHeight) return;
      el.style.setProperty("--drift", clamp((box.top + box.height / 2 - innerHeight / 2) / innerHeight, -1, 1).toFixed(3));
    });
  }

  // Things that arrive once. Only what is still below the window waits, so nothing on screen ever disappears.
  const below = (el) => el.getBoundingClientRect().top > innerHeight * .92;
  const arrive = (els, share, from, to) => {
    const io = new IntersectionObserver((seen) => seen.forEach((e) => {
      if (!e.isIntersecting) return;
      io.unobserve(e.target);
      e.target.classList.remove(from);
      e.target.classList.add(to);
    }), { threshold: share, rootMargin: "0px 0px -6% 0px" });
    els.filter(below).forEach((el) => { el.classList.add(from); io.observe(el); });
    addEventListener("beforeprint", () => els.forEach((el) => el.classList.remove(from)));
  };

  // The scenes (site/scenes, scene() in ui.mjs). A section shows its plain version unless this browser can really draw: a
  // graphics card, no request for less motion or less data, and room. That is settled here, before anything is read, so
  // nothing jumps. The drawing itself loads as the section comes near.
  const scenes = all("[data-scene]");
  const draws = scenes.length > 0 && !still.matches && !low.matches && !(navigator.connection && navigator.connection.saveData) && (() => {
    const gl = document.createElement("canvas").getContext("webgl2");
    if (!gl) return false;
    const card = gl.getExtension("WEBGL_debug_renderer_info"), name = gl.getParameter(card ? card.UNMASKED_RENDERER_WEBGL : gl.RENDERER);
    const lose = gl.getExtension("WEBGL_lose_context"); if (lose) lose.loseContext();
    return !/swiftshader|llvmpipe|softpipe|software|basic render/i.test(name);
  })();
  if (draws) {
    const near = new IntersectionObserver((seen) => seen.forEach((e) => {
      if (!e.isIntersecting) return;
      near.unobserve(e.target);
      const s = make("script", ""); s.src = e.target.dataset.src; s.onerror = () => e.target.classList.remove("on"); document.head.append(s);
    }), { rootMargin: "1600px" });
    scenes.forEach((s) => { s.classList.add("on"); near.observe(s); });
  }
  const shown = (el) => !el.closest(".scene.on .scene-plain");

  all("[data-story]").forEach(guide);
  all("[data-explore]").forEach(explore);
  if (mouse.matches) all("[data-glow]").forEach(lantern);
  if (!still.matches) {
    all("[data-tour]").forEach(tour);
    all("[data-say]").filter(shown).forEach(say);
    all("[data-drift]").forEach(drift);
    // on a phone these are taller than the window, so a third of one would be a blank screen
    arrive(all("[data-flow], [data-seq]").filter(shown), innerWidth <= 960 ? .08 : .3, "wait", "go");
    arrive(all(".sec .head, .sec .two > div, .row, .sec .after > .shot, .ask-words, .board, .explore, .faq, .table, .side, .sky, .year").filter(shown), .06, "rise", "in");
    // A diagram that keeps moving does so only while it is on screen.
    const live = new IntersectionObserver((seen) => seen.forEach((e) => e.target.classList.toggle("live", e.isIntersecting)), { threshold: .15 });
    all("[data-live]").filter(shown).forEach((el) => live.observe(el));
  }
  follow();

  // The home page's photo comes alive (site/feathers.mjs) once everything else has loaded.
  const photo = document.querySelector("[data-feathers]");
  if (photo && !still.matches) {
    const wake = () => (window.requestIdleCallback || setTimeout)(() => { const s = make("script", ""); s.src = photo.dataset.feathers; document.head.append(s); });
    if (document.readyState === "complete") wake(); else addEventListener("load", wake, { once: true });
  }

  const form = document.querySelector("[data-contact-form]");
  if (!form) return;
  form.hidden = false;
  const plain = document.querySelector("[data-contact-plain]");
  if (plain) plain.hidden = true;
  if (/[?&]topic=partner(&|$)/.test(location.search)) form.elements.interest.value = "white-label";
  // A browser can't tell us whether a mail app opened, so the same message is always here to copy.
  const note = document.querySelector("[data-contact-sent]");
  const sent = (body) => {
    note.textContent = "";
    make("p", "", note).textContent = "Your draft should now be open in your mail app. If nothing opened, send this to drew@roadrunnersecure.com:";
    const text = make("pre", "", note);
    text.textContent = body;
    const copy = make("button", "btn btn-line", note);
    copy.type = "button";
    copy.textContent = "Copy the message";
    copy.addEventListener("click", async () => {
      try { await navigator.clipboard.writeText(body); copy.textContent = "Copied"; }
      catch (_) { getSelection().selectAllChildren(text); copy.textContent = "Selected, press copy"; }
    });
  };
  form.addEventListener("submit", (event) => {
    event.preventDefault();
    const data = new FormData(form);
    const subjects = { demo: "RoadRunner Secure walkthrough", pilot: "RoadRunner Secure pilot", "white-label": "RoadRunner Secure partnership", security: "RoadRunner Secure security review" };
    const topics = { demo: "A walkthrough", pilot: "A pilot", "white-label": "Partnering (MSP or MSSP)", security: "A security review" };
    const interest = data.get("interest") || "demo";
    const line = (label, key) => label + ": " + (data.get(key) || "");
    const body = [line("Name", "name"), line("Work email", "email"), line("Company", "company"), "About: " + (topics[interest] || interest), "", data.get("notes") || ""].join("\n");
    sent(body);
    location.href = "mailto:drew@roadrunnersecure.com?subject=" + encodeURIComponent(subjects[interest] || subjects.demo) + "&body=" + encodeURIComponent(body);
  });
})();
