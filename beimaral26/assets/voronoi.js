// Slow-moving Voronoi background for the home page hero.
// Needs d3-delaunay (global d3.Delaunay) loaded before this file.
(() => {
  const canvas = document.getElementById("hero-bg");
  if (!canvas || !window.d3 || !d3.Delaunay) return;
  const hero = canvas.parentElement;
  const ctx = canvas.getContext("2d");
  const reduceMotion = matchMedia("(prefers-reduced-motion: reduce)");
  const darkMode = matchMedia("(prefers-color-scheme: dark)");
  const pts = [];
  const vel = [];
  let w = 0, h = 0, mouse = null, onScreen = true, frame = 0, colors = {};

  function readColors() {
    const cs = getComputedStyle(document.documentElement);
    colors = { line: cs.getPropertyValue("--voronoi-line").trim(), dot: cs.getPropertyValue("--voronoi-dot").trim() };
  }

  function resize() {
    const r = hero.getBoundingClientRect();
    const dpr = Math.min(window.devicePixelRatio || 1, 2);
    w = r.width;
    h = r.height;
    canvas.width = Math.round(w * dpr);
    canvas.height = Math.round(h * dpr);
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);

    const count = Math.round(Math.min(28, Math.max(12, (w * h) / 40000)));
    while (pts.length < count) {
      pts.push([Math.random() * w, Math.random() * h]);
      const angle = Math.random() * Math.PI * 2;
      const speed = 0.12 + Math.random() * 0.22;
      vel.push([Math.cos(angle) * speed, Math.sin(angle) * speed]);
    }
    pts.length = vel.length = count;
    for (const p of pts) {
      p[0] = Math.min(p[0], w);
      p[1] = Math.min(p[1], h);
    }
    draw();
  }

  function draw() {
    if (!w || !h) return;
    const all = mouse ? pts.concat([mouse]) : pts;
    const voronoi = d3.Delaunay.from(all).voronoi([0, 0, w, h]);
    ctx.clearRect(0, 0, w, h);
    ctx.beginPath();
    voronoi.render(ctx);
    ctx.lineWidth = 1.2;
    ctx.strokeStyle = colors.line;
    ctx.stroke();
    ctx.beginPath();
    for (const [x, y] of pts) {
      ctx.moveTo(x + 2.5, y);
      ctx.arc(x, y, 2.5, 0, Math.PI * 2);
    }
    ctx.fillStyle = colors.dot;
    ctx.fill();
  }

  function step() {
    for (let i = 0; i < pts.length; i++) {
      const p = pts[i], v = vel[i];
      p[0] += v[0];
      p[1] += v[1];
      if ((p[0] < 0 && v[0] < 0) || (p[0] > w && v[0] > 0)) v[0] = -v[0];
      if ((p[1] < 0 && v[1] < 0) || (p[1] > h && v[1] > 0)) v[1] = -v[1];
    }
  }

  function loop() {
    frame = 0;
    if (!onScreen || reduceMotion.matches) return;
    step();
    draw();
    frame = requestAnimationFrame(loop);
  }
  const start = () => { if (!frame) frame = requestAnimationFrame(loop); };

  hero.addEventListener("pointermove", (e) => {
    if (e.pointerType !== "mouse") return;
    const r = hero.getBoundingClientRect();
    mouse = [e.clientX - r.left, e.clientY - r.top];
    if (reduceMotion.matches) draw();
  });
  hero.addEventListener("pointerleave", () => {
    mouse = null;
    if (reduceMotion.matches) draw();
  });

  new IntersectionObserver(([entry]) => {
    onScreen = entry.isIntersecting;
    if (onScreen) start();
  }).observe(hero);
  new ResizeObserver(resize).observe(hero);
  darkMode.addEventListener("change", () => { readColors(); draw(); });
  reduceMotion.addEventListener("change", start);

  readColors();
  resize();
  start();
})();
