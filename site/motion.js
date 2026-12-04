const canvas = document.querySelector('.strands');
const button = document.querySelector('.motion-control');
const context = canvas.getContext('2d');

if (context) {
  const reducedMotion = matchMedia('(prefers-reduced-motion: reduce)');
  let width = 0;
  let height = 0;
  let time = 0;
  let lastFrame = null;
  let frame = 0;
  let inView = false;
  let paused = false;
  let gradient;
  let highlight;

  function draw() {
    context.clearRect(0, 0, width, height);
    context.strokeStyle = gradient;
    context.lineWidth = 1;

    for (let strand = 0; strand < 30; strand += 1) {
      const layer = strand / 29;
      context.beginPath();
      for (let step = 0; step <= 72; step += 1) {
        const progress = step / 72;
        const envelope = Math.sin(Math.PI * progress);
        const fold = Math.sin(progress * 7.2 - 1.6 + time);
        const drift = Math.sin(progress * 9.5 + time * .78 + layer * 2);
        const y = height * (.88 - envelope * .22 + fold * .14 + (layer - .5) * (.12 + envelope * .34) + drift * .065);
        const x = width * progress;
        if (step === 0) context.moveTo(x, y);
        else context.lineTo(x, y);
      }
      context.globalAlpha = .33 + layer * .42;
      context.stroke();
    }

    const radius = Math.min(width * .57, 288) / 2;
    const angle = time * .9 - .8;
    context.globalAlpha = .9;
    context.strokeStyle = highlight;
    context.lineWidth = 1.5;
    context.beginPath();
    context.arc(width / 2, height / 2, radius, angle, angle + .42);
    context.stroke();
    context.globalAlpha = 1;
  }

  function resize() {
    const bounds = canvas.getBoundingClientRect();
    const density = Math.min(devicePixelRatio, 2);
    width = bounds.width;
    height = bounds.height;
    canvas.width = Math.round(width * density);
    canvas.height = Math.round(height * density);
    context.setTransform(density, 0, 0, density, 0, 0);

    gradient = context.createLinearGradient(0, 0, width, 0);
    gradient.addColorStop(0, '#8b7cff12');
    gradient.addColorStop(.23, '#aa8affb0');
    gradient.addColorStop(.56, '#8b9bff64');
    gradient.addColorStop(.83, '#4fd1e880');
    gradient.addColorStop(1, '#4fd1e816');
    highlight = context.createLinearGradient(0, 0, width, height);
    highlight.addColorStop(0, '#b9a9ff');
    highlight.addColorStop(1, '#69d8eb');
    draw();
  }

  function animate(timestamp) {
    if (lastFrame !== null) time += Math.min(timestamp - lastFrame, 50) / 1600;
    lastFrame = timestamp;
    draw();
    frame = requestAnimationFrame(animate);
  }

  function syncPlayback() {
    button.hidden = reducedMotion.matches;
    button.textContent = paused ? '모션 재생' : '모션 일시정지';
    const playing = inView && !document.hidden && !paused && !reducedMotion.matches;
    if (playing && !frame) frame = requestAnimationFrame(animate);
    if (!playing && frame) {
      cancelAnimationFrame(frame);
      frame = 0;
      lastFrame = null;
    }
  }

  button.addEventListener('click', () => {
    paused = !paused;
    syncPlayback();
  });
  reducedMotion.addEventListener('change', syncPlayback);
  document.addEventListener('visibilitychange', syncPlayback);
  new ResizeObserver(resize).observe(canvas);
  new IntersectionObserver(([entry]) => {
    inView = entry.isIntersecting;
    syncPlayback();
  }).observe(canvas);
}
