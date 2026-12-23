/* ==========================================================================
   Nuka Moodboard Page Controller (v3.0 / Spec v5.4.0)
   Externalized script for strict CSP (script-src 'self').
   ========================================================================== */
(function () {
  const heroMascot = document.getElementById('hero-mascot');
  const heroHint = document.getElementById('hero-hint');
  const gallery = document.getElementById('mascot-gallery');
  const shinyOverlay = document.getElementById('page-shiny-overlay');

  const statesOrder = [
    'idle', 'listening', 'thinking', 'speaking',
    'happy', 'waiting_approval', 'offline', 'sleeping',
    'error', 'petting', 'shiny'
  ];

  gallery.innerHTML = statesOrder.map((st) => {
    const m = NukaUI.STATE_META[st];
    const safeSt = NukaUI.escapeHtml(st);
    return `
      <button type="button" class="m-tile" data-preview-state="${safeSt}">
        <div class="m-tile-art" data-nuka-mascot data-no-bg="1" data-state="${safeSt}"></div>
        <div class="m-tile-name">${NukaUI.escapeHtml(m.label)}</div>
        <div class="m-tile-desc">${NukaUI.escapeHtml(m.desc)}</div>
      </button>`;
  }).join('');
  NukaUI.hydrateMascots(gallery);

  let heroTimer = null;
  let shinyTimer = null;

  function openShinyCenter() {
    clearTimeout(shinyTimer);
    shinyOverlay.classList.add('open');
    shinyTimer = setTimeout(closeShinyCenter, 4500);
  }
  function closeShinyCenter() {
    clearTimeout(shinyTimer);
    shinyOverlay.classList.remove('open');
  }
  shinyOverlay.addEventListener('click', closeShinyCenter);
  document.getElementById('test-shiny-btn').addEventListener('click', openShinyCenter);

  function setHeroState(st, ms) {
    if (st === 'shiny') { openShinyCenter(); return; }
    clearTimeout(heroTimer);
    heroMascot.setAttribute('data-state', st);
    heroHint.textContent = `${NukaUI.STATE_META[st].label} · ${NukaUI.STATE_META[st].desc}`;
    if (ms) heroTimer = setTimeout(() => setHeroState('idle'), ms);
  }

  gallery.querySelectorAll('[data-preview-state]').forEach((tile) => {
    tile.addEventListener('click', () => {
      const st = tile.dataset.previewState;
      const auto = st === 'happy' ? 2500 : st === 'error' ? 3000 : null;
      setHeroState(st, auto);
    });
  });

  let petting = false;
  function startHeroPet() {
    const cur = heroMascot.getAttribute('data-state');
    if (NukaUI.BLOCKING_PETTING.has(cur)) return;
    petting = true;
    heroMascot.setAttribute('aria-pressed', 'true');
    setHeroState('petting');
  }
  function stopHeroPet() {
    if (!petting) return;
    petting = false;
    heroMascot.setAttribute('aria-pressed', 'false');
    heroTimer = setTimeout(() => setHeroState('idle'), 1400);
  }
  heroMascot.addEventListener('pointerdown', startHeroPet);
  window.addEventListener('pointerup', stopHeroPet);
  window.addEventListener('pointercancel', stopHeroPet);
  window.addEventListener('blur', stopHeroPet);
  heroMascot.addEventListener('keydown', (e) => {
    if ((e.key === 'Enter' || e.key === ' ') && !e.repeat) { e.preventDefault(); startHeroPet(); }
  });
  heroMascot.addEventListener('keyup', (e) => {
    if (e.key === 'Enter' || e.key === ' ') stopHeroPet();
  });
  document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape' && shinyOverlay.classList.contains('open')) closeShinyCenter();
  });

  const motionBtn = document.getElementById('test-motion-btn');
  motionBtn.addEventListener('click', () => {
    const next = document.documentElement.getAttribute('data-reduced-motion') === 'true' ? 'false' : 'true';
    document.documentElement.setAttribute('data-reduced-motion', next);
    motionBtn.setAttribute('aria-pressed', next);
    motionBtn.textContent = `Reducir animaciones: ${next === 'true' ? 'ON' : 'OFF'}`;
  });
})();
