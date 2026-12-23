/* ==========================================================================
   Nuka Mascot Rig Injector, Custom Minimalist SVG Icons & Suite Helpers (v3.0 / Spec v5.4.0)
   Light theme default, Palette A (Hielo), zero emojis in UI chrome.
   ========================================================================== */
(function (global) {
  let uidCounter = 0;

  // Crisp minimalist 1.8px rounded vector icons (no emojis)
  const ICONS = {
    mic: '<path d="M12 2a3 3 0 0 0-3 3v7a3 3 0 0 0 6 0V5a3 3 0 0 0-3-3Z"/><path d="M19 10v2a7 7 0 0 1-14 0v-2"/><line x1="12" x2="12" y1="19" y2="22"/>',
    home: '<path d="M3 10.5 12 3l9 7.5"/><path d="M5 9.5V19a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V9.5"/>',
    chat: '<path d="M21 11.5a8.5 8.5 0 0 1-8.5 8.5 8.6 8.6 0 0 1-3.8-.9L3 21l1.9-5.7a8.5 8.5 0 1 1 16.1-3.8Z"/>',
    checkCircle: '<circle cx="12" cy="12" r="9"/><path d="m9 12 2 2 4-4"/>',
    shieldCheck: '<path d="M12 3 5 6v6c0 4.6 3 7.8 7 9 4-1.2 7-4.4 7-9V6l-7-3Z"/><path d="m9.2 12.2 1.9 1.9 3.8-4"/>',
    shieldAlert: '<path d="M12 3 5 6v6c0 4.6 3 7.8 7 9 4-1.2 7-4.4 7-9V6l-7-3Z"/><line x1="12" y1="8.5" x2="12" y2="12.5"/><circle cx="12" cy="15.5" r="0.6" fill="currentColor"/>',
    sliders: '<line x1="4" y1="7" x2="6.8" y2="7"/><circle cx="9" cy="7" r="2.2"/><line x1="11.2" y1="7" x2="20" y2="7"/><line x1="4" y1="12" x2="12.8" y2="12"/><circle cx="15" cy="12" r="2.2"/><line x1="17.2" y1="12" x2="20" y2="12"/><line x1="4" y1="17" x2="7.8" y2="17"/><circle cx="10" cy="17" r="2.2"/><line x1="12.2" y1="17" x2="20" y2="17"/>',
    send: '<path d="M21 3 10 14"/><path d="m21 3-7 18-4-7-7-4 18-7Z"/>',
    stop: '<rect x="6" y="6" width="12" height="12" rx="2.5" fill="currentColor" stroke="none"/>',
    sun: '<circle cx="12" cy="12" r="4"/><path d="M12 2v2m0 16v2M4.9 4.9l1.4 1.4m11.4 11.4 1.4 1.4M2 12h2m16 0h2M4.9 19.1l1.4-1.4m11.4-11.4 1.4-1.4"/>',
    moon: '<path d="M20.5 14.5A8.5 8.5 0 1 1 9.5 3.5a6.5 6.5 0 0 0 11 11Z"/>',
    chevronRight: '<path d="m9 6 6 6-6 6"/>',
    chevronDown: '<path d="m6 9 6 6 6-6"/>',
    flag: '<path d="M5 21V4"/><path d="M5 5h11l-2 4 2 4H5"/>',
    sparkles: '<path d="M12 3l1.6 4.4L18 9l-4.4 1.6L12 15l-1.6-4.4L6 9l4.4-1.6L12 3Z"/><path d="M19 15l.8 2.2L22 18l-2.2.8L19 21l-.8-2.2L16 18l2.2-.8L19 15Z"/>',
    plus: '<line x1="12" y1="5" x2="12" y2="19"/><line x1="5" y1="12" x2="19" y2="12"/>',
    refresh: '<path d="M20 12a8 8 0 1 1-2.3-5.6L20 8.5"/><path d="M20 4v4.5h-4.5"/>',
    wifiOff: '<line x1="2" y1="2" x2="22" y2="22"/><path d="M8.5 16.5a5 5 0 0 1 7 0"/><path d="M5 12.8a10 10 0 0 1 5.2-2.5"/><path d="M14.7 10.6a10 10 0 0 1 4.3 2.2"/><circle cx="12" cy="19.5" r="0.8" fill="currentColor"/>',
    external: '<path d="M14 4h6v6"/><path d="M10 14 20 4"/><path d="M18 13v5a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h5"/>',
    smartphone: '<rect x="6" y="2.5" width="12" height="19" rx="2.5"/><line x1="11" y1="18" x2="13" y2="18"/>',
    monitor: '<rect x="2.5" y="4" width="19" height="12.5" rx="2"/><line x1="8" y1="20" x2="16" y2="20"/><line x1="12" y1="16.5" x2="12" y2="20"/>',
    lock: '<rect x="5" y="11" width="14" height="9" rx="2"/><path d="M8 11V8a4 4 0 0 1 8 0v3"/>',
    book: '<path d="M4 5.5A2.5 2.5 0 0 1 6.5 3H20v17H6.5A2.5 2.5 0 0 0 4 22V5.5Z"/><path d="M4 19.5A2.5 2.5 0 0 1 6.5 17H20"/>',
    server: '<rect x="3" y="4" width="18" height="6.5" rx="2"/><rect x="3" y="13.5" width="18" height="6.5" rx="2"/><circle cx="7" cy="7.2" r="0.8" fill="currentColor"/><circle cx="7" cy="16.7" r="0.8" fill="currentColor"/>',
    wave: '<path d="M4 12v0m4-4v8m4-11v14m4-10v6m4-3v0"/>'
  };

  function icon(name, size = 18) {
    const inner = ICONS[name] || '';
    return `<svg class="svg-ico" width="${size}" height="${size}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${inner}</svg>`;
  }

  function hydrateIcons(root = document) {
    root.querySelectorAll('[data-icon]').forEach((el) => {
      const sz = parseInt(el.dataset.size || '18', 10);
      el.innerHTML = icon(el.dataset.icon, sz);
    });
  }

  function buildMascotSVG(opts = {}) {
    const id = `nk${++uidCounter}`;
    const showBg = opts.noBg !== true;

    return `
<svg viewBox="0 0 140 140" class="nuka-mascot-svg" role="img" aria-label="Nuka">
  <defs>
    <linearGradient id="${id}_bgDark" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0%" stop-color="#1E2729" />
      <stop offset="100%" stop-color="#111618" />
    </linearGradient>
    <linearGradient id="${id}_bgLight" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0%" stop-color="#F5F0E9" />
      <stop offset="100%" stop-color="#E5DDD2" />
    </linearGradient>
    <linearGradient id="${id}_earGrad" x1="0" y1="0" x2="0" y2="1">
      <stop offset="0%" stop-color="#3C261B" />
      <stop offset="48%" stop-color="#845741" />
      <stop offset="100%" stop-color="#A1725A" />
    </linearGradient>
    <radialGradient id="${id}_furGrad" cx="50%" cy="42%" r="58%">
      <stop offset="0%" stop-color="#A9785E" />
      <stop offset="65%" stop-color="#845741" />
      <stop offset="100%" stop-color="#492E22" />
    </radialGradient>
    <radialGradient id="${id}_iceEye" cx="50%" cy="50%" r="50%">
      <stop offset="0%" stop-color="#E0F2FE" />
      <stop offset="65%" stop-color="#7DD3FC" />
      <stop offset="100%" stop-color="#38BDF8" />
    </radialGradient>
    <linearGradient id="${id}_tongueGrad" x1="0" y1="0" x2="0" y2="1">
      <stop offset="0%" stop-color="#F59AA6" />
      <stop offset="60%" stop-color="#E56F82" />
      <stop offset="100%" stop-color="#C94E63" />
    </linearGradient>
  </defs>

  ${showBg ? `
  <rect class="bg-rect-dark" x="6" y="6" width="128" height="128" rx="30" fill="url(#${id}_bgDark)" />
  <rect class="bg-rect-light" x="6" y="6" width="128" height="128" rx="30" fill="url(#${id}_bgLight)" stroke="#D4C9BC" stroke-width="1.5" />
  ` : ''}

  <g class="listen-arcs" stroke="var(--fx-listen)" stroke-width="2.2" stroke-linecap="round" fill="none">
    <path d="M23 35 Q18 27 23 19" />
    <path d="M117 35 Q122 27 117 19" />
  </g>

  <g class="think-bubbles">
    <circle class="think-b1" cx="98" cy="36" r="2.2" fill="var(--fx-think-1)" />
    <circle class="think-b2" cx="104" cy="29" r="3.2" fill="var(--fx-think-2)" />
    <path class="think-cloud" d="M107 22 C105 22 104 20.5 104.6 19 C104.2 17.2 105.7 15.8 107.5 16.1 C108.4 14.6 110.8 14.5 112 15.8 C113.8 15.2 115.8 16.5 115.8 18.4 C117.1 19 117.2 21.1 115.6 21.8 C115.3 22 114.9 22 114.5 22 Z" fill="var(--fx-think-3)" />
  </g>

  <g class="pet-hearts" fill="var(--fx-pet)">
    <path class="pet-h1" d="M24 31 C24 28.5 27 28.5 27 31 C27 33 24 35 24 35 C24 35 21 33 21 31 C21 28.5 24 28.5 24 31 Z" />
    <path class="pet-h2" d="M115 26 C115 23.8 117.6 23.8 117.6 26 C117.6 27.8 115 29.6 115 29.6 C115 29.6 112.4 27.8 112.4 26 C112.4 23.8 115 23.8 115 26 Z" />
  </g>

  <g class="shiny-sparkles" fill="var(--fx-shiny)">
    <path class="spark-1" d="M24 25 L26 30 L31 32 L26 34 L24 39 L22 34 L17 32 L22 30 Z" />
    <path class="spark-2" d="M116 19 L118 24 L123 26 L118 28 L116 33 L114 28 L109 26 L114 24 Z" />
    <path class="spark-3" d="M114 99 L115.5 102.5 L119 104 L115.5 105.5 L114 109 L112.5 105.5 L109 104 L112.5 102.5 Z" />
  </g>

  <g transform="translate(0, 5)">
    <g class="head-group">
      <g class="ear-l">
        <path d="M39 54 L33 17 Q33 12 39 15 L60 39 Z" fill="url(#${id}_earGrad)" />
        <path d="M41 49 L38 22 L54 39 Z" fill="#E8D8CC" />
        <path d="M40 46 Q46 41 51 45" stroke="#FAF8F5" stroke-width="2.4" stroke-linecap="round" fill="none" />
        <path d="M41 39 Q45 36 48 39" stroke="#FAF8F5" stroke-width="1.8" stroke-linecap="round" fill="none" />
      </g>
      <g class="ear-r">
        <path d="M101 54 L107 17 Q107 12 101 15 L80 39 Z" fill="url(#${id}_earGrad)" />
        <path d="M99 49 L102 22 L86 39 Z" fill="#E8D8CC" />
        <path d="M100 46 Q94 41 89 45" stroke="#FAF8F5" stroke-width="2.4" stroke-linecap="round" fill="none" />
        <path d="M99 39 Q95 36 92 39" stroke="#FAF8F5" stroke-width="1.8" stroke-linecap="round" fill="none" />
      </g>

      <path d="M34 62 C34 44 49 34 70 34 C91 34 106 44 106 62 L113 73 L105 79 L109 86 L95 93 C88 104 79 111 70 112 C61 111 52 104 45 93 L31 86 L35 79 L27 73 Z" fill="url(#${id}_furGrad)" />
      <path d="M35 74 C36 58 44 52 54 53 C61 54 66 56 67 48 L70 37 L73 48 C74 56 79 54 86 53 C96 52 104 58 105 74 L109 79 L102 84 L105 88 L93 93 C86 103 78 110 70 111 C62 110 54 103 47 93 L35 88 L38 84 L31 79 Z" fill="#FAF8F5" />
      <path d="M62 72 Q70 70 78 72 L76 83 Q70 85 64 83 Z" fill="#ECE4DB" opacity="0.6" />

      <g class="cheek-blush" fill="#F48A94">
        <ellipse cx="47" cy="76" rx="6" ry="3.2" />
        <ellipse cx="93" cy="76" rx="6" ry="3.2" />
      </g>

      <g class="normal-eyes eye-blink">
        <path d="M44 65 Q53 57 62 64 Q53 71 44 65 Z" fill="#362620" />
        <path d="M78 64 Q87 57 96 65 Q87 71 78 64 Z" fill="#362620" />
        <g class="pupils">
          <ellipse cx="53" cy="64.5" rx="5.1" ry="4" transform="rotate(-7 53 64.5)" fill="#FFFFFF" />
          <ellipse cx="87" cy="64.5" rx="5.1" ry="4" transform="rotate(7 87 64.5)" fill="#FFFFFF" />
          <circle cx="53.3" cy="64.5" r="3.6" fill="url(#${id}_iceEye)" />
          <circle cx="86.7" cy="64.5" r="3.6" fill="url(#${id}_iceEye)" />
          <circle cx="53.3" cy="64.5" r="1.7" fill="#0F172A" />
          <circle cx="86.7" cy="64.5" r="1.7" fill="#0F172A" />
          <circle cx="54.6" cy="63.1" r="1.15" fill="#FFFFFF" />
          <circle cx="88" cy="63.1" r="1.15" fill="#FFFFFF" />
        </g>
      </g>

      <g class="happy-eyes" stroke="#362620" stroke-width="2.5" stroke-linecap="round" fill="none">
        <path d="M45 65 Q53 58 60 64" />
        <path d="M80 64 Q87 58 95 65" />
      </g>

      <g class="sleep-eyes" stroke="#362620" stroke-width="2.4" stroke-linecap="round" fill="none">
        <path d="M45 64 Q53 70 61 64" />
        <path d="M79 64 Q87 70 95 64" />
      </g>

      <g class="confused-eyes">
        <path d="M44 65.5 Q53 60.5 62 64.5 Q53 70 44 65.5 Z" fill="#362620" />
        <ellipse cx="53" cy="65.2" rx="4.7" ry="3.1" fill="#FFFFFF" />
        <circle cx="51.6" cy="65.3" r="2.9" fill="url(#${id}_iceEye)" />
        <circle cx="51.4" cy="65.3" r="1.4" fill="#0F172A" />
        <circle cx="52.4" cy="64.3" r="0.9" fill="#FFFFFF" />
        <path d="M44 61.5 L61 63.2" stroke="#845741" stroke-width="2.2" stroke-linecap="round" />

        <path d="M78 63.5 Q87 55.5 96 64.5 Q87 71.5 78 63.5 Z" fill="#362620" />
        <ellipse cx="87" cy="64" rx="5.2" ry="4.4" fill="#FFFFFF" />
        <circle cx="85.8" cy="64.2" r="3.4" fill="url(#${id}_iceEye)" />
        <circle cx="85.6" cy="64.2" r="1.6" fill="#0F172A" />
        <circle cx="86.9" cy="62.8" r="1.1" fill="#FFFFFF" />
        <path d="M79 57.5 Q87 54 95 58.5" stroke="#845741" stroke-width="1.8" stroke-linecap="round" fill="none" />
      </g>

      <g class="shiny-eyes">
        <path d="M45 65 Q53 58 60 64" stroke="#362620" stroke-width="2.6" stroke-linecap="round" fill="none" />
        <path d="M78 64 Q87 57 96 65 Q87 71 78 64 Z" fill="#362620" />
        <ellipse cx="87" cy="64.5" rx="5.1" ry="4" transform="rotate(7 87 64.5)" fill="#FFFFFF" />
        <circle cx="86.7" cy="64.5" r="3.6" fill="url(#${id}_iceEye)" />
        <circle cx="86.7" cy="64.5" r="1.7" fill="#0F172A" />
        <circle cx="88.1" cy="63" r="1.4" fill="#FFFFFF" />
      </g>

      <path d="M62.5 81 Q70 77 77.5 81 Q74.5 88.5 70 88.5 Q65.5 88.5 62.5 81 Z" fill="#462A22" />
      <path d="M67 80.5 Q70 79 73 80.5 Q72.2 87 70 87 Q67.8 87 67 80.5 Z" fill="#D4848B" />
      <ellipse cx="66.2" cy="83" rx="1.2" ry="0.8" transform="rotate(-20 66.2 83)" fill="#26140F" />
      <ellipse cx="73.8" cy="83" rx="1.2" ry="0.8" transform="rotate(20 73.8 83)" fill="#26140F" />
      <ellipse cx="69.5" cy="80.3" rx="1.8" ry="0.7" fill="#F2BCC2" opacity="0.75" />

      <g class="idle-mouth">
        <path d="M70 88.4 L70 91.6" stroke="#4D352B" stroke-width="1.6" stroke-linecap="round" />
        <path d="M58.5 91.2 C61.5 95.2 66.8 95.4 70 91.8 C73.2 95.4 78.5 95.2 81.5 91.2" stroke="#4D352B" stroke-width="1.9" stroke-linecap="round" fill="none" />
        <path d="M65.5 96.4 Q70 98.2 74.5 96.4" stroke="#DDD2C7" stroke-width="1.2" stroke-linecap="round" fill="none" />
      </g>

      <g class="confused-mouth">
        <path d="M70 88.4 L70 91.6" stroke="#4D352B" stroke-width="1.6" stroke-linecap="round" />
        <path d="M61 93.4 Q66 91.2 70 92.4 Q74.5 93.8 79 91.2" stroke="#4D352B" stroke-width="1.9" stroke-linecap="round" fill="none" />
      </g>

      <g class="talk-mouth">
        <path d="M70 88.4 L70 91.6" stroke="#4D352B" stroke-width="1.6" stroke-linecap="round" />
        <path d="M61.5 92.2 C63.5 99.8 66.8 102.6 70 102.6 C73.2 102.6 76.5 99.8 78.5 92.2 C75.4 94.5 72.3 94.3 70 92.2 C67.7 94.3 64.6 94.5 61.5 92.2 Z" fill="#2D1512" />
        <path d="M64.2 93.4 L65.3 95.2 L66.3 93.6 Z M73.7 93.6 L74.7 95.2 L75.8 93.4 Z" fill="#FFFBF5" opacity="0.9" />
        <path d="M64.8 97.6 C66.2 95.6 73.8 95.6 75.2 97.6 C74.4 101.2 72.3 102.5 70 102.5 C67.7 102.5 65.6 101.2 64.8 97.6 Z" fill="url(#${id}_tongueGrad)" />
        <path d="M70 96.5 L70 100.8" stroke="#B64357" stroke-width="0.9" stroke-linecap="round" opacity="0.65" />
      </g>

      <g class="shiny-tongue">
        <path d="M70 88.4 L70 91.6" stroke="#4D352B" stroke-width="1.6" stroke-linecap="round" />
        <path d="M61 92 C63 98.4 66.5 100.5 70 100.5 C73.5 100.5 77 98.4 79 92 C75.5 94.4 72.4 94.1 70 92 C67.6 94.1 64.5 94.4 61 92 Z" fill="#2D1512" />
        <path d="M65 94.5 C65 93 75 93 75 94.5 L74.4 101.2 C74.1 104.5 72.2 106.4 70 106.4 C67.8 106.4 65.9 104.5 65.6 101.2 Z" fill="url(#${id}_tongueGrad)" stroke="#BD495D" stroke-width="0.7" />
        <path d="M70 94.8 L70 102.4" stroke="#B64357" stroke-width="1" stroke-linecap="round" opacity="0.65" />
        <ellipse cx="67.8" cy="98.5" rx="1.1" ry="2.2" fill="#FFD1D8" opacity="0.55" />
      </g>
    </g>
  </g>

  <g class="approval-badge">
    <circle cx="113" cy="26" r="8.5" fill="#F59E0B" />
    <text x="113" y="30" text-anchor="middle" fill="#111618" font-family="sans-serif" font-size="11.5" font-weight="800">?</text>
  </g>

  <g class="offline-badge">
    <circle cx="113" cy="26" r="8.5" fill="#475569" />
    <path d="M108.5 28.5 H117.5 C118.6 28.5 119.2 27.6 119 26.6 C118.8 25.8 118.1 25.3 117.3 25.3 C117.1 23.6 115.6 22.4 113.9 22.6 C112.8 22.7 111.9 23.4 111.5 24.3 C110.2 24.1 108.9 25 108.7 26.3 C107.8 26.6 107.6 28.5 108.5 28.5 Z" fill="none" stroke="#E2E8F0" stroke-width="1.3" stroke-linecap="round" stroke-linejoin="round" />
    <line x1="108" y1="21.5" x2="118" y2="30.5" stroke="#F8FAFC" stroke-width="1.6" stroke-linecap="round" />
  </g>

  <g class="sleep-zzz" fill="var(--fx-zzz)" font-family="sans-serif" font-weight="700">
    <text class="zzz-1" x="103" y="34" font-size="11">z</text>
    <text class="zzz-2" x="112" y="24" font-size="14">Z</text>
  </g>

  <g class="error-badge">
    <circle cx="113" cy="26" r="8.5" fill="#E11D48" />
    <text x="113" y="30" text-anchor="middle" fill="#FFFFFF" font-family="sans-serif" font-size="11.5" font-weight="800">!</text>
  </g>
</svg>`.trim();
  }

  function hydrateMascots(root = document) {
    root.querySelectorAll('[data-nuka-mascot]').forEach((el) => {
      if (el.dataset.hydrated === '1') return;
      const noBg = el.dataset.noBg === '1';
      el.innerHTML = buildMascotSVG({ noBg });
      if (!el.hasAttribute('data-state')) {
        el.setAttribute('data-state', 'idle');
      }
      el.dataset.hydrated = '1';
    });
  }

  function normalizeShinyPhrase(raw) {
    return (raw || '')
      .trim()
      .toLowerCase()
      .replace(/^[¡!¿?.,;:\s]+|[¡!¿?.,;:\s]+$/g, '')
      .replace(/\s+/g, ' ');
  }

  function isShinyTrigger(raw) {
    const val = normalizeShinyPhrase(raw);
    return val === 'hola, shiny' || val === 'hola shiny';
  }

  const STATE_META = {
    idle: { label: 'En calma', desc: 'Respiración suave y parpadeo natural.' },
    listening: { label: 'Escuchando', desc: 'Atenta a tu voz mientras hablas.' },
    thinking: { label: 'Pensando', desc: 'Preparando la mejor respuesta.' },
    speaking: { label: 'Hablando', desc: 'Respondiendo en voz alta.' },
    happy: { label: 'Contenta', desc: 'Confirmación positiva breve (2,5 s).' },
    waiting_approval: { label: 'Pendiente de ti', desc: 'Hay una acción esperando tu confirmación.' },
    offline: { label: 'Sin conexión', desc: 'Modo lectura hasta reconectar en casa.' },
    sleeping: { label: 'Descansando', desc: 'Tras 15 min sin uso o en horario de descanso.' },
    error: { label: 'Algo falló', desc: 'Mirada confusa (sin ojos en X) durante 3 s.' },
    petting: { label: 'Caricia', desc: 'Al mantener pulsada a Nuka en calma.' },
    shiny: { label: 'Hola, Shiny', desc: 'Aparece centrada en pantalla 4,5 s.' }
  };

  const BLOCKING_PETTING = new Set(['offline', 'error', 'listening', 'speaking', 'thinking', 'waiting_approval', 'shiny']);

  function escapeHtml(str) {
    return String(str || '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  // Background throttle matching nuka_mascot_state_machine.json
  document.addEventListener('visibilitychange', () => {
    document.body.setAttribute('data-paused', document.hidden ? 'true' : 'false');
  });

  // Theme preference - LIGHT BY DEFAULT (v3), safe under restricted storage
  function readSavedTheme() {
    try {
      return localStorage.getItem('nuka_theme_v3') || 'light';
    } catch (_) {
      return 'light';
    }
  }

  function applyThemePref() {
    const theme = readSavedTheme();
    document.documentElement.setAttribute('data-theme', theme);
    document.querySelectorAll('[data-set-theme]').forEach(b => {
      b.classList.toggle('active', b.dataset.setTheme === theme);
    });
  }

  function bindThemePref() {
    document.querySelectorAll('[data-set-theme]').forEach(btn => {
      btn.addEventListener('click', () => {
        try {
          localStorage.setItem('nuka_theme_v3', btn.dataset.setTheme);
        } catch (_) {
          // Ignore storage access errors in private/sandboxed file:// contexts
        }
        applyThemePref();
      });
    });
  }

  global.NukaUI = {
    icon,
    hydrateIcons,
    buildMascotSVG,
    hydrateMascots,
    normalizeShinyPhrase,
    isShinyTrigger,
    escapeHtml,
    STATE_META,
    BLOCKING_PETTING,
    applyThemePref,
    bindThemePref
  };

  function init() {
    applyThemePref();
    bindThemePref();
    hydrateIcons();
    hydrateMascots();
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', init);
  } else {
    init();
  }
})(window);
