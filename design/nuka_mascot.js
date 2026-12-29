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
      <stop offset="0%" stop-color="#432D22" />
      <stop offset="52%" stop-color="#84604E" />
      <stop offset="100%" stop-color="#A17D69" />
    </linearGradient>
    <radialGradient id="${id}_furGrad" cx="50%" cy="44%" r="58%">
      <stop offset="0%" stop-color="#A8836F" />
      <stop offset="68%" stop-color="#84604E" />
      <stop offset="100%" stop-color="#50372B" />
    </radialGradient>
    <linearGradient id="${id}_iceEye" x1="0" y1="0" x2="0" y2="1">
      <stop offset="0%" stop-color="#0369A1" />
      <stop offset="48%" stop-color="#38BDF8" />
      <stop offset="100%" stop-color="#BAE6FD" />
    </linearGradient>
    <linearGradient id="${id}_tongueGrad" x1="0" y1="0" x2="0" y2="1">
      <stop offset="0%" stop-color="#F59AA6" />
      <stop offset="60%" stop-color="#E56F82" />
      <stop offset="100%" stop-color="#C94E63" />
    </linearGradient>
    <clipPath id="${id}_eyeClipL">
      <path d="M44.8 66 C47.2 60.4 56.6 60.2 59.8 65.8 C57 70.6 47.4 70.6 44.8 66 Z" />
    </clipPath>
    <clipPath id="${id}_eyeClipR">
      <path d="M95.2 66 C92.8 60.4 83.4 60.2 80.2 65.8 C83 70.6 92.6 70.6 95.2 66 Z" />
    </clipPath>
    <clipPath id="${id}_eyeConfClipL">
      <path d="M44.8 66.2 C47.2 62.2 56.6 62.2 59.6 66.1 C56.8 69.8 47.4 69.8 44.8 66.2 Z" />
    </clipPath>
    <clipPath id="${id}_eyeConfClipR">
      <path d="M95.2 65.6 C92.8 59.0 83.4 59.0 80.2 65.6 C83.0 71.0 92.6 71.0 95.2 65.6 Z" />
    </clipPath>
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
        <path d="M37 54 Q34.5 36 37 18 Q37.8 13.8 42 15.8 Q53 24.5 62.5 40 Z" fill="url(#${id}_earGrad)" />
        <path d="M41 49.5 Q39.5 36 40.8 23 Q41.5 20.5 44 22 Q51 29.5 57.2 40.5 Z" fill="#EBE0D6" />
        <path d="M41.2 46 Q46.5 41.2 51.5 45" stroke="#FAF8F5" stroke-width="2.3" stroke-linecap="round" fill="none" />
        <path d="M42 39.2 Q45.8 36.2 49 39" stroke="#FAF8F5" stroke-width="1.75" stroke-linecap="round" fill="none" />
      </g>
      <g class="ear-r">
        <path d="M103 54 Q105.5 36 103 18 Q102.2 13.8 98 15.8 Q87 24.5 77.5 40 Z" fill="url(#${id}_earGrad)" />
        <path d="M99 49.5 Q100.5 36 99.2 23 Q98.5 20.5 96 22 Q89 29.5 82.8 40.5 Z" fill="#EBE0D6" />
        <path d="M98.8 46 Q93.5 41.2 88.5 45" stroke="#FAF8F5" stroke-width="2.3" stroke-linecap="round" fill="none" />
        <path d="M98 39.2 Q94.2 36.2 91 39" stroke="#FAF8F5" stroke-width="1.75" stroke-linecap="round" fill="none" />
      </g>

      <path d="M33 62 C33 43.5 48.5 33.5 70 33.5 C91.5 33.5 107 43.5 107 62 Q114.2 69 113.5 73 Q112.5 76.5 107.2 79.2 Q111.5 83.2 109.5 86.2 Q107.2 90 96 94 C88.5 105 79.5 112 70 112.5 C60.5 112 51.5 105 44 94 Q32.8 90 30.5 86.2 Q28.5 83.2 32.8 79.2 Q27.5 76.5 26.5 73 Q25.8 69 33 62 Z" fill="url(#${id}_furGrad)" />
      <path d="M35.5 73.2 C36 58 44 52.5 54 53.5 C60 54 64.2 55.8 66 49 C67.5 43.2 68.5 40 70 40 C71.5 40 72.5 43.2 74 49 C75.8 55.8 80 54 86 53.5 C96 52.5 104 58 104.5 73.2 Q109.8 75.8 108.6 78.6 Q106.5 81.2 102.2 83.6 Q105.6 86 104.4 88.2 Q101.8 90.6 93.4 93.2 C86.8 103.5 78.5 110.2 70 111 C61.5 110.2 53.2 103.5 46.6 93.2 Q38.2 90.6 35.6 88.2 Q34.4 86 37.8 83.6 Q33.5 81.2 31.4 78.6 Q30.2 75.8 35.5 73.2 Z" fill="#FAF8F5" />
      <path d="M62 72 Q70 70 78 72 L76 83 Q70 85 64 83 Z" fill="#EEE7DE" opacity="0.58" />

      <g class="cheek-blush" fill="#F48A94">
        <ellipse cx="47" cy="76" rx="6" ry="3.2" />
        <ellipse cx="93" cy="76" rx="6" ry="3.2" />
      </g>

      <g class="normal-eyes eye-blink">
        <g transform="rotate(3.5 52.5 65.5)">
          <path d="M43.35 65.55 C46.1 59.45 56.8 59.4 60.75 65.8 C57.45 71.2 46.9 71.35 43.7 66.6 Z" fill="#463127" />
          <g clip-path="url(#${id}_eyeClipL)">
            <rect x="43" y="59" width="19" height="14" fill="#FAFDFE" />
            <g class="pupils">
              <circle cx="52.6" cy="65.6" r="5.3" fill="url(#${id}_iceEye)" stroke="#075985" stroke-width="0.95" />
              <circle cx="52.6" cy="65.6" r="2.65" fill="#0F172A" />
              <circle cx="54.3" cy="63.5" r="1.4" fill="#FFFFFF" />
            </g>
            <path d="M43 59 H62 V62.9 Q52.5 61.8 43 62.9 Z" fill="#082F49" opacity="0.16" />
          </g>
        </g>
        <g transform="rotate(-3.5 87.5 65.5)">
          <path d="M96.65 65.55 C93.9 59.45 83.2 59.4 79.25 65.8 C82.55 71.2 93.1 71.35 96.3 66.6 Z" fill="#463127" />
          <g clip-path="url(#${id}_eyeClipR)">
            <rect x="78" y="59" width="19" height="14" fill="#FAFDFE" />
            <g class="pupils">
              <circle cx="87.4" cy="65.6" r="5.3" fill="url(#${id}_iceEye)" stroke="#075985" stroke-width="0.95" />
              <circle cx="87.4" cy="65.6" r="2.65" fill="#0F172A" />
              <circle cx="89.1" cy="63.5" r="1.4" fill="#FFFFFF" />
            </g>
            <path d="M78 59 H97 V62.9 Q87.5 61.8 78 62.9 Z" fill="#082F49" opacity="0.16" />
          </g>
        </g>
      </g>

      <g class="happy-eyes" stroke="#382822" stroke-width="2.5" stroke-linecap="round" fill="none">
        <path d="M45 66 Q52.5 58.5 60 65.5" />
        <path d="M80 65.5 Q87.5 58.5 95 66" />
      </g>

      <g class="sleep-eyes" stroke="#382822" stroke-width="2.4" stroke-linecap="round" fill="none">
        <path d="M45 65 Q52.5 71 60 65" />
        <path d="M80 65 Q87.5 71 95 65" />
      </g>

      <g class="confused-eyes">
        <g>
          <path d="M43.4 66.0 C46.2 61.4 56.8 61.4 60.6 66.0 C57.2 70.4 47.0 70.6 43.8 67.0 Z" fill="#463127" />
          <g clip-path="url(#${id}_eyeConfClipL)">
            <rect x="43" y="60" width="19" height="12" fill="#FAFDFE" />
            <circle cx="51.4" cy="66.1" r="4.5" fill="url(#${id}_iceEye)" stroke="#075985" stroke-width="0.9" />
            <circle cx="51.4" cy="66.1" r="2.25" fill="#0F172A" />
            <circle cx="52.8" cy="64.5" r="1.2" fill="#FFFFFF" />
          </g>
          <path d="M44.2 60.8 L60.2 62.6" stroke="#84604E" stroke-width="2.1" stroke-linecap="round" />
        </g>
        <g>
          <path d="M96.6 65.2 C93.8 57.8 83.2 57.8 79.2 65.6 C82.5 71.8 93.0 71.8 96.3 66.6 Z" fill="#463127" />
          <g clip-path="url(#${id}_eyeConfClipR)">
            <rect x="78" y="57" width="19" height="16" fill="#FAFDFE" />
            <circle cx="86.2" cy="65.4" r="5.3" fill="url(#${id}_iceEye)" stroke="#075985" stroke-width="0.95" />
            <circle cx="86.2" cy="65.4" r="2.65" fill="#0F172A" />
            <circle cx="87.8" cy="63.3" r="1.4" fill="#FFFFFF" />
          </g>
          <path d="M79.5 57.2 Q87.5 53.6 95.5 58.2" stroke="#84604E" stroke-width="1.8" stroke-linecap="round" fill="none" />
        </g>
      </g>

      <g class="shiny-eyes">
        <path d="M45 66 Q52.5 58.5 60 65.5" stroke="#382822" stroke-width="2.6" stroke-linecap="round" fill="none" />
        <g transform="rotate(-3.5 87.5 65.5)">
          <path d="M96.65 65.55 C93.9 59.45 83.2 59.4 79.25 65.8 C82.55 71.2 93.1 71.35 96.3 66.6 Z" fill="#463127" />
          <g clip-path="url(#${id}_eyeClipR)">
            <rect x="78" y="59" width="19" height="14" fill="#FAFDFE" />
            <circle cx="87.4" cy="65.6" r="5.3" fill="url(#${id}_iceEye)" stroke="#075985" stroke-width="0.95" />
            <path d="M78 59 H97 V62.9 Q87.5 61.8 78 62.9 Z" fill="#082F49" opacity="0.16" />
            <circle cx="87.4" cy="65.6" r="2.65" fill="#0F172A" />
            <circle cx="89.1" cy="63.4" r="1.55" fill="#FFFFFF" />
            <circle cx="85.8" cy="67.2" r="0.75" fill="#E0F2FE" opacity="0.9" />
          </g>
        </g>
      </g>

      <path d="M62.5 81 Q70 77 77.5 81 Q74.5 88.5 70 88.5 Q65.5 88.5 62.5 81 Z" fill="#4A3028" />
      <path d="M67 80.5 Q70 79 73 80.5 Q72.2 87 70 87 Q67.8 87 67 80.5 Z" fill="#D68E94" />
      <ellipse cx="66.2" cy="83" rx="1.2" ry="0.8" transform="rotate(-20 66.2 83)" fill="#2C1A14" />
      <ellipse cx="73.8" cy="83" rx="1.2" ry="0.8" transform="rotate(20 73.8 83)" fill="#2C1A14" />
      <ellipse cx="69.5" cy="80.3" rx="1.8" ry="0.7" fill="#F3C8CC" opacity="0.75" />

      <g class="idle-mouth">
        <path d="M70 88.4 L70 91.6" stroke="#493228" stroke-width="1.6" stroke-linecap="round" />
        <path d="M58.5 91.2 C61.5 95.2 66.8 95.4 70 91.8 C73.2 95.4 78.5 95.2 81.5 91.2" stroke="#493228" stroke-width="1.9" stroke-linecap="round" fill="none" />
        <path d="M65.5 96.4 Q70 98.2 74.5 96.4" stroke="#DDD2C7" stroke-width="1.2" stroke-linecap="round" fill="none" />
      </g>

      <g class="confused-mouth">
        <path d="M70 88.4 L70 91.6" stroke="#493228" stroke-width="1.6" stroke-linecap="round" />
        <path d="M61 93.4 Q66 91.2 70 92.4 Q74.5 93.8 79 91.2" stroke="#493228" stroke-width="1.9" stroke-linecap="round" fill="none" />
      </g>

      <g class="talk-mouth">
        <path d="M70 88.4 L70 91.6" stroke="#493228" stroke-width="1.6" stroke-linecap="round" />
        <path d="M61.5 92.2 C63.5 99.8 66.8 102.6 70 102.6 C73.2 102.6 76.5 99.8 78.5 92.2 C75.4 94.5 72.3 94.3 70 92.2 C67.7 94.3 64.6 94.5 61.5 92.2 Z" fill="#2D1512" />
        <path d="M64.2 93.4 L65.3 95.2 L66.3 93.6 Z M73.7 93.6 L74.7 95.2 L75.8 93.4 Z" fill="#FFFBF5" opacity="0.9" />
        <path d="M64.8 97.6 C66.2 95.6 73.8 95.6 75.2 97.6 C74.4 101.2 72.3 102.5 70 102.5 C67.7 102.5 65.6 101.2 64.8 97.6 Z" fill="url(#${id}_tongueGrad)" />
        <path d="M70 96.5 L70 100.8" stroke="#B64357" stroke-width="0.9" stroke-linecap="round" opacity="0.65" />
      </g>

      <g class="shiny-tongue">
        <path d="M70 88.4 L70 91.6" stroke="#493228" stroke-width="1.6" stroke-linecap="round" />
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

  const MAX_SHINY_INPUT_LENGTH = 120;
  const SHINY_GREETING_PREFIXES = new Set([
    // Spanish greetings
    'hola',
    'holi',
    'holaa',
    'buenas',
    'buen dia',
    'buenos dias',
    'buenas tardes',
    'buenas noches',
    'saludos',
    'que tal',
    'que pasa',
    'ey',
    'hey',
    'epa',
    'holis',
    'hola que tal',
    // English greetings
    'hi',
    'hello',
    'howdy',
    'greetings',
    'yo',
    'good morning',
    'good afternoon',
    'good evening',
    'good night',
    'whats up',
    "what's up",
    'sup',
    'hiya'
  ]);

  function normalizeShinyPhrase(raw) {
    const str = String(raw || '').trim().toLowerCase();
    const edgeChars = '¡!¿?.,;:- \t\n\r';
    let start = 0;
    let end = str.length;
    while (start < end && edgeChars.includes(str[start])) start += 1;
    while (end > start && edgeChars.includes(str[end - 1])) end -= 1;
    return str
      .slice(start, end)
      .replace(/á/g, 'a')
      .replace(/é/g, 'e')
      .replace(/í/g, 'i')
      .replace(/ó/g, 'o')
      .replace(/ú/g, 'u')
      .replace(/ü/g, 'u')
      .replace(/\s+/g, ' ');
  }

  function isShinyTrigger(raw) {
    const input = String(raw || '');
    if (input.length > MAX_SHINY_INPUT_LENGTH) return false;
    const val = normalizeShinyPhrase(input);
    if (!val) return false;
    if (val === 'shiny') return true;
    if (!val.endsWith('shiny')) return false;
    const prefixRaw = val.slice(0, val.length - 5);
    const separators = ',:- ';
    let sepStart = prefixRaw.length;
    while (sepStart > 0 && separators.includes(prefixRaw[sepStart - 1])) sepStart -= 1;
    if (sepStart === prefixRaw.length) return false;
    return SHINY_GREETING_PREFIXES.has(prefixRaw.slice(0, sepStart));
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
