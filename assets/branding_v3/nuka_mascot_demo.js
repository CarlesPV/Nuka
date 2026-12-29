/* ==========================================================================
   Nuka Mascot Rig Standalone Demo Controller (v5.4.0)
   Externalized script for strict CSP (script-src 'self'), aligned 1:1 with
   assets/branding_v3/nuka_mascot_state_machine.json.
   ========================================================================== */
(function () {
  const body = document.body;
  const btns = document.querySelectorAll('.state-btn');
  const statusLabel = document.getElementById('status-label');
  const cmdInput = document.getElementById('cmd-input');
  const nukaCard = document.getElementById('nuka-card');
  const themeToggle = document.getElementById('theme-toggle');
  const motionToggle = document.getElementById('motion-toggle');
  const pendingL3Toggle = document.getElementById('pending-l3-toggle');
  const shinyOverlay = document.getElementById('shiny-overlay');
  let pendingL3Count = 0;

  pendingL3Toggle.addEventListener('click', () => {
    pendingL3Count = pendingL3Count > 0 ? 0 : 1;
    pendingL3Toggle.textContent = `L3: ${pendingL3Count}`;
    pendingL3Toggle.setAttribute('aria-pressed', pendingL3Count > 0 ? 'true' : 'false');
    if (pendingL3Count > 0 && (body.getAttribute('data-state') === 'idle' || body.getAttribute('data-state') === 'sleeping')) {
      setState('waiting_approval', null, { force: true });
    } else if (pendingL3Count === 0 && body.getAttribute('data-state') === 'waiting_approval') {
      setState('idle', null, { force: true });
    }
  });

  const stateText = {
    idle: 'Estado: En calma',
    listening: 'Estado: Escuchando',
    thinking: 'Estado: Pensando',
    speaking: 'Estado: Hablando',
    happy: 'Estado: Contenta',
    waiting_approval: 'Estado: Pendiente de ti',
    offline: 'Estado: Sin conexión',
    sleeping: 'Estado: Descansando',
    error: 'Estado: Algo falló',
    petting: 'Estado: Caricia',
    shiny: 'Easter egg: Hola, Shiny'
  };

  const statePrecedence = [
    'offline',
    'error',
    'shiny',
    'listening',
    'speaking',
    'thinking',
    'waiting_approval',
    'petting',
    'happy',
    'sleeping',
    'idle'
  ];

  const activeTurnStates = new Set(['listening', 'thinking', 'speaking']);

  const blockingPettingStates = new Set([
    'offline',
    'error',
    'listening',
    'speaking',
    'thinking',
    'waiting_approval',
    'shiny'
  ]);

  const autoReturnMs = {
    happy: 2500,
    error: 3000,
    shiny: 4500
  };

  const IDLE_SLEEP_TIMEOUT_MS = 900000; // 15 min (sleepingPolicy)

  let autoReturnTimer = null;
  let idleSleepTimer = null;
  let stateBeforePet = 'idle';
  let interruptedServerState = null;

  function precedenceOf(state) {
    const idx = statePrecedence.indexOf(state);
    return idx === -1 ? statePrecedence.length : idx;
  }

  function scheduleIdleSleep(currentState) {
    clearTimeout(idleSleepTimer);
    if (currentState === 'idle' && pendingL3Count === 0) {
      idleSleepTimer = setTimeout(() => {
        if (body.getAttribute('data-state') === 'idle' && pendingL3Count === 0) {
          setState('sleeping', 'Estado: Descansando (idle > 15 min)', { force: true });
        }
      }, IDLE_SLEEP_TIMEOUT_MS);
    }
  }

  // Throttle de animaciones en segundo plano (backgroundThrottle)
  document.addEventListener('visibilitychange', () => {
    body.setAttribute('data-paused', document.hidden ? 'true' : 'false');
  });

  // Tema claro por defecto (base visual v3.0) con persistencia localStorage segura
  function readSavedTheme() {
    try {
      const saved = localStorage.getItem('nuka_theme_v3');
      return saved === 'dark' ? 'dark' : 'light';
    } catch (_) {
      return 'light';
    }
  }

  function saveTheme(theme) {
    try {
      localStorage.setItem('nuka_theme_v3', theme);
    } catch (_) {
      // Ignore storage access errors under strict file:// or privacy mode
    }
  }

  function applyTheme(theme) {
    body.setAttribute('data-theme', theme);
    document.documentElement.setAttribute('data-theme', theme);
    themeToggle.textContent = theme === 'dark' ? 'Claro' : 'Oscuro';
  }
  applyTheme(readSavedTheme());

  themeToggle.addEventListener('click', () => {
    const next = body.getAttribute('data-theme') === 'dark' ? 'light' : 'dark';
    saveTheme(next);
    applyTheme(next);
  });

  // Control manual de reducedMotion (accesibilidad WCAG 2.1 AA)
  motionToggle.addEventListener('click', () => {
    const next = document.documentElement.getAttribute('data-reduced-motion') === 'true' ? 'false' : 'true';
    document.documentElement.setAttribute('data-reduced-motion', next);
    motionToggle.setAttribute('aria-pressed', next);
    motionToggle.textContent = `Reducir animaciones: ${next === 'true' ? 'ON' : 'OFF'}`;
  });

  function resolveReturnTarget(exitingState) {
    if (exitingState === 'shiny' && interruptedServerState && activeTurnStates.has(interruptedServerState)) {
      const target = interruptedServerState;
      interruptedServerState = null;
      return target;
    }
    interruptedServerState = null;
    return pendingL3Count > 0 ? 'waiting_approval' : 'idle';
  }

  function setShinyOverlayOpen(open) {
    if (!shinyOverlay) return;
    shinyOverlay.classList.toggle('open', open);
    shinyOverlay.setAttribute('aria-hidden', open ? 'false' : 'true');
  }

  function dismissShinyEarly() {
    if (body.getAttribute('data-state') !== 'shiny') {
      setShinyOverlayOpen(false);
      return;
    }
    clearTimeout(autoReturnTimer);
    setShinyOverlayOpen(false);
    const target = resolveReturnTarget('shiny');
    setState(target, null, { force: true });
  }

  if (shinyOverlay) {
    shinyOverlay.addEventListener('click', (e) => {
      e.stopPropagation();
      dismissShinyEarly();
    });
  }

  document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape' && shinyOverlay && shinyOverlay.classList.contains('open')) {
      e.preventDefault();
      dismissShinyEarly();
    }
  });

  function setState(state, customMsg, opts = {}) {
    const { force = false } = opts;
    const current = body.getAttribute('data-state') || 'idle';
    if (!force && current !== state && precedenceOf(state) > precedenceOf(current)) {
      // Estado de menor precedencia no interrumpe uno de mayor precedencia (salvo seleccion manual en barra o fin de timer)
      return false;
    }

    clearTimeout(autoReturnTimer);
    body.setAttribute('data-state', state);
    setShinyOverlayOpen(state === 'shiny');
    const label = customMsg || stateText[state] || '';
    statusLabel.textContent = label;
    nukaCard.setAttribute('aria-pressed', state === 'petting' ? 'true' : 'false');
    nukaCard.setAttribute(
      'aria-label',
      `Acariciar a Nuka. Mantener pulsado, o usar Enter o Espacio. ${label}`
    );

    btns.forEach(btn => {
      btn.classList.toggle('active', btn.getAttribute('data-set-state') === state);
    });

    scheduleIdleSleep(state);

    if (autoReturnMs[state]) {
      autoReturnTimer = setTimeout(() => {
        if (body.getAttribute('data-state') === state) {
          const target = resolveReturnTarget(state);
          setState(target, null, { force: true });
        }
      }, autoReturnMs[state]);
    }
    return true;
  }

  function triggerShinyEasterEgg() {
    const current = body.getAttribute('data-state') || 'idle';
    if (precedenceOf('shiny') > precedenceOf(current)) {
      // offline (6) y error (8) tienen mayor precedencia que shiny
      return;
    }
    interruptedServerState = activeTurnStates.has(current) ? current : null;
    setState('shiny', 'Easter egg: Hola, Shiny', { force: true });
  }

  btns.forEach(btn => {
    btn.addEventListener('click', () => {
      interruptedServerState = null;
      setState(btn.getAttribute('data-set-state'), null, { force: true });
    });
  });

  // Pulsar o mantener pulsada la cabeza activa la animacion de caricia solo en estados no bloqueantes
  let isPointerDown = false;
  function startPetting() {
    const current = body.getAttribute('data-state') || 'idle';
    if (blockingPettingStates.has(current)) {
      return;
    }
    isPointerDown = true;
    if (current !== 'petting') {
      stateBeforePet = current;
    }
    setState('petting', null, { force: true });
  }

  function stopPetting() {
    if (!isPointerDown) return;
    isPointerDown = false;
    clearTimeout(autoReturnTimer);
    autoReturnTimer = setTimeout(() => {
      if (body.getAttribute('data-state') === 'petting') {
        let target = stateBeforePet;
        if (pendingL3Count > 0 && !activeTurnStates.has(target)) {
          target = 'waiting_approval';
        } else if (pendingL3Count === 0 && target === 'waiting_approval') {
          target = 'idle';
        }
        setState(target, null, { force: true });
      }
    }, 1400);
  }

  nukaCard.addEventListener('pointerdown', startPetting);
  window.addEventListener('pointerup', stopPetting);
  window.addEventListener('pointercancel', stopPetting);
  nukaCard.addEventListener('keydown', (e) => {
    if (e.key === 'Enter' || e.key === ' ') {
      e.preventDefault();
      if (!e.repeat) {
        startPetting();
      }
    }
  });
  nukaCard.addEventListener('keyup', (e) => {
    if (e.key === 'Enter' || e.key === ' ') {
      e.preventDefault();
      stopPetting();
    }
  });
  nukaCard.addEventListener('blur', stopPetting);

  // Regla alineada 1:1 con nuka_mascot_state_machine.json: "Shiny" solo o saludo ES/EN + "Shiny"
  // Longitud acotada (<=120), 0 ReDoS, tolerando signos iniciales/finales, tildes y espacios; 0 falsos positivos en frases sueltas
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

  cmdInput.addEventListener('input', (e) => {
    if (isShinyTrigger(e.target.value)) {
      triggerShinyEasterEgg();
      e.target.value = '';
    }
  });

  // Iniciar temporizador de reposo inicial (sleepingPolicy 15 min)
  scheduleIdleSleep('idle');
})();
