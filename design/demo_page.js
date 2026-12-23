/* ==========================================================================
   Nuka Interactive Demo Controller (v3.0 / Spec v5.4.0)
   Externalized script for strict CSP (script-src 'self'), full escapeHtml
   output encoding, and synchronized ARIA roles/states.
   ========================================================================== */
(function () {
  const frame = document.getElementById('device-frame');
  const shell = document.getElementById('app-shell');
  const homeMascot = document.getElementById('home-mascot');
  const chatMascot = document.getElementById('chat-mascot');
  const pendMascot = document.getElementById('pend-mascot');
  const railMascot = document.getElementById('rail-mascot');
  const shinyOverlay = document.getElementById('device-shiny-overlay');
  const modalBg = document.getElementById('modal-bg');
  const modalSheet = document.getElementById('modal-sheet');
  const toastEl = document.getElementById('app-toast');

  const state = {
    screen: 'home',
    offline: false,
    error: false,
    purged: false,
    cleanChat: false,
    handsfree: false,
    voiceActive: false,
    selectedId: 'pay_1',
    editingPay: false,
    showTech: false,
    editedAmount: '95',
    inquiryAnswer: '28 de diciembre',
    memories: [
      { id: 'm1', text: 'Prefieres avisos con 15 minutos de margen.', verified: true },
      { id: 'm2', text: 'Cena el viernes a las 21:00 en el centro.', verified: false }
    ],
    items: [
      {
        id: 'pay_1',
        kind: 'action',
        title: 'Pagar 120 € a Proveedor BCN',
        subtitle: 'Transferencia · Caduca en 12 min',
        desc: 'Pago correspondiente a la factura #412 recibida por correo.',
        fakeHost: 'pagos-bcn.es',
        realHost: 'xn--pags-bcn-j4a.es',
        origAmount: '120',
        done: false,
        statusText: ''
      },
      {
        id: 'inq_1',
        kind: 'inquiry',
        title: 'Responder a Proveedor BCN',
        subtitle: 'Me falta un dato para preparar el correo',
        question: '¿Qué fecha de entrega prefieres proponer?',
        done: false,
        statusText: ''
      }
    ],
    extraMsgs: []
  };

  // Build voice waveform
  const waveform = document.getElementById('waveform');
  waveform.innerHTML = Array.from({ length: 18 }, (_, i) => {
    const delay = ((i % 6) * 0.08).toFixed(2);
    return `<div class="wave-bar" style="animation-delay:${delay}s"></div>`;
  }).join('');

  let toastTimer = null;
  function showToast(msg) {
    toastEl.textContent = msg;
    toastEl.classList.add('show');
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => toastEl.classList.remove('show'), 2500);
  }

  function pendingList() {
    return state.items.filter(x => !x.done);
  }

  function setMascots(st) {
    [homeMascot, chatMascot, pendMascot, railMascot].forEach(el => {
      if (el) el.setAttribute('data-state', st);
    });
  }

  // Centered Shiny Easter Egg (works from ANY screen, respects offline & error!)
  let shinyTimer = null;
  function openShinyCenter() {
    if (state.offline || state.error) {
      showToast(state.offline ? 'Sin conexión ahora mismo' : 'Resuelve el aviso antes de continuar');
      return;
    }
    clearTimeout(shinyTimer);
    shinyOverlay.classList.add('open');
    shinyTimer = setTimeout(closeShinyCenter, 4500);
  }
  function closeShinyCenter() {
    clearTimeout(shinyTimer);
    shinyOverlay.classList.remove('open');
    syncUI();
  }
  shinyOverlay.addEventListener('click', (e) => {
    e.stopPropagation();
    closeShinyCenter();
  });
  document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape') {
      if (shinyOverlay.classList.contains('open')) closeShinyCenter();
      else if (modalBg.classList.contains('open')) closeModal();
      else if (simMenu.classList.contains('open')) setSimMenuOpen(false);
    }
  });

  function syncUI(overrideMascot) {
    const pend = pendingList();
    const n = pend.length;

    document.querySelectorAll('[data-pend-badge]').forEach(el => {
      el.textContent = n;
      el.style.display = n > 0 ? 'inline-flex' : 'none';
    });

    shell.classList.toggle('app-offline', state.offline);
    document.getElementById('sim-offline-lbl').textContent = state.offline ? 'ON' : 'OFF';
    document.getElementById('sim-purge-lbl').textContent = state.purged ? 'ON' : 'OFF';
    document.getElementById('server-row-sub').textContent = state.offline
      ? 'Sin conexión · Solo lectura'
      : 'Conectado · Todo funciona bien';

    // Android single contextual strip: hidden when 0 pending
    const strip = document.getElementById('android-pend-strip');
    strip.style.display = n > 0 ? '' : 'none';
    document.getElementById('android-pend-text').textContent =
      n === 1 ? 'Tienes 1 confirmación pendiente' : `Tienes ${n} confirmaciones pendientes`;

    // Windows pending card
    const winCard = document.getElementById('win-pend-card');
    if (n > 0) {
      winCard.style.display = '';
      document.getElementById('win-pend-title').textContent = pend[0].title;
      document.getElementById('win-pend-sub').textContent =
        n === 1 ? 'Esperando tu confirmación' : `Y ${n - 1} más esperando tu confirmación`;
    } else {
      winCard.style.display = 'none';
    }

    const mascotState = overrideMascot || (state.offline ? 'offline' : n > 0 ? 'waiting_approval' : 'idle');
    setMascots(mascotState);

    const hTitle = document.getElementById('home-title');
    const hSub = document.getElementById('home-sub');
    const copy = {
      offline: ['Sin conexión con casa', 'Puedes leer tus mensajes guardados mientras tanto.'],
      listening: ['Te escucho…', 'Suelta cuando termines o pulsa Detener.'],
      thinking: ['Un momento…', 'Estoy preparando tu respuesta.'],
      speaking: ['Respondiendo…', 'Puedes interrumpirme cuando quieras.'],
      happy: ['¡Hecho!', 'Todo está al día.'],
      petting: ['¡Qué gusto!', 'Mantén pulsado cuando quieras saludarme.'],
      waiting_approval: ['¿En qué te ayudo hoy?', n === 1 ? 'Tienes 1 confirmación pendiente.' : `Tienes ${n} confirmaciones pendientes.`],
      sleeping: ['En reposo…', 'Pulsa o habla cuando me necesites.'],
      error: ['Algo ha fallado', 'Revisa el estado de conexión o inténtalo de nuevo.'],
      idle: ['¿En qué te ayudo hoy?', 'Mantén pulsado para hablar conmigo.']
    };
    const pair = copy[mascotState] || copy.idle;
    hTitle.textContent = pair[0];
    hSub.textContent = pair[1];
  }

  // Navigation
  function goTo(screen) {
    state.screen = screen;
    document.querySelectorAll('.screen').forEach(s => s.classList.remove('active'));
    document.getElementById(`screen-${screen}`).classList.add('active');
    document.querySelectorAll('[data-nav]').forEach(b => b.classList.toggle('active', b.dataset.nav === screen));
    if (screen === 'chat') renderChat();
    if (screen === 'pendientes') renderPendientes();
  }
  document.querySelectorAll('[data-nav]').forEach(b => b.addEventListener('click', () => goTo(b.dataset.nav)));
  document.querySelectorAll('[data-goto]').forEach(b => b.addEventListener('click', () => goTo(b.dataset.goto)));

  // Viewport switch
  document.getElementById('vp-btn-android').addEventListener('click', (e) => {
    frame.classList.remove('vp-windows');
    frame.classList.add('vp-android');
    e.currentTarget.classList.add('active');
    document.getElementById('vp-btn-windows').classList.remove('active');
  });
  document.getElementById('vp-btn-windows').addEventListener('click', (e) => {
    frame.classList.remove('vp-android');
    frame.classList.add('vp-windows');
    e.currentTarget.classList.add('active');
    document.getElementById('vp-btn-android').classList.remove('active');
  });

  // Simular dropdown with synced ARIA aria-expanded
  const simBtn = document.getElementById('sim-menu-btn');
  const simMenu = document.getElementById('sim-menu');
  function setSimMenuOpen(open) {
    simMenu.classList.toggle('open', open);
    simBtn.setAttribute('aria-expanded', open ? 'true' : 'false');
  }
  simBtn.addEventListener('click', (e) => {
    e.stopPropagation();
    setSimMenuOpen(!simMenu.classList.contains('open'));
  });
  document.addEventListener('click', () => setSimMenuOpen(false));
  simMenu.addEventListener('click', (e) => e.stopPropagation());

  // Voice PTT + contextual Stop button
  const pttBtn = document.getElementById('ptt-btn');
  const pttLabel = document.getElementById('ptt-label');
  const stopBtn = document.getElementById('stop-voice-btn');
  const hfBtn = document.getElementById('handsfree-btn');
  let voiceTimer = null;

  function stopVoice(silent) {
    clearTimeout(voiceTimer);
    state.voiceActive = false;
    pttBtn.classList.remove('recording');
    pttLabel.textContent = 'Mantener para hablar';
    waveform.classList.remove('active', 'speaking');
    stopBtn.classList.remove('visible');
    syncUI();
    if (!silent) showToast('Detenido');
  }

  function startPTT() {
    if (state.offline) { showToast('Sin conexión con casa'); return; }
    clearTimeout(voiceTimer);
    state.voiceActive = true;
    pttBtn.classList.add('recording');
    pttLabel.textContent = 'Escuchando… suelta al terminar';
    waveform.classList.add('active');
    waveform.classList.remove('speaking');
    stopBtn.classList.add('visible');
    syncUI('listening');
  }
  function endPTT() {
    if (!pttBtn.classList.contains('recording')) return;
    pttBtn.classList.remove('recording');
    pttLabel.textContent = 'Mantener para hablar';
    waveform.classList.remove('active');
    syncUI('thinking');
    voiceTimer = setTimeout(() => {
      waveform.classList.add('speaking');
      syncUI('speaking');
      voiceTimer = setTimeout(() => {
        waveform.classList.remove('speaking');
        stopBtn.classList.remove('visible');
        state.voiceActive = false;
        syncUI('happy');
        voiceTimer = setTimeout(() => syncUI(), 2500);
      }, 2800);
    }, 1000);
  }
  pttBtn.addEventListener('pointerdown', startPTT);
  window.addEventListener('pointerup', endPTT);
  window.addEventListener('pointercancel', endPTT);
  stopBtn.addEventListener('click', () => stopVoice(false));

  hfBtn.addEventListener('click', () => {
    state.handsfree = !state.handsfree;
    hfBtn.classList.toggle('on', state.handsfree);
    hfBtn.setAttribute('aria-pressed', state.handsfree ? 'true' : 'false');
    document.getElementById('handsfree-label').textContent = state.handsfree ? 'Manos libres activado' : 'Manos libres';
    showToast(state.handsfree ? 'Manos libres activado' : 'Manos libres desactivado');
  });

  // Petting on Home Mascot (isolated timer from voiceTimer!)
  let petting = false;
  let petTimer = null;
  function startPetting() {
    const cur = homeMascot.getAttribute('data-state');
    if (NukaUI.BLOCKING_PETTING.has(cur)) return;
    clearTimeout(petTimer);
    petting = true;
    homeMascot.setAttribute('aria-pressed', 'true');
    syncUI('petting');
  }
  function stopPetting() {
    if (!petting) return;
    petting = false;
    homeMascot.setAttribute('aria-pressed', 'false');
    petTimer = setTimeout(() => syncUI(), 1400);
  }
  homeMascot.addEventListener('pointerdown', startPetting);
  window.addEventListener('pointerup', stopPetting);
  window.addEventListener('pointercancel', stopPetting);
  window.addEventListener('blur', stopPetting);
  homeMascot.addEventListener('keydown', (e) => {
    if ((e.key === 'Enter' || e.key === ' ') && !e.repeat) { e.preventDefault(); startPetting(); }
  });
  homeMascot.addEventListener('keyup', (e) => {
    if (e.key === 'Enter' || e.key === ' ') stopPetting();
  });

  // Chat rendering - realistic everyday Spanish & English, zero tech jargon!
  const chatScroll = document.getElementById('chat-scroll');
  const headerCleanBtn = document.getElementById('header-clean-btn');

  function renderChat() {
    const titleEl = document.getElementById('chat-title');
    if (state.cleanChat) {
      titleEl.textContent = 'Chat nuevo';
      headerCleanBtn.style.display = 'none';
      chatScroll.innerHTML = `
        <div class="purged-notice">
          Has empezado un chat limpio, sin contenido externo.<br />
          <button type="button" class="text-link" id="back-prev-chat" style="margin-top:6px;color:var(--primary)">Volver a "Preparativos de la semana"</button>
        </div>
        ${state.extraMsgs.map(renderExtraBubble).join('')}
      `;
      document.getElementById('back-prev-chat').onclick = () => { state.cleanChat = false; renderChat(); };
    } else {
      titleEl.textContent = 'Preparativos de la semana';
      headerCleanBtn.style.display = 'inline-flex';
      chatScroll.innerHTML = `
        <div class="msg-wrap user">
          <div class="bubble">¿Qué tengo pendiente para este fin de semana?</div>
          <div class="msg-foot">10:12</div>
        </div>

        <div class="msg-wrap bot">
          <div class="bubble">
            <button type="button" class="think-link" data-think-id="th1">
              <span>Ver qué consulté</span> ${NukaUI.icon('chevronDown', 13)}
            </button>
            <div class="think-steps" id="th1">
              Revisé tu calendario de esta semana y tus notas del viaje a Valencia.
            </div>
            <div>
              El sábado por la mañana tienes el tren a las 09:30 y te queda confirmar la reserva del hotel en
              <button type="button" class="safe-link" data-open-url="https://hotel-valencia.ejemplo.es/reserva">hotel-valencia.ejemplo.es</button>.
            </div>
          </div>
          <div class="msg-foot">
            <span>10:12</span>
            <button type="button" class="report-icon-btn" data-report aria-label="Reportar respuesta" title="Reportar respuesta">
              ${NukaUI.icon('flag', 13)}
            </button>
          </div>
        </div>

        <div class="msg-wrap user">
          <div class="bubble">Can you remind me what time dinner is on Friday?</div>
          <div class="msg-foot">10:18</div>
        </div>

        <div class="msg-wrap bot">
          <div class="bubble">
            <div>Dinner is on Friday at 9:00 PM downtown. Would you like a reminder an hour before?</div>
            <div class="ca-quiet-note">Respuesta generada en local por IA · Otros idiomas distintos de ES/EN funcionan en texto básico.</div>
          </div>
          <div class="msg-foot">
            <span>10:18</span>
            <button type="button" class="report-icon-btn" data-report aria-label="Reportar respuesta" title="Reportar respuesta">
              ${NukaUI.icon('flag', 13)}
            </button>
          </div>
        </div>

        <div class="ext-divider">
          <span class="ext-divider-label">${NukaUI.icon('lock', 13)} A partir de aquí hay contenido externo · protegido</span>
        </div>

        ${state.purged ? `
          <div class="purged-notice">
            El contenido externo se borró automáticamente por privacidad.<br />
            Tus mensajes anteriores siguen aquí.
          </div>
        ` : `
          <div class="msg-wrap bot">
            <div class="bubble external">
              Ha llegado un correo de <strong>Proveedor BCN</strong> con la factura #412 por 120 €. Lo he dejado en Pendientes para que lo revises antes de hacer nada.
              <div style="margin-top:8px">
                <button type="button" class="safe-link" id="chat-to-pend" style="font-weight:600;text-decoration:none">Revisar en Pendientes →</button>
              </div>
            </div>
            <div class="msg-foot"><span>10:29</span></div>
          </div>
        `}

        <button type="button" class="clean-chat-cta" id="start-clean-chat-btn">
          ${NukaUI.icon('plus', 15)} Empezar chat limpio
        </button>

        ${state.extraMsgs.map(renderExtraBubble).join('')}
      `;
    }

    chatScroll.querySelectorAll('[data-think-id]').forEach(btn => {
      btn.onclick = () => document.getElementById(btn.dataset.thinkId).classList.toggle('open');
    });
    chatScroll.querySelectorAll('[data-open-url]').forEach(btn => {
      btn.onclick = () => openUrlConfirm(btn.dataset.openUrl);
    });
    chatScroll.querySelectorAll('[data-report]').forEach(btn => {
      btn.onclick = openReportSheet;
    });
    const toPend = document.getElementById('chat-to-pend');
    if (toPend) toPend.onclick = () => goTo('pendientes');
    const startClean = document.getElementById('start-clean-chat-btn');
    if (startClean) startClean.onclick = doCleanChat;

    chatScroll.scrollTop = chatScroll.scrollHeight;
  }

  function renderExtraBubble(m) {
    const whoClass = m.who === 'user' ? 'user' : 'bot';
    return `
      <div class="msg-wrap ${whoClass}">
        <div class="bubble">${NukaUI.escapeHtml(m.text)}</div>
        <div class="msg-foot">
          <span>Ahora</span>
          ${whoClass === 'bot' ? `<button type="button" class="report-icon-btn" data-report aria-label="Reportar respuesta">${NukaUI.icon('flag', 13)}</button>` : ''}
        </div>
      </div>`;
  }

  function doCleanChat() {
    state.cleanChat = true;
    state.extraMsgs = [];
    renderChat();
    showToast('Chat limpio iniciado');
  }
  headerCleanBtn.addEventListener('click', doCleanChat);

  document.getElementById('chat-form').addEventListener('submit', (e) => {
    e.preventDefault();
    const input = document.getElementById('chat-input');
    const val = input.value.trim();
    if (!val) return;
    input.value = '';
    if (state.offline) { showToast('Sin conexión con casa'); return; }
    if (NukaUI.isShinyTrigger(val)) {
      state.extraMsgs.push({ who: 'user', text: val });
      renderChat();
      openShinyCenter();
      return;
    }
    state.extraMsgs.push({ who: 'user', text: val });
    renderChat();
    syncUI('thinking');
    setTimeout(() => {
      state.extraMsgs.push({ who: 'bot', text: 'Anotado. Si necesitas que lo guarde en tu agenda o te avise luego, dímelo.' });
      renderChat();
      syncUI();
    }, 650);
  });

  // Pendientes rendering - Banking clarity
  function renderPendientes() {
    const wrap = document.getElementById('pend-wrap');
    const pend = pendingList();

    if (pend.length === 0) {
      wrap.innerHTML = `
        <div class="empty-done">
          <div style="width:146px;height:146px" data-nuka-mascot data-no-bg="1" data-state="happy"></div>
          <h3 style="margin:4px 0 0;font-size:18px">Todo al día</h3>
          <p style="margin:0;font-size:13.5px;color:var(--muted);max-width:260px">No tienes nada pendiente por confirmar ahora mismo.</p>
        </div>`;
      NukaUI.hydrateMascots(wrap);
      return;
    }

    if (!state.items.find(x => x.id === state.selectedId && !x.done)) {
      state.selectedId = pend[0].id;
      state.editingPay = false;
      state.showTech = false;
    }

    const cur = state.items.find(x => x.id === state.selectedId);

    const listHtml = `
      <div class="pend-list">
        ${state.items.map(it => `
          <button type="button" class="pend-row ${it.id === state.selectedId ? 'active' : ''} ${it.done ? 'done' : ''}" data-pick="${NukaUI.escapeHtml(it.id)}">
            <div class="pend-row-t">${NukaUI.escapeHtml(it.title)}</div>
            <div class="pend-row-s">${NukaUI.escapeHtml(it.done ? it.statusText : it.subtitle)}</div>
          </button>
        `).join('')}
      </div>`;

    let detailHtml = '';
    if (cur.kind === 'action') {
      detailHtml = `
        <div class="pend-card">
          <div>
            <h3>${state.editingPay ? `Pagar ${NukaUI.escapeHtml(state.editedAmount || cur.origAmount)} € a Proveedor BCN` : NukaUI.escapeHtml(cur.title)}</h3>
            <div class="pend-meta">${NukaUI.escapeHtml(cur.subtitle)} · ${NukaUI.escapeHtml(cur.desc)}</div>
          </div>

          <div class="verified-line" style="color:var(--warn-fg)">
            ${NukaUI.icon('lock', 15)}
            <span>Esta solicitud nació de un correo externo · revísala con calma</span>
          </div>

          <div class="scam-alert">
            ${NukaUI.icon('shieldAlert', 20)}
            <div>
              <strong>¡Ojo! Esta dirección web parece imitar a ${NukaUI.escapeHtml(cur.fakeHost)}</strong><br />
              Dirección real detectada:<br />
              <span class="scam-domain">${NukaUI.escapeHtml(cur.realHost)}</span>
            </div>
          </div>

          <div class="verified-line">
            ${NukaUI.icon('shieldCheck', 17)}
            <span>Verificado en tu dispositivo</span>
          </div>

          ${state.editingPay ? `
            <div class="edit-panel">
              <div class="edit-compare">
                <span class="edit-old">${NukaUI.escapeHtml(cur.origAmount)} €</span>
                <span>→</span>
                <span class="edit-new" id="live-new-amt">${NukaUI.escapeHtml(state.editedAmount)} €</span>
              </div>
              <label style="font-size:12px;color:var(--muted);font-weight:600">Nuevo importe (€)</label>
              <input type="text" class="field-input" id="edit-amt-input" value="${NukaUI.escapeHtml(state.editedAmount)}" inputmode="decimal" />
            </div>
          ` : ''}

          <div class="pend-actions">
            <button type="button" class="btn-danger-soft" id="btn-reject">Rechazar</button>
            <button type="button" class="btn-soft" id="btn-edit">${state.editingPay ? 'Cancelar' : 'Editar'}</button>
            <button type="button" class="btn-primary" id="btn-confirm">${state.editingPay ? 'Confirmar cambio' : 'Confirmar'}</button>
          </div>

          <div style="text-align:center;padding-top:2px">
            <button type="button" class="text-link" id="btn-tech">
              ${state.showTech ? 'Ocultar detalles técnicos' : 'Ver detalles técnicos'}
              ${NukaUI.icon('chevronDown', 13)}
            </button>
          </div>

          <pre class="tech-details ${state.showTech ? 'open' : ''}">Firma hardware: ES256 (DER low-S)
Integridad: SHA-256 (JCS) verificado [OK]
Destino ASCII: ${NukaUI.escapeHtml(cur.realHost)}
Payload: ${NukaUI.escapeHtml(JSON.stringify({ tool: 'bank.send_transfer', amount_eur: Number(String(state.editingPay ? state.editedAmount : cur.origAmount).replace(',', '.')) || Number(cur.origAmount), concept: 'Factura #412' }))}</pre>
        </div>`;
    } else {
      detailHtml = `
        <div class="pend-card">
          <div>
            <h3>${NukaUI.escapeHtml(cur.title)}</h3>
            <div class="pend-meta">${NukaUI.escapeHtml(cur.subtitle)}</div>
          </div>
          <p style="margin:0;font-size:14.5px;font-weight:600;color:var(--fg)">${NukaUI.escapeHtml(cur.question)}</p>
          <input type="text" class="field-input" id="inq-input" value="${NukaUI.escapeHtml(state.inquiryAnswer)}" />
          <div class="pend-actions">
            <button type="button" class="btn-soft" id="inq-cancel">Descartar</button>
            <button type="button" class="btn-primary" id="inq-send">Enviar</button>
          </div>
        </div>`;
    }

    wrap.innerHTML = listHtml + detailHtml;

    wrap.querySelectorAll('[data-pick]').forEach(b => {
      b.onclick = () => {
        state.selectedId = b.dataset.pick;
        state.editingPay = false;
        state.showTech = false;
        renderPendientes();
      };
    });

    if (cur.kind === 'action') {
      document.getElementById('btn-tech').onclick = () => { state.showTech = !state.showTech; renderPendientes(); };
      document.getElementById('btn-edit').onclick = () => { state.editingPay = !state.editingPay; renderPendientes(); };
      const amtInput = document.getElementById('edit-amt-input');
      if (amtInput) {
        amtInput.oninput = (e) => {
          state.editedAmount = e.target.value;
          const live = document.getElementById('live-new-amt');
          if (live) live.textContent = `${state.editedAmount} €`;
        };
      }
      document.getElementById('btn-reject').onclick = () => {
        cur.done = true; cur.statusText = 'Rechazada'; state.editingPay = false;
        renderPendientes(); syncUI(); showToast('Acción rechazada');
      };
      document.getElementById('btn-confirm').onclick = () => {
        if (state.offline) { showToast('Sin conexión con casa'); return; }
        if (state.editingPay) {
          const cleanAmt = String(state.editedAmount || '').trim().replace(',', '.');
          if (!/^\d+(?:\.\d{1,2})?$/.test(cleanAmt)) {
            showToast('Importe inválido (HTTP 422: solo valor numérico)');
            return;
          }
          state.editedAmount = cleanAmt;
        }
        cur.done = true; cur.statusText = state.editingPay ? `Confirmada (${state.editedAmount} €)` : 'Confirmada';
        state.editingPay = false;
        renderPendientes(); syncUI('happy'); showToast('Confirmación enviada');
        setTimeout(() => syncUI(), 2500);
      };
    } else {
      document.getElementById('inq-input').oninput = (e) => { state.inquiryAnswer = e.target.value; };
      document.getElementById('inq-cancel').onclick = () => {
        cur.done = true; cur.statusText = 'Descartada';
        renderPendientes(); syncUI(); showToast('Descartado');
      };
      document.getElementById('inq-send').onclick = () => {
        if (state.offline) { showToast('Sin conexión con casa'); return; }
        cur.done = true; cur.statusText = `Enviado: ${state.inquiryAnswer}`;
        renderPendientes(); syncUI('happy'); showToast('Respuesta enviada');
        setTimeout(() => syncUI(), 2500);
      };
    }
  }

  // Modal helpers
  function openModal(html) {
    modalSheet.innerHTML = html;
    modalBg.classList.add('open');
    NukaUI.hydrateIcons(modalSheet);
  }
  function closeModal() { modalBg.classList.remove('open'); }
  modalBg.addEventListener('click', (e) => { if (e.target === modalBg) closeModal(); });

  function openUrlConfirm(url) {
    openModal(`
      <h3>Vas a abrir una web fuera de Nuka</h3>
      <p>Por tu seguridad, Nuka no carga vistas previas automáticas. Comprueba la dirección antes de abrirla:</p>
      <div class="mem-item mono" style="font-size:12px;word-break:break-all">${NukaUI.escapeHtml(url)}</div>
      <div class="modal-foot">
        <button type="button" class="btn-soft" id="m-close">Cancelar</button>
        <button type="button" class="btn-primary" id="m-go">Abrir web</button>
      </div>`);
    document.getElementById('m-close').onclick = closeModal;
    document.getElementById('m-go').onclick = () => { closeModal(); showToast('Abriendo enlace…'); };
  }

  function openReportSheet() {
    openModal(`
      <h3>Reportar esta respuesta</h3>
      <p>Cuéntanos qué no ha salido bien para ayudarte a mejorarlo en privado.</p>
      <textarea class="field-input" rows="3" placeholder="Por ejemplo: dato incorrecto o respuesta confusa…"></textarea>
      <div class="modal-foot">
        <button type="button" class="btn-soft" id="m-close">Cancelar</button>
        <button type="button" class="btn-primary" id="m-ok">Enviar aviso</button>
      </div>`);
    document.getElementById('m-close').onclick = closeModal;
    document.getElementById('m-ok').onclick = () => { closeModal(); showToast('Gracias, aviso guardado'); };
  }

  // Ajustes switches with synchronized ARIA aria-checked
  document.querySelectorAll('[data-switch]').forEach(sw => {
    sw.addEventListener('click', () => {
      const on = sw.classList.toggle('on');
      sw.setAttribute('aria-checked', on ? 'true' : 'false');
    });
  });

  const motionSwitch = document.getElementById('motion-switch');
  motionSwitch.addEventListener('click', () => {
    const on = motionSwitch.classList.toggle('on');
    motionSwitch.setAttribute('aria-checked', on ? 'true' : 'false');
    document.documentElement.setAttribute('data-reduced-motion', on ? 'true' : 'false');
    showToast(on ? 'Animaciones reducidas' : 'Animaciones normales');
  });

  document.getElementById('open-lang-btn').addEventListener('click', () => {
    openModal(`
      <h3>Idioma y voz</h3>
      <p>Nuka funciona de forma completa en <strong>español e inglés</strong> (texto y voz).</p>
      <div class="mem-item">
        <div>
          <strong>Otros idiomas</strong>
          <div style="font-size:12px;color:var(--muted)">Por ahora funcionan solo en texto básico local y sin envío a servicios externos.</div>
        </div>
      </div>
      <input type="text" class="field-input" placeholder="Dirección de voz local (opcional)" />
      <div class="modal-foot">
        <button type="button" class="btn-primary" id="m-close">Listo</button>
      </div>`);
    document.getElementById('m-close').onclick = closeModal;
  });

  function renderMemoriesModal() {
    openModal(`
      <h3>Qué recuerda Nuka</h3>
      <p>Puedes confirmar o borrar cualquier recuerdo al momento.</p>
      <div style="display:flex;flex-direction:column;gap:8px" id="mem-list">
        ${state.memories.length === 0 ? '<p style="color:var(--muted)">No hay recuerdos guardados.</p>' : state.memories.map(m => `
          <div class="mem-item">
            <span>${NukaUI.escapeHtml(m.text)}${m.verified ? '' : ' <strong style="color:var(--warn-fg)">(por confirmar)</strong>'}</span>
            <div style="display:flex;gap:6px;flex-shrink:0">
              ${m.verified ? '' : `<button type="button" class="text-link" style="color:var(--ok-fg)" data-confirm-mem="${NukaUI.escapeHtml(m.id)}">OK</button>`}
              <button type="button" class="text-link" style="color:var(--danger-fg)" data-del-mem="${NukaUI.escapeHtml(m.id)}">Borrar</button>
            </div>
          </div>
        `).join('')}
      </div>
      <div class="modal-foot">
        <button type="button" class="btn-primary" id="m-close">Cerrar</button>
      </div>`);
    document.getElementById('m-close').onclick = closeModal;
    modalSheet.querySelectorAll('[data-confirm-mem]').forEach(b => {
      b.onclick = () => {
        const item = state.memories.find(x => x.id === b.dataset.confirmMem);
        if (item) item.verified = true;
        renderMemoriesModal();
      };
    });
    modalSheet.querySelectorAll('[data-del-mem]').forEach(b => {
      b.onclick = () => {
        state.memories = state.memories.filter(x => x.id !== b.dataset.delMem);
        renderMemoriesModal();
      };
    });
  }
  document.getElementById('open-memories-btn').addEventListener('click', renderMemoriesModal);

  document.getElementById('open-server-btn').addEventListener('click', () => {
    openModal(`
      <h3>Estado de tu servidor en casa</h3>
      <p>${state.offline ? 'Ahora mismo no se puede conectar. Tus mensajes guardados siguen disponibles para leer.' : 'Tu servidor local responde con normalidad. Todos tus datos se quedan en casa.'}</p>
      <p style="font-size:12px;color:var(--muted)">Nota: en Android descargado desde Play Store, el ahorro de batería puede retrasar avisos urgentes.</p>
      <button type="button" class="text-link" id="srv-tech-btn" style="align-self:flex-start">Ver detalles técnicos</button>
      <pre class="tech-details" id="srv-tech-pre">Conexión: WireGuard LAN · SPKI verificado [OK]
Memoria GPU: 5,1 / 8 GB · Qwen3.5-4B activo listo
Integridad del registro: Cadena verificada [OK]</pre>
      <div class="modal-foot">
        <button type="button" class="btn-primary" id="m-close">Cerrar</button>
      </div>`);
    document.getElementById('m-close').onclick = closeModal;
    document.getElementById('srv-tech-btn').onclick = () => document.getElementById('srv-tech-pre').classList.toggle('open');
  });

  document.getElementById('open-upcoming-btn').addEventListener('click', () => {
    openModal(`
      <h3>Próximamente en Nuka</h3>
      <p>Funciones previstas para futuras actualizaciones:</p>
      <div class="mem-item"><strong>Resumen de la mañana</strong><span style="color:var(--muted);font-size:12px">Agenda y avisos</span></div>
      <div class="mem-item"><strong>Resúmenes de reuniones</strong><span style="color:var(--muted);font-size:12px">Audio con aviso</span></div>
      <div class="mem-item"><strong>Leer fotos y documentos</strong><span style="color:var(--muted);font-size:12px">PDF e imágenes</span></div>
      <div class="mem-item"><strong>Casa inteligente</strong><span style="color:var(--muted);font-size:12px">Luces y voz local</span></div>
      <div class="modal-foot">
        <button type="button" class="btn-primary" id="m-close">Cerrar</button>
      </div>`);
    document.getElementById('m-close').onclick = closeModal;
  });

  // External Simular menu actions
  document.getElementById('sim-shiny-btn').addEventListener('click', () => {
    setSimMenuOpen(false);
    openShinyCenter();
  });
  document.getElementById('sim-offline-btn').addEventListener('click', () => {
    state.offline = !state.offline;
    setSimMenuOpen(false);
    syncUI();
    showToast(state.offline ? 'Modo sin conexión activado' : 'Conexión recuperada');
  });
  document.getElementById('sim-purge-btn').addEventListener('click', () => {
    state.purged = !state.purged;
    state.cleanChat = false;
    setSimMenuOpen(false);
    syncUI();
    goTo('chat');
    showToast(state.purged ? 'Contenido externo borrado automáticamente' : 'Contenido externo restaurado');
  });
  document.getElementById('sim-reset-btn').addEventListener('click', () => {
    setSimMenuOpen(false);
    state.offline = false;
    state.purged = false;
    state.cleanChat = false;
    state.editingPay = false;
    state.showTech = false;
    state.extraMsgs = [];
    state.items.forEach(i => { i.done = false; i.statusText = ''; });
    closeShinyCenter();
    closeModal();
    syncUI();
    renderChat();
    renderPendientes();
    showToast('Demo reiniciada');
  });

  // Init
  renderChat();
  renderPendientes();
  syncUI();
})();
