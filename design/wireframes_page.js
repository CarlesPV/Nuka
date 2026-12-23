/* ==========================================================================
   Nuka Wireframes Page Controller (v3.0 / Spec v5.4.0)
   Externalized script for strict CSP (script-src 'self').
   ========================================================================== */
(function () {
  const root = document.getElementById('wf-root');
  const grid = document.getElementById('wf-grid');
  document.querySelectorAll('[data-vp]').forEach((btn) => {
    btn.addEventListener('click', () => {
      document.querySelectorAll('[data-vp]').forEach((b) => {
        b.classList.remove('active');
        b.setAttribute('aria-pressed', 'false');
      });
      btn.classList.add('active');
      btn.setAttribute('aria-pressed', 'true');
      const vp = btn.dataset.vp;
      root.classList.remove('hide-mobile', 'hide-desktop');
      grid.classList.remove('mode-mobile');
      if (vp === 'mobile') {
        root.classList.add('hide-desktop');
        grid.classList.add('mode-mobile');
      } else if (vp === 'desktop') {
        root.classList.add('hide-mobile');
      }
    });
  });
})();
