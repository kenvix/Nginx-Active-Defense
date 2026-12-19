'use strict';
(() => {
  const key = 'honeypot.theme';
  const system = matchMedia('(prefers-color-scheme: dark)');
  let mode = 'auto';

  function apply(value) {
    mode = ['light', 'dark'].includes(value) ? value : 'auto';
    document.documentElement.dataset.theme = mode === 'auto'
      ? (system.matches ? 'dark' : 'light') : mode;
    for (const button of document.querySelectorAll('#theme button')) {
      const selected = button.dataset.theme === mode;
      button.classList.toggle('selected', selected);
      button.setAttribute('aria-pressed', String(selected));
    }
  }

  try { mode = localStorage.getItem(key); } catch {}
  apply(mode);
  system.addEventListener('change', () => { if (mode === 'auto') apply(mode); });
  window.addEventListener('storage', e => {
    if (e.key === key || e.key === null) apply(e.newValue);
  });
  document.addEventListener('DOMContentLoaded', () => {
    apply(mode);
    document.querySelector('#theme').addEventListener('click', e => {
      const button = e.target.closest('button');
      if (!button) return;
      apply(button.dataset.theme);
      try { localStorage.setItem(key, mode); } catch {}
    });
  });
})();
