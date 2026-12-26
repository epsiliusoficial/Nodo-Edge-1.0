(() => {
  'use strict';
  const $ = (selector, root = document) => root.querySelector(selector);
  const { setHtml } = window.NodoSecureRendering;
  const $$ = (selector, root = document) => [...root.querySelectorAll(selector)];

  // First-party keyboard command surface, populated from the live navigation.
  const dialog = $('#commandPalette');
  const input = $('#commandPaletteInput');
  const results = $('#commandPaletteResults');
  const nav = $('#mainSidebar .main-nav');
  let commands = [];
  let selected = 0;

  const escapeHtml = (value) => String(value ?? '').replace(/[&<>"']/g, (c) => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
  const iconHref = (link) => link.querySelector('use')?.getAttribute('href') || '/static/icons.svg#icon-grid';
  const refreshCommands = () => {
    commands = $$('.nav-item[href^="#"]', nav || document).map((link) => ({
      label: link.querySelector('.nav-label')?.textContent.trim() || link.textContent.trim(),
      href: link.getAttribute('href'),
      group: link.dataset.group || 'general',
      icon: iconHref(link),
    }));
  };
  const renderCommands = (query = '') => {
    if (!results) return;
    const needle = query.trim().toLocaleLowerCase('es');
    const filtered = commands.filter((item) => `${item.label} ${item.group}`.toLocaleLowerCase('es').includes(needle)).slice(0, 18);
    selected = Math.min(selected, Math.max(0, filtered.length - 1));
    if (!filtered.length) {
      setHtml(results, '<div class="command-empty">No se encontraron módulos con ese nombre.</div>');
      return;
    }
    setHtml(results, filtered.map((item, index) => `<button class="command-result" type="button" role="option" aria-selected="${index === selected ? 'true' : 'false'}" data-command-href="${escapeHtml(item.href)}"><span class="command-result-icon"><svg class="ui-icon" aria-hidden="true"><use href="${escapeHtml(item.icon)}"></use></svg></span><span class="command-result-copy"><b>${escapeHtml(item.label)}</b><small>${escapeHtml(item.group.toLocaleUpperCase('es'))}</small></span>${index === selected ? '<kbd>ENTER</kbd>' : ''}</button>`).join(''));
  };
  const openPalette = () => {
    if (!dialog || typeof dialog.showModal !== 'function') { $('#navSearch')?.focus(); return; }
    refreshCommands();
    selected = 0;
    if (!dialog.open) dialog.showModal();
    if (input) { input.value = ''; renderCommands(); requestAnimationFrame(() => input.focus()); }
  };
  const closePalette = () => { if (dialog?.open) dialog.close(); };

  document.addEventListener('nodo:open-command-palette', openPalette);
  $('#commandPaletteTrigger')?.addEventListener('click', openPalette);
  input?.addEventListener('input', () => { selected = 0; renderCommands(input.value); });
  results?.addEventListener('click', (event) => {
    const button = event.target.closest('[data-command-href]');
    if (!button) return;
    const href = button.dataset.commandHref;
    closePalette();
    if (href) window.location.hash = href;
  });
  input?.addEventListener('keydown', (event) => {
    const buttons = $$('.command-result', results);
    if (event.key === 'ArrowDown' || event.key === 'ArrowUp') {
      event.preventDefault();
      selected = (selected + (event.key === 'ArrowDown' ? 1 : -1) + buttons.length) % Math.max(1, buttons.length);
      renderCommands(input.value);
      return;
    }
    if (event.key === 'Enter') {
      event.preventDefault();
      buttons[selected]?.click();
    }
  });
  dialog?.addEventListener('click', (event) => { if (event.target === dialog) closePalette(); });

  // Small-screen drawer with an actual backdrop and Escape handling.
  const sidebar = $('#mainSidebar');
  const backdrop = $('#sidebarBackdrop');
  const toggle = $('#mobileNavToggle');
  const closeSidebar = () => {
    sidebar?.classList.remove('is-open');
    backdrop?.classList.remove('is-visible');
    toggle?.setAttribute('aria-expanded', 'false');
    document.body.classList.remove('nav-drawer-open');
  };
  const openSidebar = () => {
    sidebar?.classList.add('is-open');
    backdrop?.classList.add('is-visible');
    toggle?.setAttribute('aria-expanded', 'true');
    document.body.classList.add('nav-drawer-open');
    $('.nav-search input', sidebar)?.focus({ preventScroll: true });
  };
  toggle?.addEventListener('click', () => sidebar?.classList.contains('is-open') ? closeSidebar() : openSidebar());
  backdrop?.addEventListener('click', closeSidebar);
  sidebar?.addEventListener('click', (event) => { if (event.target.closest('.nav-item')) closeSidebar(); });
  window.addEventListener('hashchange', closeSidebar);
  document.addEventListener('keydown', (event) => {
    if (event.key === 'Escape' && sidebar?.classList.contains('is-open')) closeSidebar();
    if ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === 'k') event.preventDefault();
  });

  // Scroll indicator: one rAF per frame and only a transform write.
  const progress = $('#scrollProgressBar');
  let progressQueued = false;
  const updateProgress = () => {
    progressQueued = false;
    if (!progress) return;
    const root = document.documentElement;
    const max = Math.max(1, root.scrollHeight - window.innerHeight);
    const ratio = Math.min(1, Math.max(0, window.scrollY / max));
    progress.style.transform = `scaleX(${ratio})`;
  };
  window.addEventListener('scroll', () => {
    if (!progressQueued) { progressQueued = true; requestAnimationFrame(updateProgress); }
  }, { passive: true });
  window.addEventListener('resize', updateProgress, { passive: true });
  updateProgress();

  // Progressive entrance transitions; without IntersectionObserver, content remains visible.
  const reduced = window.matchMedia?.('(prefers-reduced-motion: reduce)').matches;
  if (!reduced && 'IntersectionObserver' in window) {
    const candidates = [
      ...$$('.main-content > section'),
      ...$$('.metric-grid > .metric-card'),
    ];
    const observer = new IntersectionObserver((entries) => {
      entries.forEach((entry) => {
        if (!entry.isIntersecting) return;
        entry.target.classList.add('is-visible');
        observer.unobserve(entry.target);
      });
    }, { rootMargin: '0px 0px 90px 0px', threshold: 0.035 });
    document.body.classList.add('motion-reveal');
    candidates.forEach((element) => {
      element.classList.add('reveal-item');
      if (element.getBoundingClientRect().top < window.innerHeight * 1.12) element.classList.add('is-visible');
      else observer.observe(element);
    });
  }
  // Local UI comfort preferences. These settings never leave the browser.
  const preferencesDialog = $('#uiPreferencesDialog');
  const preferencesTrigger = $('#uiPreferencesTrigger');
  const densitySelect = $('#uiDensity');
  const textSizeSelect = $('#uiTextSize');
  const reduceMotionInput = $('#uiReduceMotion');
  const preferenceDefaults = Object.freeze({ density: 'comfortable', textSize: 'normal', reduceMotion: false });
  const validDensity = new Set(['comfortable', 'spacious', 'compact']);
  const validTextSize = new Set(['normal', 'large']);
  const readPreferences = () => {
    try {
      const parsed = JSON.parse(localStorage.getItem('nodo.ui.preferences.v1') || '{}');
      return {
        density: validDensity.has(parsed.density) ? parsed.density : preferenceDefaults.density,
        textSize: validTextSize.has(parsed.textSize) ? parsed.textSize : preferenceDefaults.textSize,
        reduceMotion: typeof parsed.reduceMotion === 'boolean' ? parsed.reduceMotion : preferenceDefaults.reduceMotion,
      };
    } catch {
      return { ...preferenceDefaults };
    }
  };
  let preferences = readPreferences();
  const applyPreferences = (next, persist = false) => {
    preferences = {
      density: validDensity.has(next.density) ? next.density : preferenceDefaults.density,
      textSize: validTextSize.has(next.textSize) ? next.textSize : preferenceDefaults.textSize,
      reduceMotion: Boolean(next.reduceMotion),
    };
    const root = document.documentElement;
    root.dataset.uiDensity = preferences.density;
    root.dataset.uiText = preferences.textSize;
    root.dataset.uiMotion = preferences.reduceMotion ? 'reduced' : 'full';
    if (densitySelect) densitySelect.value = preferences.density;
    if (textSizeSelect) textSizeSelect.value = preferences.textSize;
    if (reduceMotionInput) reduceMotionInput.checked = preferences.reduceMotion;
    if (persist) {
      try { localStorage.setItem('nodo.ui.preferences.v1', JSON.stringify(preferences)); }
      catch { /* Preferences remain active for this page even when storage is unavailable. */ }
    }
  };
  applyPreferences(preferences);
  preferencesTrigger?.addEventListener('click', () => {
    if (preferencesDialog?.showModal) preferencesDialog.showModal();
  });
  densitySelect?.addEventListener('change', () => applyPreferences({ ...preferences, density: densitySelect.value }, true));
  textSizeSelect?.addEventListener('change', () => applyPreferences({ ...preferences, textSize: textSizeSelect.value }, true));
  reduceMotionInput?.addEventListener('change', () => applyPreferences({ ...preferences, reduceMotion: reduceMotionInput.checked }, true));
  $('#uiPreferencesReset')?.addEventListener('click', () => applyPreferences({ ...preferenceDefaults }, true));
  $('#uiPreferencesForm')?.addEventListener('submit', () => applyPreferences(preferences, true));
  preferencesDialog?.addEventListener('click', (event) => {
    if (event.target === preferencesDialog) preferencesDialog.close();
  });
  document.addEventListener('keydown', (event) => {
    if ((event.ctrlKey || event.metaKey) && event.shiftKey && event.key.toLowerCase() === 'u') {
      event.preventDefault();
      if (preferencesDialog?.showModal && !preferencesDialog.open) preferencesDialog.showModal();
    }
  });

  document.documentElement.classList.add('nodo-experience-ready');
})();
