// Inline in <head> on both login pages and both consoles, before first paint.
(() => {
  const root = document.documentElement, key = 'panel_theme';
  const scheme = matchMedia('(prefers-color-scheme: dark)');
  const themes = {sea:'深海青',light:'极简白',dark:'暗夜黑',auto:'跟随系统'};
  let selected, button, options;
  function apply(value) {
    selected = Object.hasOwn(themes, value) ? value : 'sea';
    root.dataset.theme = selected;
    root.classList.toggle('dark', selected === 'dark' || (selected === 'auto' && scheme.matches));
    if (!button) return;
    button.title = '外观 · ' + themes[selected];
    button.setAttribute('aria-label', button.title);
    for (const item of options.children) item.setAttribute('aria-pressed', String(item.dataset.mode === selected));
  }
  try { apply(localStorage.getItem(key)); } catch (_) { apply('sea'); }
  scheme.addListener(() => apply(selected));
  window.addEventListener('storage', ev => { if (ev.key === key) apply(ev.newValue); });
  document.addEventListener('DOMContentLoaded', () => {
    button = document.getElementById('themeBtn');
    if (!button) return;
    button.innerHTML = '<svg viewBox="0 0 24 24" width="20" height="20" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" aria-hidden="true"><circle cx="12" cy="12" r="4"/><path d="M12 2v2m0 16v2M2 12h2m16 0h2M5 5l1.5 1.5m11 11L19 19M5 19l1.5-1.5m11-11L19 5"/></svg>';
    options = document.createElement('div');
    options.id = 'appearance';
    options.setAttribute('role','group');
    options.setAttribute('aria-label','外观');
    options.hidden = true;
    document.body.append(options);
    button.setAttribute('aria-controls', options.id);
    button.setAttribute('aria-expanded','false');
    function toggle(open) {
      button.setAttribute('aria-expanded', String(open));
      options.hidden = !open;
      if (!open) return;
      const rect = button.getBoundingClientRect();
      options.style.top = Math.max(6, Math.min(rect.bottom+6, innerHeight-options.offsetHeight-6))+'px';
      options.style.left = Math.max(8, Math.min(rect.right-options.offsetWidth, document.documentElement.clientWidth-options.offsetWidth-8))+'px';
      options.querySelector('[aria-pressed=true]').focus({preventScroll:true});
    }
    for (const [mode, title] of Object.entries(themes)) {
      const item = document.createElement('button');
      item.type = 'button';
      item.dataset.mode = mode;
      item.textContent = title;
      item.onclick = () => {
        apply(mode);
        try { localStorage.setItem(key, mode); } catch (_) { /* session only */ }
        toggle(false); button.focus();
      };
      options.append(item);
    }
    apply(selected);
    button.onclick = () => toggle(options.hidden);
    function outside(e) {
      if (!options.hidden && !options.contains(e.target) && !button.contains(e.target)) toggle(false);
    }
    document.addEventListener('pointerdown', outside);
    document.addEventListener('focusin', outside);
    document.addEventListener('keydown', e => {
      if (e.key === 'Escape' && !options.hidden) { toggle(false); button.focus(); }
    });
    window.addEventListener('resize', () => toggle(false));
    window.addEventListener('scroll', () => toggle(false), {passive:true});
  });
})();
