(() => {
  'use strict';
  const one = selector => document.querySelector(selector);
  const mobile = matchMedia('(max-width: 1000px)');
  const crumb = one('.cs-crumb b');
  if (crumb && !crumb.textContent) {
    crumb.textContent = one('.nw-intro h1')?.textContent.trim() || document.title;
  }

  const menu = one('#cs-menu');
  if (menu) {
    const rail = one('#cs-rail');
    const shade = one('.cs-shade');
    const close = one('.cs-close');
    const links = [...rail.querySelectorAll('a')];
    const last = links[links.length - 1];
    function drawer(open, focus = false) {
      menu.setAttribute('aria-expanded', String(open));
      shade.hidden = !open;
      rail.classList.toggle('cs-visible', open);
      for (const block of document.querySelectorAll('body > header, body > main, body > footer, .nw-page')) {
        block.inert = open;
      }
      if (focus) (open ? close : menu).focus();
    }
    mobile.addEventListener('change', () => drawer(false));
    menu.addEventListener('click', () => drawer(true, true));
    close.addEventListener('click', () => drawer(false, true));
    shade.addEventListener('click', () => drawer(false, true));
    rail.addEventListener('click', e => {
      if (mobile.matches && e.target.closest('a')) drawer(false);
    });
    rail.addEventListener('keydown', e => {
      if (!mobile.matches) return;
      if (e.key === 'Escape') drawer(false, true);
      if (e.key === 'Tab' && (e.shiftKey ? e.target === close : e.target === last)) {
        e.preventDefault();
        (e.shiftKey ? last : close).focus();
      }
    });
  }

  const filter = one('#ts-filter');
  const advanced = one('.cs-advanced');
  const expand = one('.cs-expand');
  if (filter && advanced && expand) {
    const summary = advanced.querySelector('summary');
    function showFilter(show) {
      expand.setAttribute('aria-expanded', String(show));
      if (show) {
        advanced.open = false;
        filter.focus();
      }
    }
    one('.cs-edit')?.addEventListener('click', () => {
      advanced.open = true;
      summary.focus();
    });
    expand.addEventListener('click', () => showFilter(expand.getAttribute('aria-expanded') !== 'true'));
    one('.cs-filter-link').addEventListener('click', e => {
      e.preventDefault();
      showFilter(true);
      filter.scrollIntoView({block: 'center'});
    });
    document.addEventListener('click', e => {
      if (!advanced.contains(e.target) && !e.target.closest('.cs-edit')) advanced.open = false;
      if (!e.target.closest('#cs-query,.cs-expand,.cs-filter-link')) showFilter(false);
    });
    document.addEventListener('keydown', e => {
      if (e.key !== 'Escape') return;
      if (advanced.open) {
        advanced.open = false;
        summary.focus();
      }
      if (expand.getAttribute('aria-expanded') === 'true') {
        showFilter(false);
        if (expand.offsetWidth) expand.focus();
      }
    });
  }

  const rows = [...document.querySelectorAll('.cs-row')];
  if (!rows.length) return;
  const inspector = one('.cs-inspector');
  const buttons = [...inspector.querySelectorAll('[data-step]')];
  const split = matchMedia('(min-width: 1130px)');
  let current = 0;
  function select(index) {
    current = Math.max(0, Math.min(index, rows.length - 1));
    rows.forEach((row, i) => {
      const active = i === current;
      if (active && split.matches) row.setAttribute('aria-current','true');
      else row.removeAttribute('aria-current');
      document.getElementById(row.getAttribute('aria-controls')).hidden = !active;
    });
    buttons[0].disabled = current === 0;
    buttons[1].disabled = current === rows.length - 1;
  }
  rows.forEach((row, i) => {
    row.addEventListener('click', e => {
      if (!split.matches || e.metaKey || e.ctrlKey || e.altKey || e.shiftKey || e.button !== 0) return;
      e.preventDefault();
      select(i);
      if (e.detail === 0) inspector.querySelector('article:not([hidden]) .cs-open').focus();
    });
    row.addEventListener('keydown', e => {
      if (!split.matches || !['ArrowUp','ArrowDown'].includes(e.key)) return;
      e.preventDefault();
      select(i + (e.key === 'ArrowUp' ? -1 : 1));
      rows[current].focus();
    });
  });
  buttons.forEach(btn => btn.addEventListener('click', () => select(current + Number(btn.dataset.step))));
  split.addEventListener('change', () => select(current));
  select(0);
})();
