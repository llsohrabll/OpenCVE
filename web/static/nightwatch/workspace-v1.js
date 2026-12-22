(() => {
  'use strict';
  const one = (selector, root = document) => root.querySelector(selector);
  const all = selector => [...document.querySelectorAll(selector)];
  const reveal = one('#nw-reveal');
  if (reveal) {
    const input = one('#id_password');
    one('#id_login').autocomplete = 'username';
    one('#id_login').placeholder = 'Enter your username or email';
    input.placeholder = 'Enter your password';
    reveal.hidden = false;
    reveal.addEventListener('click', () => {
      const shown = input.type === 'password';
      input.type = shown ? 'text' : 'password';
      reveal.setAttribute('aria-label', shown ? 'Hide password' : 'Show password');
      reveal.setAttribute('aria-pressed', shown ? 'true' : 'false');
      one('i', reveal).className = shown ? 'fa fa-eye-slash' : 'fa fa-eye';
      input.focus();
    });
  }
  if (!one('.nw-main')) return;

  const body = document.body;
  const menu = one('#nw-menu');
  const sidebar = one('#nw-side');
  const compact = matchMedia('(max-width: 1000px)');
  if (menu) {
    function toggle(open, focus = false) {
      body.classList.toggle('nw-drawer', open && compact.matches);
      body.classList.toggle('nw-wide', !open && !compact.matches);
      menu.setAttribute('aria-expanded', String(open));
      sidebar.inert = !open;
      if (focus && compact.matches && open) one('#nw-close').focus();
      if (focus && !open) menu.focus();
    }
    function adapt() {toggle(!compact.matches);}
    adapt();
    compact.addEventListener('change', adapt);
    menu.addEventListener('click', () => toggle(menu.getAttribute('aria-expanded') !== 'true', true));
    for (const selector of ['.nw-shade','#nw-close']) one(selector).addEventListener('click', () => toggle(false,true));
    document.addEventListener('keydown', e => {
      if (!body.classList.contains('nw-drawer') || body.classList.contains('modal-open')) return;
      if (e.key === 'Escape') toggle(false, true);
      if (e.key === 'Tab') {
        const first = one('#nw-close'), last = one('.nw-groups > a:last-child');
        if (e.shiftKey && document.activeElement === first) {e.preventDefault(); last.focus();}
        else if (!e.shiftKey && document.activeElement === last) {e.preventDefault(); first.focus();}
      }
    });
    const current = one('.nw-groups .active');
    if (current && current.offsetTop > sidebar.clientHeight-85) sidebar.scrollTop = current.offsetTop - sidebar.clientHeight/2;
  }
  for (const link of all('.nw-links a.active,.nw-groups a.active')) link.setAttribute('aria-current','page');
  const search = one('#nw-q');
  one('.nw-find button').addEventListener('click', e => {
    if (!search.value.trim()) { e.preventDefault(); search.focus(); }
  });
  document.addEventListener('keydown', e => {
    if (e.key === '/' && !e.ctrlKey && !e.metaKey && !e.altKey &&
        !body.classList.contains('modal-open') && !body.classList.contains('nw-drawer') &&
        !e.target.matches('input,textarea,select,[contenteditable]')) {
      e.preventDefault();
      (one('#id_q') || search).focus();
    }
    if (e.key === 'Escape' && document.activeElement === search) search.blur();
  });
  const q = one('#id_q');
  if (q) {
    q.placeholder = 'CVE ID, vendor, product or search query';
    for (const chip of all('.nw-presets a.nw-chip')) {
      const value = new URL(chip.href).searchParams.get('q') || '';
      if (value === q.value.trim()) chip.setAttribute('aria-current','true');
    }
    const more = one('.nw-presets .dropdown');
    if (more) more.addEventListener('click', () => {
      one('ul',more).classList.toggle('dropdown-menu-right',innerWidth - more.getBoundingClientRect().left < 246);
    });
  }
  // Widgets arrive after the initial page render. Keep their tools accessible
  // without changing the saved grid, IDs, or the widget data handlers.
  const grid = one('.grid-stack');
  if (grid) {
    const labelTools = () => {
      for (const link of grid.querySelectorAll('.configure-widget,.delete-btn')) {
        if (link.hasAttribute('aria-label')) continue;
        const title = one('.box-title-text',link.closest('.box-header'))?.textContent || 'widget';
        const action = link.classList.contains('delete-btn') ? 'Remove' : 'Edit';
        link.setAttribute('aria-label', action + ' ' + title);
        link.setAttribute('title', action + ' widget');
        link.setAttribute('role','button');
        link.tabIndex = 0;
      }
    };
    new MutationObserver(labelTools).observe(grid,{subtree:true,childList:true});
    labelTools();
    grid.addEventListener('keydown', e => {
      if (e.target.matches('a[role="button"]') && ['Enter',' '].includes(e.key)) {
        e.preventDefault();
        e.target.click();
      }
    });
  }
  for (const control of all('button[data-widget="collapse"]')) {
    control.setAttribute('aria-label','Toggle ' + (one('.box-title',control.closest('.box-header'))?.textContent.trim() || 'section'));
  }
  const copy = one('.nw-copy');
  if (copy && navigator.clipboard) {
    copy.hidden = false;
    let timer;
    copy.addEventListener('click', async () => {
      const label = one('span',copy);
      try { await navigator.clipboard.writeText(copy.dataset.copy); label.textContent = 'Copied'; }
      catch (_) { label.textContent = 'Copy unavailable'; }
      clearTimeout(timer);
      timer = setTimeout(()=> {label.textContent='Copy ID';},2200);
    });
  }
  const back = one('.nw-back');
  if (back && document.referrer) {
    const from = new URL(document.referrer);
    if (from.origin === location.origin && from.pathname === '/cve/') back.href = from.href;
  }
  for (const metric of all('[data-metric]')) {
    metric.addEventListener('click', () => {
      const link = one('#cve-metrics a[href="#'+metric.dataset.metric+'"]');
      if (link && window.jQuery) window.jQuery(link).tab('show');
    });
  }
  const jumps = all('.nw-jump a');
  function activate(){
    const hash=location.hash || '#cve-overview';
    jumps.forEach(a=>a.classList.toggle('active',a.hash===hash));
  }
  if (jumps.length) {activate(); addEventListener('hashchange',activate);}
  for (const button of all('button[data-target],a[data-target]')) {
    if (!button.textContent.trim() && !button.hasAttribute('aria-label')) {
      const label = (button.dataset.target || '').replace(/^#modal-?/,'').replaceAll('-',' ');
      if (label) button.setAttribute('aria-label','Open '+label);
    }
  }
  for (const table of all('.nw-main table.table')) {
    if (table.closest('.table-responsive,.grid-stack,.modal,table table,.nw-scroll') || table.querySelector('.dropdown')) continue;
    if (table.parentElement.closest('table')) continue;
    const frame = document.createElement('div');
    frame.className='nw-scroll';
    table.before(frame); frame.append(table);
  }
  if (window.jQuery) window.jQuery(document).on('shown.bs.modal', '.modal', function(){
    const input = one('input:not([type=hidden]):not([type=checkbox]):not(.select2-hidden-accessible)',this);
    if (input && input.offsetWidth) input.focus();
  });
})();
