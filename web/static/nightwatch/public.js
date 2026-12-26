(() => {
  'use strict';
  const one = (selector, root = document) => root.querySelector(selector);
  const search = one('.search');
  const input = one('#q');
  one('button', search).addEventListener('click', event => {
    if (!input.value.trim()) {
      event.preventDefault();
      input.focus();
    }
  });
  document.addEventListener('keydown', event => {
    if (event.key === '/' && !event.ctrlKey && !event.metaKey && !event.altKey &&
        !event.target.matches('input,textarea,select')) {
      event.preventDefault();
      input.focus();
    }
    if (event.key === 'Escape') {
      hide();
      closeDetail();
      if (document.activeElement === input) input.blur();
    }
  });
  const toggle = one('.toggle');
  const plot = one('.plot');
  function display(mode) {
    plot.classList.toggle('bars', mode === 'bars');
    for (const btn of toggle.querySelectorAll('button'))
      btn.setAttribute('aria-pressed', btn.dataset.mode === mode ? 'true' : 'false');
  }
  toggle.hidden = false;
  try { display(localStorage.getItem('nightwatch.chart') === 'line' ? 'line' : 'bars'); }
  catch (_) { display('bars'); }
  toggle.addEventListener('click', e => {
    const button = e.target.closest('button');
    if (!button) return;
    display(button.dataset.mode);
    try { localStorage.setItem('nightwatch.chart', button.dataset.mode); } catch (_) {}
  });

  const tooltip = one('#tooltip');
  let active;
  function show(tick) {
    active = tick;
    const rect = tick.getBoundingClientRect();
    one('span', tooltip).textContent = tick.dataset.time;
    one('b', tooltip).textContent = tick.dataset.value;
    tooltip.hidden = false;
    const x = rect.left + rect.width / 2 - tooltip.offsetWidth / 2;
    const y = rect.top - tooltip.offsetHeight - 8;
    tooltip.style.left = Math.max(10, Math.min(x, innerWidth - tooltip.offsetWidth - 10)) + 'px';
    tooltip.style.top = (y >= 0 ? y : rect.bottom + 5) + 'px';
  }
  function hide() { active = null; tooltip.hidden = true; }
  // A phone can have less than 10px per interval. Let people step along the plot
  // with large targets before following a link to the matching CVEs.
  const detail = one('#touch-detail');
  const [back, next, close] = detail.querySelectorAll('button');
  let chosen, touched;
  function closeDetail() {
    if (chosen) chosen.classList.remove('active');
    chosen = null;
    detail.hidden = true;
  }
  function selectTime(tick) {
    closeDetail();
    hide();
    chosen = tick;
    chosen.classList.add('active');
    one('span', detail).textContent = tick.dataset.time;
    one('b', detail).textContent = tick.dataset.value;
    one('a', detail).href = tick.href;
    back.disabled = !tick.previousElementSibling?.classList.contains('tick');
    next.disabled = !tick.nextElementSibling?.classList.contains('tick');
    detail.hidden = false;
  }
  back.addEventListener('click', () => selectTime(chosen.previousElementSibling));
  next.addEventListener('click', () => selectTime(chosen.nextElementSibling));
  close.addEventListener('click', closeDetail);
  document.addEventListener('pointerdown', e => {
    touched = e.pointerType === 'touch' || e.pointerType === 'pen';
    if (!detail.contains(e.target) && !e.target.closest('.tick')) closeDetail();
  });
  for (const timeline of document.querySelectorAll('.timeline')) {
    const ticks = Array.from(timeline.querySelectorAll('.tick'));
    for (const [index, tick] of ticks.entries()) {
      tick.tabIndex = index ? -1 : 0;
      tick.addEventListener('click', event => {
        if (touched && event.detail) {
          event.preventDefault();
          selectTime(tick);
        }
      });
      tick.addEventListener('pointerenter', event => {
        if (event.pointerType !== 'touch') show(tick);
      });
      tick.addEventListener('pointerleave', hide);
      tick.addEventListener('focus', () => {
        for (const t of ticks) t.tabIndex = t === tick ? 0 : -1;
        show(tick);
      });
      tick.addEventListener('blur', hide);
      tick.addEventListener('keydown', event => {
        let next;
        switch(event.key) {
          case 'ArrowLeft': next = Math.max(index - 1, 0); break;
          case 'ArrowRight': next = Math.min(index + 1, ticks.length - 1); break;
          case 'Home': next = 0; break;
          case 'End': next = ticks.length - 1; break;
          default: return;
        }
        event.preventDefault();
        ticks[next].focus({preventScroll:true});
      });
    }
  }
  addEventListener('resize', hide);
  addEventListener('scroll', () => { if (active) hide(); }, {passive:true});
  const method = one('#method');
  document.querySelectorAll('a[href="#method"]').forEach(link => {
    link.addEventListener('click', () => { method.open = true; });
  });
  if (location.hash === '#method') method.open = true;
})();
(() => {
  'use strict';
  const get = selector=>document.querySelector(selector);
  const input=get('#ts-filter');
  const menu=get('.ts-menu');
  const key=get('#ts-scope');
  const options=Array.from(menu.querySelectorAll('[role=option]'));
  const fold=s=>s.toLowerCase().replace(/[-_ ]+/g,' ').trim();
  let active=-1, visible=options;
  options.forEach((o,i)=>o.id='ts-opt-'+i);
  function highlight(index) {
    active=index;
    options.forEach(o=>o.setAttribute('aria-selected',String(o===visible[index])));
    if (index<0) input.removeAttribute('aria-activedescendant');
    else {
      input.setAttribute('aria-activedescendant',visible[index].id);
      visible[index].scrollIntoView({block:'nearest'});
    }
  }
  function show(all=false) {
    const query=fold(input.value);
    visible=options.filter(o=>{
      o.hidden=!all && !fold(o.textContent).includes(query) && !fold(o.dataset.key.replace(/^v\./,'')).includes(query);
      return !o.hidden;
    });
    menu.hidden=false;
    input.setAttribute('aria-expanded','true');
    highlight(-1);
    get('#ts-options').scrollTop=0;
    get('.ts-tip').textContent=query?'Enter to search · ↑ ↓ to select':'Choose a group or enter a search';
  }
  const hide=()=>{
    menu.hidden=true; input.setAttribute('aria-expanded','false');highlight(-1);
  };
  function choose(el) {
    key.value=el.dataset.key; input.value='';input.setCustomValidity('');hide();
    input.form.requestSubmit();
  }
  input.addEventListener('focus',()=>{input.select();show(true);});
  input.addEventListener('click',()=>{if(menu.hidden) show(true);});
  input.addEventListener('input',()=>{
    key.value='all';input.setCustomValidity('');show();
  });
  input.addEventListener('keydown',e=>{
    if (e.isComposing) return;
    if (e.key==='Escape') { e.preventDefault();hide();return; }
    if (e.key==='Tab') hide();
    if (['ArrowDown','ArrowUp'].includes(e.key)) {
      e.preventDefault();
      if (menu.hidden) show(true);
      if(visible.length) highlight(e.key==='ArrowDown'?(active+1)%visible.length:active<=0?visible.length-1:active-1);
    } else if (e.key==='Enter' && active>=0) {
      e.preventDefault();choose(visible[active]);
    }
  });
  input.form.addEventListener('submit',e=>{
    const term = input.value.normalize('NFKC').trim();
    if (term && (Array.from(term).length > 80 || !/[\p{L}\p{N}]/u.test(term) ||
         !/^[\p{L}\p{N} ._+/#:&@()\-]+$/u.test(term))) {
      e.preventDefault();hide();
      input.setCustomValidity('Use a name or CVE ID with up to 80 letters, numbers, spaces and common punctuation.');
      input.reportValidity();
    }
  });
  menu.addEventListener('click',e=>{
    const el=e.target.closest('[role=option]');if(el)choose(el);
  });
  document.addEventListener('pointerdown',e=>{if(!input.form.contains(e.target))hide();});
  document.addEventListener('focusin',e=>{if(!input.form.contains(e.target))hide();});
  const modal=get('#ts-range'), open=get('.ts-open'), form=get('#ts-time');
  const {amount,unit,start,end}=form.elements;
  function limits(){
    amount.max={hours:2160,days:90,weeks:12}[unit.value];
    end.min=start.value || start.min;
  }
  open.addEventListener('click',()=>{
    hide();limits();modal.showModal();open.setAttribute('aria-expanded','true');
  });
  modal.addEventListener('close',()=>open.setAttribute('aria-expanded','false'));
  modal.querySelectorAll('.ts-close').forEach(button=>button.addEventListener('click',()=>modal.close()));
  modal.addEventListener('click',e=>{
    const rect=modal.getBoundingClientRect();
    if(e.target===modal&&(e.clientX<rect.left||e.clientX>rect.right||e.clientY<rect.top||e.clientY>rect.bottom))modal.close();
  });
  modal.querySelectorAll('[data-panel]').forEach(button=>button.addEventListener('click',()=>{
    modal.querySelectorAll('[data-panel]').forEach(x=>x.setAttribute('aria-pressed',String(button===x)));
    form.querySelectorAll('fieldset').forEach(x=>x.disabled=x.hidden=x.dataset.view!==button.dataset.panel);
    limits();
  }));
  modal.querySelectorAll('.ts-quick button').forEach(button=>button.addEventListener('click',()=>{
    unit.value=button.dataset.hours?'hours':'days';amount.value=button.dataset.hours||button.dataset.days;limits();
  }));
  unit.addEventListener('change',limits);
  start.addEventListener('input',()=>{limits();if(start.value && end.value<start.value)end.value=start.value;});
})();
