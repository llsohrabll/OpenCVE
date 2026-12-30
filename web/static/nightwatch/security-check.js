(() => {
  'use strict';
  const issue = document.getElementById('nw-check-request');
  const status = document.getElementById('nw-check-status');
  const submit = document.getElementById('submit-id-submit');
  let panel = document.getElementById('nw-check');
  if (!issue || !panel || !submit || !status || !window.fetch) return;

  // Keep the entire prompt visible beside the icon on narrow screens.
  const login = document.getElementById('id_login');
  if (login) login.placeholder = 'Username or email';

  let timeout;
  let pending = false;
  function expire() {
    submit.disabled = true;
    panel.querySelectorAll('input:not([form]), select').forEach(field => {
      field.disabled = true;
      field.value = '';
    });
    panel.querySelector('audio')?.pause();
    status.textContent = 'This check expired. Request a new one to continue.';
  }

  function showDeadline(serverTime) {
    window.clearTimeout(timeout);
    const deadline = Date.parse(panel.dataset.expires);
    if (!Number.isFinite(deadline)) return;
    const time = panel.querySelector('time');
    if (time) time.textContent = new Date(deadline).toLocaleTimeString();
    // Display aid only. The server independently checks the exact deadline.
    const now = Number.isFinite(serverTime) ? serverTime : Date.now();
    timeout = window.setTimeout(expire, Math.max(0, deadline - now));
  }

  issue.addEventListener('submit', async event => {
    event.preventDefault();
    if (pending) return;
    pending = true;
    window.clearTimeout(timeout);
    submit.disabled = true;
    panel.setAttribute('aria-busy', 'true');
    status.textContent = 'Preparing a new check…';
    const body = new URLSearchParams(new FormData(issue));
    body.set('challenge_mode', event.submitter?.value || 'image');
    try {
      const response = await fetch(window.location.href, {
        method: 'POST', credentials: 'same-origin', mode: 'same-origin',
        cache: 'no-store', redirect: 'error', body
      });
      const html = await response.text();
      const page = new DOMParser().parseFromString(html, 'text/html');
      const updated = page.getElementById('nw-check');
      if (!updated) throw new Error('Missing security check');
      panel.replaceWith(updated);
      panel = updated;
      const answer = panel.querySelector('input[name="challenge_answer"], select');
      submit.disabled = !answer || !response.ok;
      status.textContent = answer ? 'New security check ready.' : '';
      showDeadline(Date.parse(response.headers.get('Date')));
      (panel.querySelector('[role="alert"]') || answer || panel.querySelector('button'))?.focus();
    } catch {
      status.textContent = 'Unable to load the security check. Please try again.';
    } finally {
      pending = false;
      panel.removeAttribute('aria-busy');
    }
  });

  // Prevent a keystroke from submitting a credential while the form is refreshing.
  submit.form.addEventListener('submit', event => {
    if (pending || submit.disabled) event.preventDefault();
  });
  showDeadline();
})();
