(() => {
  'use strict';

  const statusEl = document.getElementById('auth-loading-status');
  let lastAnnouncement = '';
  let navTimer = 0;
  const savedButtons = new WeakMap();

  function announce(text) {
    if (!statusEl || !text) return;
    const next = text === lastAnnouncement ? text + '\u00A0' : text;
    lastAnnouncement = next;
    statusEl.textContent = next;
  }

  function clearAnnouncement() {
    if (statusEl) statusEl.textContent = '';
  }

  function showTopProgress() {
    document.body.classList.add('is-navigating');
  }

  function hideTopProgress() {
    if (navTimer) {
      window.clearTimeout(navTimer);
      navTimer = 0;
    }
    document.body.classList.remove('is-navigating');
  }

  function setButtonLoading(btn) {
    if (!btn || savedButtons.has(btn)) return;
    const originalNodes = Array.from(btn.childNodes);
    savedButtons.set(btn, originalNodes);

    const loadingText =
      btn.getAttribute('data-loading-text') ||
      document.body.getAttribute('data-loading-default') ||
      'Processando…';

    const spinner = document.createElement('progress');
    spinner.className = 'loading-spinner loading-spinner-btn';
    spinner.setAttribute('aria-hidden', 'true');

    const label = document.createElement('span');
    label.textContent = loadingText;

    btn.replaceChildren(spinner, label);
    btn.classList.add('is-loading');
    btn.setAttribute('aria-busy', 'true');
    btn.setAttribute('aria-disabled', 'true');
    announce(loadingText);
  }

  function resetAll() {
    hideTopProgress();
    clearAnnouncement();

    document.querySelectorAll('form[data-submitting="true"]').forEach((form) => {
      delete form.dataset.submitting;
      form.classList.remove('is-submitting');
      form.removeAttribute('aria-busy');
      form.querySelectorAll('input[data-loading-shadow="1"]').forEach((el) => el.remove());
      form.querySelectorAll('button, input[type="submit"]').forEach((btn) => {
        btn.classList.remove('is-loading');
        btn.removeAttribute('aria-busy');
        btn.removeAttribute('aria-disabled');
        const original = savedButtons.get(btn);
        if (original) {
          btn.replaceChildren(...original);
          savedButtons.delete(btn);
        }
      });
    });
  }

  document.addEventListener('submit', (event) => {
    const form = event.target;
    if (!(form instanceof HTMLFormElement)) return;
    if (event.defaultPrevented) return;

    if (form.dataset.submitting === 'true') {
      event.preventDefault();
      return;
    }

    // Forms with consequences worth reading ask first; the dialog submits them again once confirmed.
    const dialog = document.getElementById(form.dataset.confirmDialog || '');
    if (dialog instanceof HTMLDialogElement && form.dataset.confirmed !== 'true') {
      event.preventDefault();
      dialog.querySelectorAll('[data-dialog-value]').forEach((el) => {
        const field = form.elements.namedItem(el.dataset.dialogValue);
        el.textContent = field instanceof HTMLInputElement ? field.value.trim() : '';
      });
      dialog.querySelector('[data-dialog-close]').onclick = () => dialog.close();
      dialog.querySelector('[data-dialog-confirm]').onclick = () => {
        dialog.close();
        form.dataset.confirmed = 'true';
        form.requestSubmit();
      };
      dialog.showModal();
      return;
    }
    delete form.dataset.confirmed;

    const submitter =
      event.submitter instanceof HTMLElement
        ? event.submitter
        : form.querySelector('button[type="submit"], button:not([type])');

    if (
      submitter instanceof HTMLButtonElement &&
      submitter.name &&
      !form.querySelector('input[data-loading-shadow="1"]')
    ) {
      const shadow = document.createElement('input');
      shadow.type = 'hidden';
      shadow.name = submitter.name;
      shadow.value = submitter.value;
      shadow.setAttribute('data-loading-shadow', '1');
      form.appendChild(shadow);
    }

    form.dataset.submitting = 'true';
    form.classList.add('is-submitting');
    form.setAttribute('aria-busy', 'true');

    form.querySelectorAll('button[type="submit"], button:not([type])').forEach((btn) => {
      if (btn !== submitter) {
        btn.setAttribute('aria-disabled', 'true');
      }
    });

    if (submitter instanceof HTMLButtonElement) {
      setButtonLoading(submitter);
    }
    showTopProgress();
  });

  document.addEventListener('click', (event) => {
    if (event.defaultPrevented || event.button !== 0) return;
    if (event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
    const target = event.target;
    if (!(target instanceof Element)) return;
    const link = target.closest('a.portal-nav-link, a.lang-link, .mfa-continue-actions a.btn');
    if (!(link instanceof HTMLAnchorElement)) return;
    if (link.target && link.target !== '_self') return;
    if (link.getAttribute('aria-current') === 'page' || link.getAttribute('aria-current') === 'true') return;

    if (navTimer) window.clearTimeout(navTimer);
    navTimer = window.setTimeout(() => {
      navTimer = 0;
      showTopProgress();
    }, 120);
  });

  document.querySelectorAll('.qr-frame img').forEach((img) => {
    if (!(img instanceof HTMLImageElement)) return;
    const frame = img.closest('.qr-frame');
    if (!frame) return;
    if (img.complete && img.naturalWidth > 0) return;
    frame.classList.add('is-loading');
    const done = () => frame.classList.remove('is-loading');
    img.addEventListener('load', done, { once: true });
    img.addEventListener('error', done, { once: true });
  });

  window.addEventListener('pageshow', resetAll);
})();
