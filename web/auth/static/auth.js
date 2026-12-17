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

  const toastRegion = document.getElementById('auth-toast-region');
  const toastStatusEl = document.getElementById('auth-toast-status');
  const dismissLabel = document.body.getAttribute('data-dismiss-label') || 'Fechar aviso';

  function announceToast(text) {
    if (!text) return;
    if (typeof document.ariaNotify === 'function') {
      try {
        document.ariaNotify(text);
        return;
      } catch {
        // Fall back to live region when ariaNotify throws or is restricted.
      }
    }
    if (toastStatusEl) {
      toastStatusEl.textContent = '';
      window.requestAnimationFrame(() => {
        toastStatusEl.textContent = text;
      });
    }
  }

  function createDismissButton(targetId) {
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'alert-dismiss';
    btn.setAttribute('aria-label', dismissLabel);
    if (targetId) {
      btn.setAttribute('popovertarget', targetId);
      btn.setAttribute('popovertargetaction', 'hide');
    }
    const svgNS = 'http://www.w3.org/2000/svg';
    const svg = document.createElementNS(svgNS, 'svg');
    svg.setAttribute('width', '15');
    svg.setAttribute('height', '15');
    svg.setAttribute('viewBox', '0 0 24 24');
    svg.setAttribute('fill', 'none');
    svg.setAttribute('stroke', 'currentColor');
    svg.setAttribute('stroke-width', '2');
    svg.setAttribute('stroke-linecap', 'round');
    svg.setAttribute('stroke-linejoin', 'round');
    svg.setAttribute('aria-hidden', 'true');
    const p1 = document.createElementNS(svgNS, 'path');
    p1.setAttribute('d', 'M18 6 6 18');
    const p2 = document.createElementNS(svgNS, 'path');
    p2.setAttribute('d', 'm6 6 12 12');
    svg.append(p1, p2);
    btn.appendChild(svg);
    return btn;
  }

  function cleanTransientQueryParams() {
    if (!window.history || typeof window.history.replaceState !== 'function') return;
    const url = new URL(window.location.href);
    let changed = false;
    ['notice', 'account_deleted'].forEach((param) => {
      if (url.searchParams.has(param)) {
        url.searchParams.delete(param);
        changed = true;
      }
    });
    if (changed) {
      const next = url.pathname + (url.searchParams.toString() ? '?' + url.searchParams.toString() : '') + url.hash;
      window.history.replaceState(window.history.state, '', next);
    }
  }

  function initSuccessToasts() {
    const toasts = Array.from(document.querySelectorAll('[data-toast="true"]'));
    if (toasts.length === 0 || !toastRegion) return;

    cleanTransientQueryParams();

    const supportsPopover =
      Object.hasOwn(HTMLElement.prototype, 'popover') &&
      typeof HTMLElement.prototype.showPopover === 'function';
    const reducedMotion =
      typeof window.matchMedia === 'function' &&
      window.matchMedia('(prefers-reduced-motion: reduce)').matches;

    toasts.forEach((el, idx) => {
      const textSpan = el.querySelector('span');
      const messageText = textSpan ? textSpan.textContent.trim() : el.textContent.trim();
      const duration = Math.max(1000, parseInt(el.getAttribute('data-toast-duration') || '3000', 10) || 3000);
      const toastId = el.id || `auth-toast-${idx + 1}`;
      el.id = toastId;

      const priorFocus = document.activeElement instanceof HTMLElement ? document.activeElement : null;
      const dismissBtn = createDismissButton(supportsPopover ? toastId : '');
      const progress = document.createElement('span');
      progress.className = 'toast-progress';
      progress.setAttribute('aria-hidden', 'true');

      el.classList.add('toast');
      el.append(dismissBtn, progress);
      toastRegion.appendChild(el);

      let remaining = duration;
      let startedAt = 0;
      let timerId = 0;
      let hovered = false;
      let focused = false;
      let closed = false;

      const clearTimer = () => {
        if (timerId) {
          window.clearTimeout(timerId);
          timerId = 0;
        }
      };

      const finishRemove = () => {
        if (el.parentNode) el.remove();
      };

      const dismiss = (manual) => {
        if (closed) return;
        if (!manual && el.contains(document.activeElement)) {
          return;
        }
        closed = true;
        clearTimer();

        const hadFocus = el.contains(document.activeElement);
        el.classList.add('is-leaving');

        if (supportsPopover && el.matches(':popover-open')) {
          try {
            el.hidePopover();
          } catch {
            // Ignore if already closed.
          }
        }

        if (reducedMotion) {
          finishRemove();
        } else {
          window.setTimeout(finishRemove, 240);
        }

        if (manual && hadFocus) {
          const fallbackTarget = document.getElementById('portal-main-heading') || document.querySelector('h1');
          const target = priorFocus && document.contains(priorFocus) ? priorFocus : fallbackTarget;
          if (target instanceof HTMLElement) {
            target.focus({ preventScroll: true });
          }
        }
      };

      const startTimer = () => {
        if (closed || hovered || focused) return;
        clearTimer();
        el.classList.remove('is-paused');
        startedAt = Date.now();
        timerId = window.setTimeout(() => dismiss(false), remaining);
      };

      const pauseTimer = () => {
        if (closed) return;
        if (timerId) {
          remaining = Math.max(0, remaining - (Date.now() - startedAt));
          clearTimer();
        }
        el.classList.add('is-paused');
      };

      el.addEventListener('pointerenter', () => {
        hovered = true;
        pauseTimer();
      });
      el.addEventListener('pointerleave', () => {
        hovered = false;
        if (!focused) startTimer();
      });
      el.addEventListener('focusin', () => {
        focused = true;
        pauseTimer();
      });
      el.addEventListener('focusout', () => {
        window.requestAnimationFrame(() => {
          focused = el.contains(document.activeElement);
          if (!focused && !hovered) startTimer();
        });
      });

      dismissBtn.addEventListener('click', () => dismiss(true));

      if (supportsPopover) {
        el.setAttribute('popover', 'manual');
        el.addEventListener('toggle', (ev) => {
          if (ev.newState === 'closed' && !closed) {
            dismiss(true);
          }
        });
      }

      const presentToast = () => {
        if (supportsPopover) {
          try {
            el.showPopover();
          } catch {
            // Fall back to fixed positioning if showPopover is unavailable in this state.
          }
        }
        announceToast(messageText);
        startTimer();
      };

      const openDialog = document.querySelector('dialog[open]');
      if (openDialog instanceof HTMLDialogElement) {
        openDialog.addEventListener('close', presentToast, { once: true });
      } else {
        presentToast();
      }
    });
  }

  function initDismissibleAlerts() {
    const reducedMotion =
      typeof window.matchMedia === 'function' &&
      window.matchMedia('(prefers-reduced-motion: reduce)').matches;

    document.querySelectorAll('.alert[data-dismissible="true"]').forEach((alertEl) => {
      if (alertEl.querySelector('.alert-dismiss')) return;
      const btn = createDismissButton('');
      btn.addEventListener('click', () => {
        if (reducedMotion) {
          alertEl.remove();
          return;
        }
        alertEl.classList.add('is-dismissing');
        window.setTimeout(() => alertEl.remove(), 190);
      });
      alertEl.appendChild(btn);
    });
  }

  initSuccessToasts();
  initDismissibleAlerts();

  window.addEventListener('pageshow', resetAll);
})();
