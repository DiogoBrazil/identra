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

  function initAvatarPickers() {
    const MAX_BYTES = 2 * 1024 * 1024;
    const MIN_SIDE = 64;
    const MAX_SIDE = 4096;
    const MAX_RATIO = 3;
    const ACCEPTED = new Set(['image/png', 'image/jpeg', 'image/webp']);
    const activeBlobURLs = new Set();

    document.querySelectorAll('[data-avatar-picker]').forEach((root) => {
      if (!(root instanceof HTMLElement)) return;
      const mode = root.dataset.avatarPicker || 'register';
      const input = root.querySelector('[data-avatar-input]');
      const previewBox =
        root.querySelector('[data-avatar-preview]') ||
        (mode === 'account' ? document.querySelector('[data-sidebar-avatar]') : null);
      const previewImg = previewBox ? previewBox.querySelector('[data-avatar-img]') : null;
      const fallback = previewBox ? previewBox.querySelector('[data-avatar-fallback]') : null;
      const chooseText = root.querySelector('[data-avatar-choose-text]');
      const clearBtn = root.querySelector('[data-avatar-clear]');
      const submitBtn = root.querySelector('[data-avatar-submit]');
      const statusElLocal = root.querySelector('[data-avatar-status]');
      const errorEl = root.querySelector('[data-avatar-error]');

      if (!(input instanceof HTMLInputElement)) return;

      const initialSrc = root.dataset.initialSrc || '';
      let currentBlobURL = '';

      if (mode === 'account' && submitBtn instanceof HTMLButtonElement) {
        submitBtn.disabled = true;
        submitBtn.hidden = true;
      }

      const revokeCurrent = () => {
        if (currentBlobURL) {
          URL.revokeObjectURL(currentBlobURL);
          activeBlobURLs.delete(currentBlobURL);
          currentBlobURL = '';
        }
      };

      const setError = (msg) => {
        if (errorEl instanceof HTMLElement) {
          errorEl.textContent = msg;
          errorEl.hidden = !msg;
        }
        if (msg) {
          input.setAttribute('aria-invalid', 'true');
        } else {
          input.removeAttribute('aria-invalid');
        }
      };

      const setStatus = (msg) => {
        if (statusElLocal instanceof HTMLElement) {
          statusElLocal.textContent = msg;
          statusElLocal.hidden = !msg;
        }
      };

      const restoreInitial = () => {
        revokeCurrent();
        if (previewImg instanceof HTMLImageElement) {
          if (initialSrc) {
            previewImg.src = initialSrc;
            previewImg.hidden = false;
            if (previewBox) previewBox.classList.add('has-photo');
            if (fallback instanceof HTMLElement) fallback.hidden = true;
          } else {
            previewImg.removeAttribute('src');
            previewImg.hidden = true;
            if (previewBox) previewBox.classList.remove('has-photo');
            if (fallback instanceof HTMLElement) fallback.hidden = false;
          }
        }
        if (chooseText instanceof HTMLElement && chooseText.dataset.labelChoose) {
          chooseText.textContent = chooseText.dataset.labelChoose;
        }
        if (clearBtn instanceof HTMLButtonElement) {
          clearBtn.hidden = true;
        }
        if (mode === 'account' && submitBtn instanceof HTMLButtonElement) {
          submitBtn.disabled = true;
          submitBtn.hidden = true;
        }
        setStatus('');
      };

      const showErrorAndReset = (msg) => {
        input.value = '';
        restoreInitial();
        setError(msg);
      };

      const readDimensions = (file) => {
        if (typeof window.createImageBitmap === 'function') {
          return window.createImageBitmap(file).then((bmp) => {
            const dims = { width: bmp.width, height: bmp.height };
            bmp.close();
            return dims;
          });
        }
        return new Promise((resolve, reject) => {
          const url = URL.createObjectURL(file);
          const img = new Image();
          img.onload = () => {
            URL.revokeObjectURL(url);
            resolve({ width: img.naturalWidth, height: img.naturalHeight });
          };
          img.onerror = () => {
            URL.revokeObjectURL(url);
            reject(new Error('invalid image'));
          };
          img.src = url;
        });
      };

      input.addEventListener('change', async () => {
        const file = input.files && input.files[0];
        setError('');
        if (!file) {
          restoreInitial();
          return;
        }
        if (file.type && !ACCEPTED.has(file.type)) {
          showErrorAndReset(root.dataset.errType || 'Invalid image format.');
          return;
        }
        if (file.size <= 0) {
          showErrorAndReset(root.dataset.errInvalid || 'Invalid image.');
          return;
        }
        if (file.size > MAX_BYTES) {
          showErrorAndReset(root.dataset.errSize || 'Image exceeds 2 MiB.');
          return;
        }

        let dims;
        try {
          dims = await readDimensions(file);
        } catch {
          showErrorAndReset(root.dataset.errInvalid || 'Invalid image.');
          return;
        }

        const { width, height } = dims;
        if (width < MIN_SIDE || height < MIN_SIDE || width > MAX_SIDE || height > MAX_SIDE) {
          showErrorAndReset(root.dataset.errDims || 'Invalid image dimensions.');
          return;
        }
        if (width > height * MAX_RATIO || height > width * MAX_RATIO) {
          showErrorAndReset(root.dataset.errRatio || 'Image aspect ratio exceeds 3:1.');
          return;
        }

        revokeCurrent();
        currentBlobURL = URL.createObjectURL(file);
        activeBlobURLs.add(currentBlobURL);
        if (previewImg instanceof HTMLImageElement) {
          previewImg.src = currentBlobURL;
          previewImg.hidden = false;
        }
        if (previewBox) previewBox.classList.add('has-photo');
        if (fallback instanceof HTMLElement) fallback.hidden = true;
        if (chooseText instanceof HTMLElement && chooseText.dataset.labelChange) {
          chooseText.textContent = chooseText.dataset.labelChange;
        }
        if (clearBtn instanceof HTMLButtonElement) {
          clearBtn.hidden = false;
        }
        if (mode === 'account' && submitBtn instanceof HTMLButtonElement) {
          submitBtn.disabled = false;
          submitBtn.hidden = false;
        }
        const prefix = root.dataset.statusSelected || 'Selected';
        setStatus(`${prefix}: ${file.name} (${width}×${height} px)`);
      });

      if (clearBtn instanceof HTMLButtonElement) {
        clearBtn.addEventListener('click', () => {
          input.value = '';
          setError('');
          restoreInitial();
        });
      }
    });

    window.addEventListener('pagehide', () => {
      activeBlobURLs.forEach((u) => URL.revokeObjectURL(u));
      activeBlobURLs.clear();
    });
  }

  function initThemeToggle() {
    const STORAGE_KEY = 'starlight-theme';
    const meta = document.querySelector('meta[name="color-scheme"]');
    if (!(meta instanceof HTMLMetaElement)) return;

    const mql =
      typeof window.matchMedia === 'function'
        ? window.matchMedia('(prefers-color-scheme: dark)')
        : null;

    const getSystemScheme = () => (mql && mql.matches ? 'dark' : 'light');

    const readStoredScheme = () => {
      try {
        const val = localStorage.getItem(STORAGE_KEY);
        return val === 'light' || val === 'dark' ? val : null;
      } catch {
        return null;
      }
    };

    const getEffectiveScheme = () => {
      const content = meta.getAttribute('content');
      if (content === 'light' || content === 'dark') return content;
      return getSystemScheme();
    };

    const syncButtonTitles = () => {
      const dark = getEffectiveScheme() === 'dark';
      document.querySelectorAll('[data-theme-toggle]').forEach((btn) => {
        if (!(btn instanceof HTMLButtonElement)) return;
        const label = dark ? btn.dataset.labelToLight : btn.dataset.labelToDark;
        if (label) btn.title = label;
      });
    };

    const applyScheme = (scheme, withTransition) => {
      const nextContent = scheme === 'light' || scheme === 'dark' ? scheme : 'light dark';
      const commit = () => {
        meta.setAttribute('content', nextContent);
        syncButtonTitles();
      };
      const reducedMotion =
        typeof window.matchMedia === 'function' &&
        window.matchMedia('(prefers-reduced-motion: reduce)').matches;

      if (
        withTransition &&
        !reducedMotion &&
        typeof document.startViewTransition === 'function' &&
        !document.querySelector('dialog[open]')
      ) {
        try {
          document.startViewTransition(commit);
          return;
        } catch {
          // Fall back to direct update.
        }
      }
      commit();
    };

    syncButtonTitles();

    if (mql) {
      mql.addEventListener('change', syncButtonTitles);
    }

    document.querySelectorAll('[data-theme-toggle]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const current = getEffectiveScheme();
        const target = current === 'dark' ? 'light' : 'dark';
        const system = getSystemScheme();
        if (target === system) {
          try {
            localStorage.removeItem(STORAGE_KEY);
          } catch {
            // Storage blocked: still apply in memory.
          }
          applyScheme(null, true);
        } else {
          try {
            localStorage.setItem(STORAGE_KEY, target);
          } catch {
            // Storage blocked: still apply in memory.
          }
          applyScheme(target, true);
        }
      });
    });

    window.addEventListener('storage', (ev) => {
      if (ev.key !== null && ev.key !== STORAGE_KEY) return;
      applyScheme(readStoredScheme(), false);
    });
  }

  function initPasswordToggles() {
    const showLabel = document.body.getAttribute('data-show-password') || 'Mostrar senha';
    const hideLabel = document.body.getAttribute('data-hide-password') || 'Ocultar senha';
    const svgNS = 'http://www.w3.org/2000/svg';
    const managed = [];

    const makeIcon = (className, paths) => {
      const svg = document.createElementNS(svgNS, 'svg');
      svg.setAttribute('class', className);
      svg.setAttribute('width', '16');
      svg.setAttribute('height', '16');
      svg.setAttribute('viewBox', '0 0 24 24');
      svg.setAttribute('fill', 'none');
      svg.setAttribute('stroke', 'currentColor');
      svg.setAttribute('stroke-width', '1.85');
      svg.setAttribute('stroke-linecap', 'round');
      svg.setAttribute('stroke-linejoin', 'round');
      svg.setAttribute('aria-hidden', 'true');
      paths.forEach(([tag, attrs]) => {
        const el = document.createElementNS(svgNS, tag);
        Object.entries(attrs).forEach(([k, v]) => el.setAttribute(k, v));
        svg.appendChild(el);
      });
      return svg;
    };

    const maskField = (input, btn) => {
      input.type = 'password';
      btn.setAttribute('aria-pressed', 'false');
      btn.setAttribute('aria-label', showLabel);
      btn.title = showLabel;
    };

    document.querySelectorAll('input[type="password"]').forEach((input) => {
      if (!(input instanceof HTMLInputElement)) return;
      if (input.closest('.password-field')) return;

      const wrap = document.createElement('div');
      wrap.className = 'password-field';
      input.parentNode.insertBefore(wrap, input);
      wrap.appendChild(input);

      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'password-toggle-btn';
      btn.setAttribute('aria-pressed', 'false');
      btn.setAttribute('aria-label', showLabel);
      btn.title = showLabel;

      btn.append(
        makeIcon('pw-eye', [
          ['path', { d: 'M2.5 12s3.5-7 9.5-7 9.5 7 9.5 7-3.5 7-9.5 7-9.5-7-9.5-7Z' }],
          ['circle', { cx: '12', cy: '12', r: '3' }]
        ]),
        makeIcon('pw-eye-off', [
          ['path', { d: 'M10.7 5.1A9.8 9.8 0 0 1 12 5c6 0 9.5 7 9.5 7a17 17 0 0 1-3.3 4.3' }],
          ['path', { d: 'M6.6 6.6A17.6 17.6 0 0 0 2.5 12s3.5 7 9.5 7a9.7 9.7 0 0 0 4.4-1' }],
          ['path', { d: 'M3 3l18 18' }]
        ])
      );

      btn.addEventListener('click', () => {
        const revealing = input.type === 'password';
        input.type = revealing ? 'text' : 'password';
        const nextLabel = revealing ? hideLabel : showLabel;
        btn.setAttribute('aria-pressed', revealing ? 'true' : 'false');
        btn.setAttribute('aria-label', nextLabel);
        btn.title = nextLabel;
        input.focus({ preventScroll: true });
      });

      wrap.appendChild(btn);
      managed.push({ input, btn });

      const form = input.form;
      if (form && !form.dataset.pwResetBound) {
        form.dataset.pwResetBound = '1';
        form.addEventListener('submit', () => {
          managed.forEach((item) => {
            if (item.input.form === form) maskField(item.input, item.btn);
          });
        });
      }
    });

    if (managed.length > 0) {
      window.addEventListener('pagehide', () => {
        managed.forEach((item) => maskField(item.input, item.btn));
      });
    }
  }

  function initCopyButtons() {
    const copiedLabel = document.body.getAttribute('data-copied-label') || 'Copiado';
    const failedLabel = document.body.getAttribute('data-copy-failed-label') || 'Falha ao copiar';
    const timers = new WeakMap();
    let lastMessage = '';

    const report = (button, ok) => {
      const tip = button.nextElementSibling;
      window.clearTimeout(timers.get(button));
      button.removeAttribute('data-copied');
      button.removeAttribute('data-failed');
      let message = ok ? copiedLabel : failedLabel;
      if (message === lastMessage) message += '\u00A0';
      lastMessage = message;
      if (tip instanceof HTMLElement) tip.textContent = '';
      void button.offsetWidth;
      button.setAttribute(ok ? 'data-copied' : 'data-failed', '');
      if (tip instanceof HTMLElement) {
        window.requestAnimationFrame(() => {
          tip.textContent = message;
        });
      }
      timers.set(
        button,
        window.setTimeout(() => {
          button.removeAttribute('data-copied');
          button.removeAttribute('data-failed');
          if (tip instanceof HTMLElement) tip.textContent = '';
        }, 2000)
      );
    };

    const readCopyText = (target) => {
      if (target instanceof HTMLInputElement || target instanceof HTMLTextAreaElement) {
        return target.value.trim();
      }
      if (target.matches('ul.recovery-grid')) {
        return Array.from(target.querySelectorAll('code'))
          .map((c) => (c.textContent || '').trim())
          .filter(Boolean)
          .join('\n');
      }
      return (target.innerText || target.textContent || '').trim();
    };

    const copy = async (button, target) => {
      const text = readCopyText(target);
      if (!text) return;
      try {
        await navigator.clipboard.writeText(text);
        report(button, true);
      } catch {
        report(button, false);
      }
    };

    if ('CommandEvent' in window) {
      document.addEventListener(
        'command',
        (event) => {
          if (
            typeof event.command === 'string' &&
            event.command === '--copy' &&
            event.source instanceof HTMLElement &&
            event.target instanceof HTMLElement
          ) {
            void copy(event.source, event.target);
          }
        },
        true
      );
    } else {
      document.addEventListener('click', (event) => {
        if (event.defaultPrevented) return;
        const targetEl = event.target;
        if (!(targetEl instanceof Element)) return;
        const button = targetEl.closest('button[command="--copy"]');
        if (!(button instanceof HTMLButtonElement)) return;
        const forId = button.getAttribute('commandfor');
        const target = forId ? document.getElementById(forId) : null;
        if (target) void copy(button, target);
      });
    }
  }

  initThemeToggle();
  initPasswordToggles();
  initCopyButtons();
  initSuccessToasts();
  initDismissibleAlerts();
  initAvatarPickers();

  window.addEventListener('pageshow', resetAll);
})();
