<script lang="ts">
  import {
    dismissToast,
    getToastAnnouncement,
    getToasts,
    registerToastElement,
    setToastFocus,
    setToastHover
  } from '../../toast.svelte';
  import Icon from './Icon.svelte';

  let regionEl = $state<HTMLDivElement>();
  const toasts = $derived(getToasts());
  const announcement = $derived(getToastAnnouncement());

  function supportsNativePopover(): boolean {
    return (
      typeof HTMLElement !== 'undefined' &&
      Object.hasOwn(HTMLElement.prototype, 'popover') &&
      typeof HTMLElement.prototype.showPopover === 'function'
    );
  }

  $effect(() => {
    const el = regionEl;
    if (!el || !supportsNativePopover()) return;
    const hasVisible = toasts.some((t) => !t.leaving);
    if (hasVisible) {
      if (!el.matches(':popover-open')) {
        try {
          el.showPopover();
        } catch {
          // Fall back to fixed positioning when showPopover cannot run in the current state.
        }
      }
    } else if (toasts.length === 0 && el.matches(':popover-open')) {
      try {
        el.hidePopover();
      } catch {
        // Ignore if already hidden.
      }
    }
  });

  function bindToastNode(node: HTMLDivElement, id: number) {
    registerToastElement(id, node);
    const onEnter = () => setToastHover(id, true);
    const onLeave = () => setToastHover(id, false);
    node.addEventListener('pointerenter', onEnter);
    node.addEventListener('pointerleave', onLeave);
    return {
      destroy() {
        node.removeEventListener('pointerenter', onEnter);
        node.removeEventListener('pointerleave', onLeave);
        registerToastElement(id, null);
      }
    };
  }
</script>

<p class="visually-hidden" aria-live="polite">{announcement}</p>

<div
  bind:this={regionEl}
  id="admin-toast-region"
  role="region"
  aria-label="Notificações"
  {...(supportsNativePopover() ? ({ popover: 'manual' } as Record<string, string>) : {})}
  class="admin-toast-region"
  class:has-toasts={toasts.length > 0}
>
  {#each toasts as toast (toast.id)}
    <div
      use:bindToastNode={toast.id}
      class="admin-toast"
      class:is-paused={toast.paused}
      class:is-leaving={toast.leaving}
      style:--toast-duration={`${toast.duration}ms`}
      onfocusin={() => setToastFocus(toast.id, true)}
      onfocusout={(e) => {
        const current = e.currentTarget as HTMLElement;
        window.requestAnimationFrame(() => {
          setToastFocus(toast.id, current.contains(document.activeElement));
        });
      }}
    >
      <span class="admin-toast-icon" aria-hidden="true">
        <Icon name="check-circle" size={16} />
      </span>
      <span class="admin-toast-message">{toast.message}</span>
      <button
        type="button"
        class="admin-toast-dismiss"
        aria-label="Fechar aviso"
        {...(supportsNativePopover() && toasts.length === 1
          ? ({ popovertarget: 'admin-toast-region', popovertargetaction: 'hide' } as Record<string, string>)
          : {})}
        onclick={() => dismissToast(toast.id, true)}
      >
        <Icon name="x" size={14} />
      </button>
      <span class="admin-toast-progress" aria-hidden="true"></span>
    </div>
  {/each}
</div>
