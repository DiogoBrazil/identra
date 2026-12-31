<script lang="ts">
  import Icon, { type IconName } from './Icon.svelte';
  import Spinner from './Spinner.svelte';

  export type IconActionVariant = 'default' | 'brand' | 'warning' | 'success' | 'danger';

  interface Props {
    icon: IconName;
    label: string;
    variant?: IconActionVariant;
    disabled?: boolean;
    loading?: boolean;
    href?: string;
    target?: string;
    onclick?: (e: MouseEvent) => void;
  }

  let {
    icon,
    label,
    variant = 'default',
    disabled = false,
    loading = false,
    href,
    target,
    onclick
  }: Props = $props();

  const effectiveDisabled = $derived(disabled || loading);

  const uid = $props.id();
  const tooltipId = `tt-${uid}`;

  let wrapEl: HTMLSpanElement | undefined = $state();
  let triggerEl: HTMLElement | undefined = $state();
  let tooltipEl: HTMLDivElement | undefined = $state();
  let hideTimer: ReturnType<typeof setTimeout> | undefined;

  const variantClasses: Record<IconActionVariant, string> = {
    default: 'icon-action-default',
    brand: 'icon-action-brand',
    warning: 'icon-action-warning',
    success: 'icon-action-success',
    danger: 'icon-action-danger'
  };

  function hasPopoverSupport(): boolean {
    return typeof HTMLElement !== 'undefined' && Object.hasOwn(HTMLElement.prototype, 'popover');
  }

  function hasNativeInterestFor(): boolean {
    return typeof HTMLButtonElement !== 'undefined' && 'interestForElement' in HTMLButtonElement.prototype;
  }

  function hasAnchorPositioning(): boolean {
    return typeof CSS !== 'undefined' && CSS.supports?.('position-area: block-start') === true;
  }

  function showTooltip() {
    clearTimeout(hideTimer);
    wrapEl?.removeAttribute('data-dismissed');
    if (!hasPopoverSupport() || !hasAnchorPositioning() || hasNativeInterestFor() || !tooltipEl || !triggerEl) return;
    if (effectiveDisabled) return;
    try {
      if (!tooltipEl.matches(':popover-open')) {
        (tooltipEl as HTMLElement & { showPopover: (opts?: { source?: Element }) => void }).showPopover({
          source: triggerEl
        });
      }
    } catch {
      /* Ignore browsers without popover={source} or top-layer support */
    }
  }

  function scheduleHide() {
    clearTimeout(hideTimer);
    if (!hasPopoverSupport() || !hasAnchorPositioning() || hasNativeInterestFor() || !tooltipEl) return;
    hideTimer = setTimeout(() => {
      try {
        if (tooltipEl?.matches(':popover-open')) {
          tooltipEl.hidePopover();
        }
      } catch {
        /* ignore */
      }
    }, 80);
  }

  function hideNow() {
    clearTimeout(hideTimer);
    if (hasPopoverSupport() && tooltipEl) {
      try {
        if (tooltipEl.matches(':popover-open')) {
          tooltipEl.hidePopover();
        }
      } catch {
        /* ignore */
      }
    }
    wrapEl?.setAttribute('data-dismissed', '');
  }

  function handleKeydown(e: KeyboardEvent) {
    if (e.key === 'Escape') {
      hideNow();
    }
  }

  $effect(() => {
    if (!tooltipEl || typeof document === 'undefined') return;
    const probe = document.createElement('div');
    if ('popover' in probe) {
      probe.popover = 'hint';
      if (probe.popover !== 'hint') {
        tooltipEl.setAttribute('popover', 'auto');
      }
    }
    return () => clearTimeout(hideTimer);
  });
</script>

<span bind:this={wrapEl} class="icon-action-wrap">
  {#if href && !effectiveDisabled}
    <a
      bind:this={triggerEl}
      {href}
      {target}
      rel={target === '_blank' ? 'noopener noreferrer' : undefined}
      aria-label={label}
      {...({ interestfor: tooltipId } as Record<string, string>)}
      onmouseenter={showTooltip}
      onmouseleave={scheduleHide}
      onfocusin={showTooltip}
      onfocusout={scheduleHide}
      onkeydown={handleKeydown}
      {onclick}
      class={`icon-action-btn ${variantClasses[variant]}`}
    >
      <Icon name={icon} size={15} />
    </a>
  {:else}
    <button
      bind:this={triggerEl}
      type="button"
      disabled={effectiveDisabled}
      aria-busy={loading ? 'true' : undefined}
      aria-label={label}
      {...({ interestfor: tooltipId } as Record<string, string>)}
      onmouseenter={showTooltip}
      onmouseleave={scheduleHide}
      onfocusin={showTooltip}
      onfocusout={scheduleHide}
      onkeydown={handleKeydown}
      {onclick}
      class={`icon-action-btn ${variantClasses[variant]}`}
    >
      {#if loading}
        <Spinner size="xs" tone="current" decorative />
      {:else}
        <Icon name={icon} size={15} />
      {/if}
    </button>
  {/if}

  <div
    bind:this={tooltipEl}
    id={tooltipId}
    role="tooltip"
    {...({ popover: 'hint' } as Record<string, string>)}
    onmouseenter={() => clearTimeout(hideTimer)}
    onmouseleave={scheduleHide}
    class="action-tooltip"
  >
    {label}
  </div>
</span>
