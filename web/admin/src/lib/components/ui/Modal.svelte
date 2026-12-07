<script lang="ts">
  import type { Snippet } from 'svelte';
  import Icon from './Icon.svelte';
  import { closeDialogSmoothly, supportsDialogClosedBy, supportsTopLayerExit } from '../../format';

  interface Props {
    title: string;
    subtitle?: string;
    titleId: string;
    wide?: boolean;
    lightDismiss?: boolean;
    onClose?: () => void;
    children: Snippet;
    footer?: Snippet;
  }

  let {
    title,
    subtitle,
    titleId,
    wide = false,
    lightDismiss = true,
    onClose,
    children,
    footer
  }: Props = $props();

  let dialogEl: HTMLDialogElement | undefined = $state();
  let pressedOutside = false;

  export function open() {
    dialogEl?.removeAttribute('data-closing');
    dialogEl?.showModal();
  }

  export function close() {
    void closeDialogSmoothly(dialogEl);
  }

  function isOutside(e: PointerEvent): boolean {
    if (!dialogEl) return false;
    const r = dialogEl.getBoundingClientRect();
    return e.clientX < r.left || e.clientX > r.right || e.clientY < r.top || e.clientY > r.bottom;
  }

  function handlePointerDown(e: PointerEvent) {
    if (!lightDismiss || supportsDialogClosedBy()) return;
    pressedOutside = isOutside(e);
  }

  function handlePointerUp(e: PointerEvent) {
    if (!lightDismiss || supportsDialogClosedBy()) return;
    if (pressedOutside && isOutside(e)) {
      close();
    }
    pressedOutside = false;
  }

  function handleCancel(e: Event) {
    if (!supportsTopLayerExit()) {
      e.preventDefault();
      close();
    }
  }

  function handleNativeClose() {
    if (dialogEl) {
      dialogEl.returnValue = '';
      dialogEl.removeAttribute('data-closing');
    }
    onClose?.();
  }
</script>

<dialog
  bind:this={dialogEl}
  aria-labelledby={titleId}
  {...(lightDismiss ? ({ closedby: 'any' } as Record<string, string>) : {})}
  onpointerdown={handlePointerDown}
  onpointerup={handlePointerUp}
  oncancel={handleCancel}
  onclose={handleNativeClose}
  class={`identra-dialog ${wide ? 'identra-dialog-wide' : ''}`}
>
  <div class="dialog-header">
    <div class="min-w-0">
      <h1 id={titleId} class="dialog-title">{title}</h1>
      {#if subtitle}
        <p class="dialog-subtitle">{subtitle}</p>
      {/if}
    </div>
    <button
      type="button"
      onclick={close}
      aria-label="Fechar janela"
      class="inline-flex items-center justify-center rounded-md p-1.5 text-[#656b75] hover:bg-[#f1f0eb] hover:text-[#141619] transition cursor-pointer shrink-0"
    >
      <Icon name="x" size={18} />
    </button>
  </div>

  <div class="dialog-body">
    {@render children()}
  </div>

  {#if footer}
    <div class="dialog-footer">
      {@render footer()}
    </div>
  {/if}
</dialog>
