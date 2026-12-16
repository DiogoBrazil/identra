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
    busy?: boolean;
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
    busy = false,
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

  function requestClose() {
    if (busy) return;
    close();
  }

  function isOutside(e: PointerEvent): boolean {
    if (!dialogEl) return false;
    const r = dialogEl.getBoundingClientRect();
    return e.clientX < r.left || e.clientX > r.right || e.clientY < r.top || e.clientY > r.bottom;
  }

  function handlePointerDown(e: PointerEvent) {
    if (busy || !lightDismiss || supportsDialogClosedBy()) return;
    pressedOutside = isOutside(e);
  }

  function handlePointerUp(e: PointerEvent) {
    if (busy || !lightDismiss || supportsDialogClosedBy()) return;
    if (pressedOutside && isOutside(e)) {
      close();
    }
    pressedOutside = false;
  }

  function handleCancel(e: Event) {
    if (busy) {
      e.preventDefault();
      return;
    }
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
  aria-busy={busy ? 'true' : undefined}
  {...(lightDismiss && !busy ? ({ closedby: 'any' } as Record<string, string>) : {})}
  onpointerdown={handlePointerDown}
  onpointerup={handlePointerUp}
  oncancel={handleCancel}
  onclose={handleNativeClose}
  class={`identra-dialog ${wide ? 'identra-dialog-wide' : ''}`}
>
  {#if busy}
    <progress class="modal-progress-bar" aria-label="Processando solicitação"></progress>
  {/if}
  <div class="dialog-header">
    <div class="min-w-0">
      <h1 id={titleId} class="dialog-title">{title}</h1>
      {#if subtitle}
        <p class="dialog-subtitle">{subtitle}</p>
      {/if}
    </div>
    <button
      type="button"
      disabled={busy}
      onclick={requestClose}
      aria-label="Fechar janela"
      class="inline-flex items-center justify-center rounded-md p-1.5 text-[#656b75] hover:bg-[#f1f0eb] hover:text-[#141619] transition cursor-pointer shrink-0 disabled:opacity-40 disabled:cursor-not-allowed"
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
