<script lang="ts">
  import Icon, { type IconName } from './Icon.svelte';

  export type AlertTone = 'success' | 'error' | 'warning' | 'info';

  interface Props {
    tone?: AlertTone;
    message: string;
    title?: string;
    dismissible?: boolean;
    onDismiss?: () => void;
  }

  let { tone = 'info', message, title, dismissible = false, onDismiss }: Props = $props();

  const config: Record<AlertTone, { box: string; icon: IconName; role: 'alert' | 'status' }> = {
    success: {
      box: 'bg-ok-bg border-ok-edge text-ok-ink',
      icon: 'check-circle',
      role: 'status'
    },
    error: {
      box: 'bg-danger-bg border-danger-edge text-danger-ink',
      icon: 'alert',
      role: 'alert'
    },
    warning: {
      box: 'bg-warn-bg border-warn-edge text-warn-ink',
      icon: 'shield-alert',
      role: 'status'
    },
    info: {
      box: 'bg-brand-tint border-brand-edge text-brand-ink',
      icon: 'info',
      role: 'status'
    }
  };

  const current = $derived(config[tone]);
</script>

<div role={current.role} class={`flex items-start gap-2.5 rounded-lg border px-3.5 py-2.5 text-sm ${current.box}`}>
  <span class="mt-0.5 shrink-0">
    <Icon name={current.icon} size={16} />
  </span>
  <div class="min-w-0 flex-1">
    {#if title}
      <p class="font-semibold leading-5">{title}</p>
    {/if}
    <p class={title ? 'mt-0.5 text-xs leading-5 opacity-95' : 'leading-5'}>{message}</p>
  </div>
  {#if dismissible && onDismiss}
    <button
      type="button"
      onclick={onDismiss}
      aria-label="Fechar aviso"
      class="inline-flex items-center justify-center rounded-md p-1 opacity-75 hover:opacity-100 cursor-pointer"
    >
      <Icon name="x" size={14} />
    </button>
  {/if}
</div>
