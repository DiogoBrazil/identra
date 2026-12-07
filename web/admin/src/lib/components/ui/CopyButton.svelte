<script lang="ts">
  import Icon from './Icon.svelte';

  interface Props {
    value: string;
    label?: string;
    compact?: boolean;
  }

  let { value, label = 'Copiar', compact = true }: Props = $props();
  let copied = $state(false);
  let timer: ReturnType<typeof setTimeout> | undefined;

  async function handleCopy() {
    try {
      await navigator.clipboard.writeText(value);
      copied = true;
      clearTimeout(timer);
      timer = setTimeout(() => {
        copied = false;
      }, 1800);
    } catch {
      copied = false;
    }
  }
</script>

<button
  type="button"
  onclick={handleCopy}
  title={copied ? 'Copiado' : label}
  aria-label={copied ? 'Copiado para a área de transferência' : `${label}: ${value}`}
  class={compact
    ? 'inline-flex items-center justify-center rounded p-1 text-[#656b75] hover:bg-[#eae9e3] hover:text-[#141619] transition cursor-pointer'
    : 'btn btn-secondary btn-sm'}
>
  <Icon name={copied ? 'check' : 'copy'} size={compact ? 13 : 14} class={copied ? 'text-[#0c5d41]' : ''} />
  {#if !compact}
    <span>{copied ? 'Copiado' : label}</span>
  {/if}
</button>
